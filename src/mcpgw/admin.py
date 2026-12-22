"""The admin API. Every route needs a token with the admin role, and every change is recorded."""

import re
from datetime import datetime
from typing import Annotated, Any, Literal, Self
from urllib.parse import urlsplit

import asyncpg
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from mcpgw.auth import Identity, TokenVerifier
from mcpgw.config import Settings
from mcpgw.credentials import CredentialBox
from mcpgw.egress import check_url
from mcpgw.pinning import Pinner, RefreshError
from mcpgw.policy import Condition
from mcpgw.store import Store

# No underscores: "__" separates the server from the tool in the names agents see.
ServerName = Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,30}$")]
Pattern = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.*?-]+$")]
FORBIDDEN_HEADERS = {
    "host", "content-length", "content-type", "transfer-encoding", "connection", "accept", "accept-encoding",
}  # fmt: skip


def _header_name(value: str) -> str:
    lowered = value.lower()
    if not re.fullmatch(r"[a-z0-9-]{1,64}", lowered) or lowered in FORBIDDEN_HEADERS:
        raise ValueError("not a header the gateway can set")
    if lowered.startswith("mcp-"):
        raise ValueError("MCP headers are set by the gateway")
    return lowered


def _header_value(value: str) -> str:
    if not re.fullmatch(r"[\x20-\x7e]{1,8192}", value):
        raise ValueError("the credential must be printable ASCII")
    return value


class Auth(BaseModel):
    """The credential the gateway sends to the server. It can be written but never read back."""

    model_config = ConfigDict(extra="forbid")
    header: Annotated[str, AfterValidator(_header_name)] = "authorization"
    value: Annotated[str, AfterValidator(_header_value)] = Field(repr=False)


class ServerCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: ServerName
    url: str
    owner: str = Field(min_length=1, max_length=200)
    auth: Auth | None = None
    timeout_seconds: float = Field(default=30, gt=0, le=300)


class ServerUpdate(BaseModel):
    """Only the fields sent are changed. Sending `"auth": null` removes the credential."""

    model_config = ConfigDict(extra="forbid")
    url: str | None = None
    owner: str | None = Field(default=None, min_length=1, max_length=200)
    auth: Auth | None = None
    timeout_seconds: float | None = Field(default=None, gt=0, le=300)
    enabled: bool | None = None


class Approval(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hash: str
    """The hash of the definition that was reviewed, so a later change cannot be approved by accident."""


class ToolUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool | None = None
    calls_per_minute: int | None = Field(default=None, gt=0, le=1_000_000)
    audit_fields: list[str] | None = None


class RuleCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: str = Field(min_length=1, max_length=200)
    server: Pattern
    tool: Pattern
    effect: Literal["allow", "deny"]
    conditions: list[Condition] = Field(default=[], max_length=20)

    @model_validator(mode="after")
    def _storable(self) -> Self:
        if "\0" in self.role or "\\u0000" in self.model_dump_json():
            raise ValueError("NUL characters are not allowed")
        return self


SERVER_COLUMNS = """name, url, owner, auth_header, credential IS NOT NULL AS has_credential, enabled,
    timeout_seconds, protocol, last_checked_at, last_error, created_at"""


def build_router(
    settings: Settings, store: Store, verifier: TokenVerifier, box: CredentialBox, pinner: Pinner
) -> APIRouter:
    async def admin(request: Request) -> Identity:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        access = await verifier.verify_token(token) if scheme.lower() == "bearer" and token else None
        if access is None:
            raise HTTPException(401, "A valid access token is required", {"WWW-Authenticate": "Bearer"})
        identity = verifier.identity(access)
        if settings.admin_role not in identity.roles:
            raise HTTPException(403, f"The {settings.admin_role} role is required")
        return identity

    router = APIRouter(prefix="/admin", dependencies=[Depends(admin)])
    Admin = Annotated[Identity, Depends(admin)]
    pool = store.pool

    async def record(connection: Any, actor: Identity, action: str, target: str, detail: Any) -> None:
        await connection.execute(
            "INSERT INTO admin_events (actor, action, target, detail) VALUES ($1, $2, $3, $4)",
            actor.caller,
            action,
            target,
            detail,
        )

    def checked_url(url: str) -> str:
        try:
            check_url(url, settings.internal_host_set)
        except ValueError as error:
            raise HTTPException(422, str(error)) from error
        return url

    async def refresh(name: str) -> dict[str, Any]:
        server = (await store.snapshot()).servers.get(name)
        if server is None:
            raise HTTPException(404, "No such server")
        problem = None
        try:
            await pinner.refresh(server)
        except RefreshError as error:
            problem = str(error)
        row = await pool.fetchrow(f"SELECT {SERVER_COLUMNS} FROM servers WHERE name = $1", name)  # noqa: S608
        return {**dict(row), "warning": problem}

    @router.get("/servers")
    async def list_servers() -> list[dict[str, Any]]:
        rows = await pool.fetch(f"SELECT {SERVER_COLUMNS} FROM servers ORDER BY name")  # noqa: S608
        return [dict(row) for row in rows]

    @router.post("/servers", status_code=201)
    async def add_server(body: ServerCreate, actor: Admin) -> dict[str, Any]:
        """Register a server and read its tools. The tools stay hidden until approved."""
        checked_url(body.url)
        async with pool.acquire() as connection, connection.transaction():
            try:
                await connection.execute(
                    """INSERT INTO servers (name, url, owner, auth_header, credential, timeout_seconds)
                       VALUES ($1, $2, $3, $4, $5, $6)""",
                    body.name,
                    body.url,
                    body.owner,
                    body.auth.header if body.auth else None,
                    box.seal(body.auth.value) if body.auth else None,
                    body.timeout_seconds,
                )
            except asyncpg.UniqueViolationError as error:
                raise HTTPException(409, "A server with this name already exists") from error
            await record(connection, actor, "server.add", body.name, {"url": body.url, "owner": body.owner})
        return await refresh(body.name)

    @router.patch("/servers/{name}")
    async def update_server(name: str, body: ServerUpdate, actor: Admin) -> dict[str, Any]:
        sent = body.model_fields_set
        changes: dict[str, Any] = {
            field: getattr(body, field)
            for field in ("url", "owner", "timeout_seconds", "enabled")
            if getattr(body, field) is not None
        }
        logged = dict(changes)
        if "auth" in sent:
            changes["auth_header"] = body.auth.header if body.auth else None
            changes["credential"] = box.seal(body.auth.value) if body.auth else None
            logged["credential"] = "replaced" if body.auth else "removed"
        if not changes:
            raise HTTPException(422, "Nothing to change")
        async with pool.acquire() as connection, connection.transaction():
            row = await connection.fetchrow("SELECT * FROM servers WHERE name = $1 FOR UPDATE", name)
            if row is None:
                raise HTTPException(404, "No such server")
            if body.url is not None:
                checked_url(body.url)
                before, after = urlsplit(row["url"]), urlsplit(body.url)
                moved = (before.scheme, before.netloc) != (after.scheme, after.netloc)
                if moved and row["credential"] is not None and "auth" not in sent:
                    # Otherwise a stored credential could be read by pointing it at another host.
                    raise HTTPException(422, "Send the credential again when moving a server to a new host")
            columns = ", ".join(f"{column} = ${i}" for i, column in enumerate(changes, start=2))
            await connection.execute(
                f"UPDATE servers SET {columns} WHERE name = $1",  # noqa: S608 (fixed column names)
                name,
                *changes.values(),
            )
            await record(connection, actor, "server.update", name, logged)
        if "url" in changes or "credential" in changes or body.enabled:
            return await refresh(name)
        row = await pool.fetchrow(f"SELECT {SERVER_COLUMNS} FROM servers WHERE name = $1", name)  # noqa: S608
        return dict(row)

    @router.post("/servers/{name}/refresh")
    async def refresh_server(name: str) -> dict[str, Any]:
        return await refresh(name)

    @router.get("/tools")
    async def list_tools(
        server: str | None = None, status: Literal["pending", "approved", "blocked"] | None = None
    ) -> list[dict[str, Any]]:
        rows = await pool.fetch(
            """SELECT * FROM tools WHERE ($1::text IS NULL OR server = $1)
                 AND ($2::text IS NULL OR status = $2) ORDER BY server, name""",
            server,
            status,
        )
        return [dict(row) for row in rows]

    @router.post("/tools/{server}/{tool}/approve")
    async def approve_tool(server: str, tool: str, body: Approval, actor: Admin) -> dict[str, Any]:
        async with pool.acquire() as connection, connection.transaction():
            row = await connection.fetchrow(
                "SELECT pending_hash FROM tools WHERE server = $1 AND name = $2 FOR UPDATE", server, tool
            )
            if row is None:
                raise HTTPException(404, "No such tool")
            if row["pending_hash"] is None:
                raise HTTPException(409, "This tool has nothing waiting for approval")
            if row["pending_hash"] != body.hash:
                raise HTTPException(409, "The definition changed since it was reviewed. Review it again.")
            updated = await connection.fetchrow(
                """UPDATE tools SET status = 'approved', definition = pending_definition,
                       hash = pending_hash, pending_definition = NULL, pending_hash = NULL,
                       approved_by = $3, approved_at = now()
                   WHERE server = $1 AND name = $2 RETURNING *""",
                server,
                tool,
                actor.caller,
            )
            await record(connection, actor, "tool.approve", f"{server}/{tool}", {"hash": body.hash})
        return dict(updated)

    @router.patch("/tools/{server}/{tool}")
    async def update_tool(server: str, tool: str, body: ToolUpdate, actor: Admin) -> dict[str, Any]:
        changes = body.model_dump(exclude_unset=True)
        if not changes:
            raise HTTPException(422, "Nothing to change")
        if any(changes.get(field, "") is None for field in ("enabled", "audit_fields")):
            raise HTTPException(422, "Only calls_per_minute can be null")
        columns = ", ".join(f"{column} = ${i}" for i, column in enumerate(changes, start=3))
        async with pool.acquire() as connection, connection.transaction():
            row = await connection.fetchrow(
                f"UPDATE tools SET {columns} WHERE server = $1 AND name = $2 RETURNING *",  # noqa: S608
                server,
                tool,
                *changes.values(),
            )
            if row is None:
                raise HTTPException(404, "No such tool")
            await record(connection, actor, "tool.update", f"{server}/{tool}", changes)
        return dict(row)

    @router.get("/rules")
    async def list_rules() -> list[dict[str, Any]]:
        return [dict(row) for row in await pool.fetch("SELECT * FROM policy_rules ORDER BY id")]

    @router.post("/rules", status_code=201)
    async def add_rule(body: RuleCreate, actor: Admin) -> dict[str, Any]:
        async with pool.acquire() as connection, connection.transaction():
            row = await connection.fetchrow(
                """INSERT INTO policy_rules (role, server, tool, effect, conditions, created_by)
                   VALUES ($1, $2, $3, $4, $5, $6) RETURNING *""",
                body.role,
                body.server,
                body.tool,
                body.effect,
                [condition.model_dump() for condition in body.conditions],
                actor.caller,
            )
            await record(connection, actor, "rule.add", str(row["id"]), body.model_dump())
        return dict(row)

    @router.delete("/rules/{rule_id}", status_code=204)
    async def delete_rule(rule_id: int, actor: Admin) -> None:
        async with pool.acquire() as connection, connection.transaction():
            row = await connection.fetchrow("DELETE FROM policy_rules WHERE id = $1 RETURNING *", rule_id)
            if row is None:
                raise HTTPException(404, "No such rule")
            detail = {key: row[key] for key in ("role", "server", "tool", "effect", "conditions")}
            await record(connection, actor, "rule.delete", str(rule_id), detail)

    @router.get("/audit")
    async def audit(
        caller: str | None = None,
        server: str | None = None,
        tool: str | None = None,
        decision: Literal["allow", "deny"] | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: Annotated[int, Field(ge=1, le=1000)] = 100,
    ) -> list[dict[str, Any]]:
        """Newest first. `caller` matches the token subject or the user name."""
        rows = await pool.fetch(
            """SELECT * FROM audit_events
               WHERE ($1::text IS NULL OR caller = $1 OR caller_name = $1)
                 AND ($2::text IS NULL OR server = $2) AND ($3::text IS NULL OR tool = $3)
                 AND ($4::text IS NULL OR decision = $4)
                 AND ($5::timestamptz IS NULL OR occurred_at >= $5)
                 AND ($6::timestamptz IS NULL OR occurred_at < $6)
               ORDER BY occurred_at DESC, id DESC LIMIT $7""",
            caller,
            server,
            tool,
            decision,
            since,
            until,
            limit,
        )
        return [dict(row) for row in rows]

    @router.get("/events")
    async def admin_events(limit: Annotated[int, Field(ge=1, le=1000)] = 100) -> list[dict[str, Any]]:
        rows = await pool.fetch("SELECT * FROM admin_events ORDER BY id DESC LIMIT $1", limit)
        return [dict(row) for row in rows]

    return router
