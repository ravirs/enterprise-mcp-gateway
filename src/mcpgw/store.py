"""Configuration and audit records in Postgres.

`snapshot()` reads the configuration revision before every request, so a kill switch or a rule
change applies to the next request on every instance. If Postgres cannot answer, it raises and the
request is refused.
"""

import asyncio
import json
import logging
from collections.abc import Mapping
from dataclasses import dataclass
from importlib.resources import files
from typing import Any
from uuid import UUID

import asyncpg

from mcpgw.policy import Condition, Rule

logger = logging.getLogger(__name__)

SCHEMA_LOCK = 7_310_001
SEPARATOR = "__"

DATABASE_ERRORS = (asyncpg.PostgresError, asyncpg.InterfaceError, OSError, TimeoutError)


class StoreUnavailable(Exception):
    """Postgres could not answer. Callers must refuse the request."""


@dataclass(frozen=True, slots=True)
class Server:
    name: str
    url: str
    auth_header: str | None
    credential: bytes | None
    enabled: bool
    timeout_seconds: float
    protocol: str | None


@dataclass(frozen=True, slots=True)
class Tool:
    server: Server
    name: str
    status: str
    definition: dict[str, Any] | None
    enabled: bool
    present: bool
    calls_per_minute: int | None
    audit_fields: frozenset[str]

    @property
    def public_name(self) -> str:
        return f"{self.server.name}{SEPARATOR}{self.name}"

    @property
    def unavailable_reason(self) -> str | None:
        if not self.server.enabled:
            return "server_disabled"
        if not self.enabled:
            return "tool_disabled"
        if self.status != "approved":
            return "definition_not_approved"
        if not self.present:
            return "tool_missing"
        return None


@dataclass(frozen=True, slots=True)
class Snapshot:
    revision: int
    servers: Mapping[str, Server]
    tools: Mapping[str, Tool]
    rules: tuple[Rule, ...]


async def _set_codecs(connection: Any) -> None:
    await connection.set_type_codec("jsonb", encoder=json.dumps, decoder=json.loads, schema="pg_catalog")


class Store:
    def __init__(self, pool: Any) -> None:
        self.pool = pool
        self._snapshot: Snapshot | None = None
        self._lock = asyncio.Lock()

    @classmethod
    async def connect(cls, url: str) -> "Store":
        pool = await asyncpg.create_pool(
            url, min_size=2, max_size=20, init=_set_codecs, command_timeout=5, timeout=5
        )
        async with pool.acquire() as connection, connection.transaction():
            await connection.execute("SELECT pg_advisory_xact_lock($1)", SCHEMA_LOCK)
            await connection.execute(files("mcpgw").joinpath("schema.sql").read_text())
        return cls(pool)

    async def close(self) -> None:
        await self.pool.close()

    @property
    def latest(self) -> Snapshot | None:
        """The last snapshot read. Never use it for an access decision: it may be out of date."""
        return self._snapshot

    async def snapshot(self) -> Snapshot:
        try:
            revision = await self.pool.fetchval("SELECT revision FROM config_revision", timeout=3)
            if self._snapshot is not None and self._snapshot.revision >= revision:
                return self._snapshot
            async with self._lock:
                if self._snapshot is None or self._snapshot.revision < revision:
                    self._snapshot = await self._load()
                return self._snapshot
        except DATABASE_ERRORS as error:
            raise StoreUnavailable from error

    async def _load(self) -> Snapshot:
        async with (
            self.pool.acquire() as connection,
            connection.transaction(isolation="repeatable_read", readonly=True),
        ):
            revision = await connection.fetchval("SELECT revision FROM config_revision")
            server_rows = await connection.fetch("SELECT * FROM servers")
            tool_rows = await connection.fetch("SELECT * FROM tools ORDER BY server, name")
            rule_rows = await connection.fetch("SELECT * FROM policy_rules ORDER BY id")
        servers = {
            row["name"]: Server(
                name=row["name"],
                url=row["url"],
                auth_header=row["auth_header"],
                credential=row["credential"],
                enabled=row["enabled"],
                timeout_seconds=row["timeout_seconds"],
                protocol=row["protocol"],
            )
            for row in server_rows
        }
        tools = [
            Tool(
                server=servers[row["server"]],
                name=row["name"],
                status=row["status"],
                definition=row["definition"],
                enabled=row["enabled"],
                present=row["present"],
                calls_per_minute=row["calls_per_minute"],
                audit_fields=frozenset(row["audit_fields"]),
            )
            for row in tool_rows
        ]
        rules = tuple(
            Rule(
                id=row["id"],
                role=row["role"],
                server=row["server"],
                tool=row["tool"],
                effect=row["effect"],
                conditions=tuple(Condition.model_validate(item) for item in row["conditions"]),
            )
            for row in rule_rows
        )
        return Snapshot(revision, servers, {tool.public_name: tool for tool in tools}, rules)

    async def record_decision(
        self,
        event_id: UUID,
        *,
        caller: str,
        caller_name: str | None,
        agent: str | None,
        server: str | None,
        tool: str,
        allowed: bool,
        reason: str,
        rule_id: int | None,
        arguments: dict[str, Any],
        trace_id: str,
    ) -> None:
        """Write the decision before anything is forwarded. A denied call is complete at once."""
        try:
            await self.pool.execute(
                """INSERT INTO audit_events (id, caller, caller_name, agent, server, tool, decision,
                       reason, rule_id, arguments, trace_id, outcome)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)""",
                event_id,
                caller,
                caller_name,
                agent,
                server,
                tool,
                "allow" if allowed else "deny",
                reason,
                rule_id,
                arguments,
                trace_id,
                None if allowed else "refused",
                timeout=3,
            )
        except DATABASE_ERRORS as error:
            raise StoreUnavailable from error

    async def record_outcome(self, event_id: UUID, outcome: str, duration_ms: float) -> None:
        """Complete an allowed call. If this fails, the row stays visibly unfinished."""
        try:
            await self.pool.execute(
                "UPDATE audit_events SET outcome = $2, duration_ms = $3 WHERE id = $1",
                event_id,
                outcome,
                duration_ms,
                timeout=3,
            )
        except DATABASE_ERRORS:
            logger.exception("Could not record the outcome of audit event %s", event_id)
