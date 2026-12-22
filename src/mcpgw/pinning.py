"""Compares live tool definitions with approved ones, and blocks any tool that changed."""

import asyncio
import hashlib
import json
import logging
import re
from typing import Any

from mcpgw.store import DATABASE_ERRORS, Server, Store, StoreUnavailable
from mcpgw.upstream import Upstreams

logger = logging.getLogger(__name__)

REFRESH_LOCK = 7_310_002
TOOL_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
MAX_DEFINITION_BYTES = 256 * 1024


class RefreshError(Exception):
    """The server's tools could not be read."""


def definition_hash(definition: dict[str, Any]) -> str:
    """Hash the whole definition: name, description, schemas, annotations and anything else in it."""
    canonical = json.dumps(definition, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


class Pinner:
    def __init__(self, store: Store, upstreams: Upstreams, interval: float) -> None:
        self._store = store
        self._upstreams = upstreams
        self._interval = interval

    async def run(self) -> None:
        """Check every enabled server on a timer. One gateway instance does this at a time."""
        while True:
            try:
                async with self._store.pool.acquire() as connection:
                    if await connection.fetchval("SELECT pg_try_advisory_lock($1)", REFRESH_LOCK):
                        try:
                            await self._refresh_all()
                        finally:
                            await connection.execute("SELECT pg_advisory_unlock($1)", REFRESH_LOCK)
            except (StoreUnavailable, *DATABASE_ERRORS):
                logger.warning("Skipped a tool check: the database is unavailable")
            except Exception:
                logger.exception("A tool check failed")
            await asyncio.sleep(self._interval)

    async def _refresh_all(self) -> None:
        snapshot = await self._store.snapshot()
        enabled = [server for server in snapshot.servers.values() if server.enabled]
        results = await asyncio.gather(*(self.refresh(server) for server in enabled), return_exceptions=True)
        for server, result in zip(enabled, results, strict=True):
            if isinstance(result, Exception):
                logger.warning("Tool check failed for server %s: %s", server.name, result)

    async def refresh(self, server: Server) -> None:
        try:
            protocol, definitions = await self._upstreams.list_tools(server)
        except Exception as error:
            reason = type(error).__name__
            logger.warning("Could not list tools on %s", server.name, exc_info=True)
            await self._store.pool.execute(
                "UPDATE servers SET last_checked_at = now(), last_error = $2 WHERE name = $1",
                server.name,
                reason,
            )
            raise RefreshError(f"could not read tools from {server.name}: {reason}") from error
        await self._save(server, protocol, definitions)

    async def _save(self, server: Server, protocol: str, definitions: list[dict[str, Any]]) -> None:
        live: dict[str, tuple[str, dict[str, Any]]] = {}
        skipped = 0
        for definition in definitions:
            name = definition["name"]
            size = len(json.dumps(definition))
            if not TOOL_NAME.fullmatch(name) or size > MAX_DEFINITION_BYTES or name in live:
                skipped += 1
                continue
            live[name] = (definition_hash(definition), definition)
        note = f"{skipped} tools skipped: invalid or repeated name, or too large" if skipped else None

        async with self._store.pool.acquire() as connection, connection.transaction():
            row = await connection.fetchrow(
                "SELECT url, protocol FROM servers WHERE name = $1 FOR UPDATE", server.name
            )
            if row is None or row["url"] != server.url:
                return  # The server was edited during the check, so these results are out of date.
            await connection.execute(
                "UPDATE servers SET last_checked_at = now(), last_error = $2 WHERE name = $1",
                server.name,
                note,
            )
            if row["protocol"] != protocol:
                await connection.execute(
                    "UPDATE servers SET protocol = $2 WHERE name = $1", server.name, protocol
                )
            known = {
                row["name"]: row
                for row in await connection.fetch("SELECT * FROM tools WHERE server = $1", server.name)
            }
            for name, (digest, definition) in live.items():
                tool = known.get(name)
                if tool is None:
                    await connection.execute(
                        """INSERT INTO tools (server, name, status, pending_definition, pending_hash)
                           VALUES ($1, $2, 'pending', $3, $4)""",
                        server.name,
                        name,
                        definition,
                        digest,
                    )
                    continue
                if tool["status"] == "approved" and tool["hash"] == digest:
                    if not tool["present"]:
                        await self._set_present(connection, server.name, name, True)
                    continue
                if tool["pending_hash"] == digest and tool["present"]:
                    continue
                if tool["status"] == "approved":
                    logger.warning("Blocked %s on %s: its definition changed", name, server.name)
                # A blocked tool stays blocked, even if it changes back, until an admin approves it.
                await connection.execute(
                    """UPDATE tools SET pending_definition = $3, pending_hash = $4, present = true,
                           status = CASE status WHEN 'approved' THEN 'blocked' ELSE status END
                       WHERE server = $1 AND name = $2""",
                    server.name,
                    name,
                    definition,
                    digest,
                )
            for name, tool in known.items():
                if name not in live and tool["present"]:
                    await self._set_present(connection, server.name, name, False)

    @staticmethod
    async def _set_present(connection: Any, server: str, name: str, present: bool) -> None:
        await connection.execute(
            "UPDATE tools SET present = $3 WHERE server = $1 AND name = $2", server, name, present
        )
