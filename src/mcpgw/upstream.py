"""Calls to registered MCP servers, made with the gateway's own credentials."""

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.types import CallToolResult, Implementation
from mcp.types.version import LATEST_MODERN_VERSION, MODERN_PROTOCOL_VERSIONS

from mcpgw.credentials import CredentialBox
from mcpgw.egress import GuardedTransport
from mcpgw.store import Server

logger = logging.getLogger(__name__)

CLIENT_INFO = Implementation(name="mcp-gateway", version="0.1.0")
MAX_LIST_PAGES = 50

_ConnectionKey = tuple[str, str | None, bytes | None]


class Upstreams:
    """Keeps one HTTP connection pool per server and opens a light MCP client for each call.

    Under MCP 2026-07-28 opening a client costs no extra request, because there is no handshake.
    Older servers need an `initialize` round trip each time.
    """

    def __init__(self, box: CredentialBox, internal_hosts: frozenset[str], max_response_bytes: int) -> None:
        self._box = box
        self._internal_hosts = internal_hosts
        self._max_response_bytes = max_response_bytes
        self._http: dict[str, tuple[_ConnectionKey, httpx2.AsyncClient]] = {}
        self._closing: set[asyncio.Task[None]] = set()

    def _http_client(self, server: Server) -> httpx2.AsyncClient:
        key = (server.url, server.auth_header, server.credential)
        current = self._http.get(server.name)
        if current is not None and current[0] == key:
            return current[1]
        headers = {}
        if server.auth_header and server.credential:
            headers[server.auth_header] = self._box.open(server.credential)
        client = httpx2.AsyncClient(
            headers=headers,
            timeout=httpx2.Timeout(10, read=None),  # The call's own deadline limits reads.
            transport=GuardedTransport(self._internal_hosts, self._max_response_bytes),
            trust_env=False,
        )
        self._http[server.name] = (key, client)
        if current is not None:
            task = asyncio.create_task(self._retire(current[1]))
            self._closing.add(task)
            task.add_done_callback(self._closing.discard)
        return client

    @staticmethod
    async def _retire(client: httpx2.AsyncClient) -> None:
        await asyncio.sleep(60)  # Lets calls already in flight finish.
        await client.aclose()

    @asynccontextmanager
    async def _connect(self, server: Server, mode: str) -> AsyncIterator[Client]:
        transport = streamable_http_client(
            server.url, http_client=self._http_client(server), keep_open_on_network_error=True
        )
        client = Client(
            transport, mode=mode, client_info=CLIENT_INFO, cache=None, validate_tool_results=False
        )
        async with client:
            yield client

    async def call(self, server: Server, tool: str, arguments: dict[str, Any]) -> CallToolResult:
        modes = {"modern": LATEST_MODERN_VERSION, "legacy": "legacy"}
        async with asyncio.timeout(server.timeout_seconds):
            async with self._connect(server, modes.get(server.protocol or "", "auto")) as client:
                return await client.call_tool(tool, arguments)

    async def list_tools(self, server: Server) -> tuple[str, list[dict[str, Any]]]:
        """Return the protocol generation the server speaks and its live tool definitions."""
        async with asyncio.timeout(server.timeout_seconds):
            async with self._connect(server, "auto") as client:
                definitions: list[dict[str, Any]] = []
                cursor: str | None = None
                for _ in range(MAX_LIST_PAGES):
                    page = await client.list_tools(cursor=cursor)
                    definitions += [
                        tool.model_dump(mode="json", by_alias=True, exclude_none=True) for tool in page.tools
                    ]
                    cursor = page.next_cursor
                    if cursor is None:
                        break
                else:
                    raise ValueError("the server's tool list never ends")
                modern = client.protocol_version in MODERN_PROTOCOL_VERSIONS
                return ("modern" if modern else "legacy"), definitions

    async def close(self) -> None:
        for task in self._closing:
            task.cancel()
        for _, client in self._http.values():
            await client.aclose()
