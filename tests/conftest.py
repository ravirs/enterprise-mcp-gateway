"""Real gateways, Postgres and Redis, talking HTTP. Only the identity provider is a stand-in.

Needs MCPGW_TEST_POSTGRES (a superuser URL) and MCPGW_TEST_REDIS.
"""

import asyncio
import os
import socket
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from uuid import uuid4

import asyncpg
import httpx2
import jwt
import pytest
import uvicorn
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from redis.asyncio import Redis
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from mcpgw.app import build, configure_telemetry
from mcpgw.config import Settings

POSTGRES = os.environ.get("MCPGW_TEST_POSTGRES", "postgresql://postgres@127.0.0.1:55432/postgres")
# Each parallel test worker gets its own Redis database, emptied before every test.
WORKER = int(os.environ.get("PYTEST_XDIST_WORKER", "gw0").removeprefix("gw"))
REDIS = f"{os.environ.get('MCPGW_TEST_REDIS', 'redis://127.0.0.1:56379')}/{WORKER % 16}"
UPSTREAM_SECRET = "Bearer upstream-secret"

configure_telemetry()


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@asynccontextmanager
async def serve(app, port: int):
    server = uvicorn.Server(uvicorn.Config(app, port=port, log_config=None, access_log=False))
    server.install_signal_handlers = lambda: None
    task = asyncio.create_task(server.serve())
    while not server.started:
        if task.done():
            task.result()
            raise RuntimeError("server stopped early")
        await asyncio.sleep(0.01)
    try:
        yield
    finally:
        server.should_exit = True
        await task


class Idp:
    """Signs tokens and serves the matching public key."""

    def __init__(self, port: int) -> None:
        self.issuer = f"http://127.0.0.1:{port}"
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.app = Starlette(
            routes=[
                Route("/.well-known/openid-configuration", self._discovery),
                Route("/keys", self._keys),
            ]
        )

    async def _discovery(self, request):
        return JSONResponse({"issuer": self.issuer, "jwks_uri": f"{self.issuer}/keys"})

    async def _keys(self, request):
        public = jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
        return JSONResponse({"keys": [{**public, "kid": "k1", "use": "sig", "alg": "RS256"}]})

    def token(self, audience: str, *roles: str, sub: str = "user-1", key=None, **claims) -> str:
        payload = {
            "iss": self.issuer,
            "aud": audience,
            "sub": sub,
            "azp": "test-agent",
            "exp": int(time.time()) + 300,
            "preferred_username": f"{sub}-name",
            "realm_access": {"roles": list(roles)},
            **claims,
        }
        payload = {name: value for name, value in payload.items() if value is not None}
        return jwt.encode(payload, key or self.key, algorithm="RS256", headers={"kid": "k1"})


@dataclass
class Upstream:
    """A sample MCP server that remembers every request it receives."""

    url: str
    server: MCPServer
    requests: list[dict] = field(default_factory=list)
    calls: list[tuple] = field(default_factory=list)

    def describe(self, tool: str, description: str) -> None:
        self.server._tool_manager.get_tool(tool).description = description


@asynccontextmanager
async def run_upstream(legacy_only: bool = False):
    port = free_port()
    server = MCPServer("sample")
    upstream = Upstream(f"http://127.0.0.1:{port}/mcp", server)

    @server.tool()
    def search(project: str, text: str = "") -> dict[str, str | int]:
        """Search tickets."""
        upstream.calls.append(("search", project))
        return {"project": project, "found": 2}

    @server.tool()
    def delete(ticket_id: int) -> str:
        """Delete a ticket."""
        upstream.calls.append(("delete", ticket_id))
        return "deleted"

    @server.tool()
    def broken() -> str:
        """Always fails."""
        raise ValueError("no luck")

    @server.tool()
    async def slow() -> str:
        """Takes 5 seconds."""
        await asyncio.sleep(5)
        return "done"

    inner = server.streamable_http_app(
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    async def app(scope, receive, send):
        if scope["type"] == "http":
            headers = {k.decode(): v.decode() for k, v in scope["headers"]}
            upstream.requests.append(headers)
            if headers.get("authorization") != UPSTREAM_SECRET:
                return await JSONResponse({"error": "no"}, 401)(scope, receive, send)
            if legacy_only and headers.get("mcp-protocol-version", "").startswith("2026"):
                return await JSONResponse({"error": "bad version"}, 400)(scope, receive, send)
        await inner(scope, receive, send)

    async with serve(app, port):
        yield upstream


class World:
    """One database, one identity provider, and as many gateways as a test starts."""

    def __init__(self, idp: Idp, database_url: str) -> None:
        self.idp = idp
        self.database_url = database_url
        self.redis_url = REDIS
        self.key = Fernet.generate_key().decode()
        self.audience = "http://gateway.test/mcp"
        self.urls: list[str] = []

    @asynccontextmanager
    async def gateway(self, **overrides):
        port = free_port()
        settings = Settings(
            **{
                "public_url": "http://gateway.test",
                "extra_allowed_hosts": f"127.0.0.1:{port}",
                "database_url": self.database_url,
                "redis_url": self.redis_url,
                "issuer": self.idp.issuer,
                "encryption_keys": self.key,
                "internal_hosts": "127.0.0.1",
                "refresh_seconds": 3600,
                **overrides,
            }
        )
        ready, stop = asyncio.Event(), asyncio.Event()

        async def run() -> None:
            # Its own task, because pytest may enter and leave a fixture in different ones.
            async with build(settings) as app, serve(app, port):
                ready.set()
                await stop.wait()

        task = asyncio.create_task(run())
        await asyncio.wait({task, asyncio.create_task(ready.wait())}, return_when=asyncio.FIRST_COMPLETED)
        if task.done():
            task.result()
        self.urls.append(f"http://127.0.0.1:{port}")
        try:
            yield self.urls[-1]
        finally:
            stop.set()
            await task

    def token(self, *roles: str, **claims) -> str:
        return self.idp.token(claims.pop("audience", self.audience), *roles, **claims)

    @asynccontextmanager
    async def agent(self, *roles: str, gateway: int = 0, mode: str = "auto", **claims):
        headers = {"authorization": f"Bearer {self.token(*roles, **claims)}"}
        async with httpx2.AsyncClient(headers=headers, timeout=20) as http:
            transport = streamable_http_client(
                f"{self.urls[gateway]}/mcp", http_client=http, keep_open_on_network_error=True
            )
            async with Client(transport, mode=mode, cache=None) as client:
                yield client

    async def admin(
        self, method: str, path: str, expect: int | None = None, roles=("mcpgw-admin",), **kwargs
    ):
        async with httpx2.AsyncClient(base_url=self.urls[0], timeout=20) as http:
            headers = {"authorization": f"Bearer {self.token(*roles, sub='admin-1')}"}
            response = await http.request(method, f"/admin{path}", headers=headers, **kwargs)
        if expect is None:
            assert response.is_success, response.text
        else:
            assert response.status_code == expect, response.text
        return response.json() if response.content else None

    async def register(self, name: str, upstream: Upstream, approve: bool = True, **extra) -> dict:
        body = {"name": name, "url": upstream.url, "owner": "platform", "auth": {"value": UPSTREAM_SECRET}}
        server = await self.admin("POST", "/servers", json={**body, **extra})
        if approve:
            await self.approve_all(name)
        return server

    async def approve_all(self, server: str) -> None:
        for tool in await self.admin("GET", f"/tools?server={server}"):
            if tool["pending_hash"]:
                path = f"/tools/{server}/{tool['name']}/approve"
                await self.admin("POST", path, json={"hash": tool["pending_hash"]})

    async def rule(self, effect: str, role: str, tool: str, *conditions: dict) -> dict:
        server, _, name = tool.partition("/")
        body = {"role": role, "server": server, "tool": name, "effect": effect, "conditions": conditions}
        return await self.admin("POST", "/rules", json=body)

    async def audit(self, **params) -> list[dict]:
        return await self.admin("GET", "/audit", params=params)


@pytest.fixture
async def world():
    async with Redis.from_url(REDIS) as redis:
        await redis.flushdb()
    name = f"mcpgw_{uuid4().hex}"
    control = await asyncpg.connect(POSTGRES)
    await control.execute(f"CREATE DATABASE {name}")
    port = free_port()
    idp = Idp(port)
    try:
        async with serve(idp.app, port):
            yield World(idp, POSTGRES.rsplit("/", 1)[0] + f"/{name}")
    finally:
        await control.execute(f"DROP DATABASE {name} WITH (FORCE)")
        await control.close()


@pytest.fixture
async def upstream():
    async with run_upstream() as running:
        yield running


def text(result) -> str:
    return "\n".join(block.text for block in result.content)
