import asyncio
import json
import shutil
from contextlib import asynccontextmanager

import httpx2
import pytest
from cryptography.fernet import Fernet
from mcp.shared.exceptions import MCPError

from mcpgw.credentials import CredentialBox, CredentialError
from mcpgw.egress import check_url, is_public
from tests.conftest import UPSTREAM_SECRET, free_port, run_upstream, text


@pytest.fixture
async def gateway(world, upstream):
    async with world.gateway() as url:
        await world.register("tickets", upstream)
        await world.rule("allow", "ops", "*/*")
        yield url


async def test_audit_record_of_an_allowed_call(world, gateway):
    await world.admin("PATCH", "/tools/tickets/search", json={"audit_fields": ["project"]})
    async with world.agent("ops") as agent:
        await agent.call_tool("tickets__search", {"project": "demo", "text": "secret", "odd\0name": 1})
    [event] = await world.audit(caller="user-1-name", decision="allow")
    assert event["arguments"] == {"project": "demo", "text": "[redacted]", "[undeclared fields]": 1}
    assert event["outcome"] == "ok" and event["duration_ms"] > 0
    assert event["rule_id"] and len(event["trace_id"]) == 32 and int(event["trace_id"], 16)


async def test_audit_rows_cannot_be_rewritten(world, gateway):
    import asyncpg

    async with world.agent("ops") as agent:
        await agent.call_tool("tickets__search", {"project": "demo"})
    owner = await asyncpg.connect(world.database_url)
    for statement in ("UPDATE audit_events SET caller = 'x'", "DELETE FROM audit_events"):
        with pytest.raises(asyncpg.RaiseError, match="cannot be changed"):
            await owner.execute(statement)
    await owner.close()


async def test_awkward_tool_names_and_values_are_still_recorded(world, gateway):
    await world.admin("PATCH", "/tools/tickets/search", json={"audit_fields": ["project"]})
    async with world.agent("ops") as agent:
        for name in ("nul\0name", "x" * 5000):
            with pytest.raises(MCPError):
                await agent.call_tool(name, {})
        await agent.call_tool("tickets__search", {"project": "a\0b"})
    allowed, long, nul = await world.audit()
    assert allowed["arguments"]["project"] == "a\ufffdb"
    assert len(long["tool"]) == 200 and nul["tool"] == "nul\ufffdname"


async def test_errors_and_timeouts(world, gateway, upstream):
    async with world.agent("ops") as agent:
        failed = await agent.call_tool("tickets__broken", {})
        assert failed.is_error and "Error executing tool broken" in text(failed)
        await world.admin("PATCH", "/servers/tickets", json={"timeout_seconds": 0.3})
        slow = await agent.call_tool("tickets__slow", {})
        assert slow.is_error and "0.3 seconds" in text(slow)
    assert [event["outcome"] for event in await world.audit()] == ["timeout", "tool_error"]


async def test_server_that_goes_away(world):
    async with world.gateway():
        async with run_upstream() as upstream:
            await world.register("tickets", upstream)
            await world.rule("allow", "ops", "*/*")
        async with world.agent("ops") as agent:
            gone = await agent.call_tool("tickets__search", {"project": "demo"})
        [event] = await world.audit()
        assert gone.is_error and event["id"] in text(gone) and "127.0.0.1" not in text(gone)
        assert event["outcome"] == "upstream_error"
        server = await world.admin("POST", "/servers/tickets/refresh")
        assert "could not read tools" in server["warning"] and server["last_error"]


async def test_argument_conditions(world, upstream):
    async with world.gateway():
        await world.register("tickets", upstream)
        await world.rule(
            "allow", "support", "tickets/search", {"arg": "project", "op": "eq", "value": "demo"}
        )
        async with world.agent("support") as agent:
            assert [tool.name for tool in (await agent.list_tools()).tools] == ["tickets__search"]
            assert not (await agent.call_tool("tickets__search", {"project": "demo"})).is_error
            refused = await agent.call_tool("tickets__search", {"project": "payroll"})
            assert refused.is_error and "access rule" in text(refused)
    assert upstream.calls == [("search", "demo")]


async def test_rate_limits_are_shared_between_instances(world, gateway):
    await world.admin("PATCH", "/tools/tickets/search", json={"calls_per_minute": 4})
    async with world.gateway(), world.agent("ops") as first, world.agent("ops", gateway=1) as second:
        # A minute boundary may fall inside the burst and allow a second set of four, never a third.
        results = await asyncio.gather(
            *(
                agent.call_tool("tickets__search", {"project": "x"})
                for agent in (first, second)
                for _ in range(10)
            )
        )
        passed = sum(not result.is_error for result in results)
        assert passed in (4, 8)
        assert not (await first.call_tool("tickets__delete", {"ticket_id": 1})).is_error
    async with world.agent("ops", sub="user-2") as other:
        assert not (await other.call_tool("tickets__search", {"project": "x"})).is_error


async def test_no_redis_means_no_calls(world, upstream):
    world.redis_url = f"redis://127.0.0.1:{free_port()}/0"
    async with world.gateway() as url:
        await world.register("tickets", upstream)
        await world.rule("allow", "ops", "*/*")
        async with world.agent("ops") as agent:
            with pytest.raises(MCPError, match="temporarily unavailable"):
                await agent.call_tool("tickets__search", {"project": "demo"})
        async with httpx2.AsyncClient(base_url=url) as http:
            assert (await http.get("/readyz")).status_code == 503
    assert upstream.calls == []


async def test_admin_api_needs_the_admin_role(world, gateway):
    await world.admin("GET", "/servers", expect=403, roles=("ops",))
    await world.admin("POST", "/rules", expect=403, roles=("ops",), json={})


async def test_credentials_are_never_returned(world, gateway):
    import asyncpg

    servers = await world.admin("GET", "/servers")
    events = await world.admin("GET", "/events")
    assert servers[0]["has_credential"] is True
    assert "upstream-secret" not in json.dumps([servers, events])
    owner = await asyncpg.connect(world.database_url)
    sealed = await owner.fetchval("SELECT credential FROM servers")
    assert b"upstream-secret" not in sealed
    await owner.close()


async def test_moving_a_server_requires_its_credential_again(world, gateway):
    async with run_upstream() as other:
        await world.admin("PATCH", "/servers/tickets", expect=422, json={"url": other.url})
        await world.admin(
            "PATCH", "/servers/tickets", json={"url": other.url, "auth": {"value": UPSTREAM_SECRET}}
        )
        async with world.agent("ops") as agent:
            await agent.call_tool("tickets__search", {"project": "moved"})
        assert other.calls == [("search", "moved")]


async def test_wrong_credential_is_reported(world, upstream):
    async with world.gateway():
        server = await world.register("tickets", upstream, approve=False, auth={"value": "Bearer wrong"})
        assert server["warning"]


@pytest.mark.parametrize(
    "change",
    [
        {"name": "has__underscores"},
        {"name": "Upper"},
        {"url": "http://example.com/mcp"},
        {"url": "https://user:pw@example.com/mcp"},
        {"url": "file:///etc/passwd"},
        {"auth": {"header": "host", "value": "x"}},
        {"auth": {"value": "a\r\nb: c"}},
    ],
)
async def test_bad_registrations_are_rejected(world, change):
    async with world.gateway():
        body = {"name": "docs", "url": "https://example.com/mcp", "owner": "me", **change}
        await world.admin("POST", "/servers", expect=422, json=body)


@pytest.mark.parametrize("role", ["support", "ops"])
async def test_removing_a_rule_applies_to_the_next_call(world, gateway, role):
    rule = await world.rule("allow", "support", "tickets/search")
    async with world.agent(role) as agent:
        await agent.call_tool("tickets__search", {"project": "demo"})
        for item in await world.admin("GET", "/rules"):
            await world.admin("DELETE", f"/rules/{item['id']}")
        with pytest.raises(MCPError):
            await agent.call_tool("tickets__search", {"project": "demo"})
    assert rule["id"]


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("93.184.215.14", True),
        ("2606:2800:21f:cb07:6820:80da:af6b:8b2c", True),
        ("127.0.0.1", False),
        ("10.0.0.1", False),
        ("169.254.169.254", False),
        ("100.64.0.1", False),
        ("0.0.0.0", False),
        ("::1", False),
        ("::ffff:169.254.169.254", False),
        ("64:ff9b::a9fe:a9fe", False),
        ("2002:a9fe:a9fe::1", False),
        ("fe80::1%eth0", False),
        ("fd00::1", False),
        ("224.0.0.1", False),
    ],
)
def test_private_addresses(address, expected):
    assert is_public(address) is expected


async def test_public_looking_name_for_a_private_address_is_blocked(world, upstream, caplog):
    # "localhost" passes URL checks over https, but resolves to a loopback address.
    check_url("https://localhost/mcp", frozenset())
    async with world.gateway():
        body = {"name": "sneaky", "url": "https://localhost/mcp", "owner": "me"}
        server = await world.admin("POST", "/servers", json=body)
        assert server["warning"] and "does not resolve to a public address" in caplog.text


async def test_responses_that_are_too_large_are_dropped(world, upstream):
    @upstream.server.tool()
    def huge() -> str:
        """Too big."""
        return "x" * 200_000

    async with world.gateway(max_response_bytes=100_000):
        await world.register("tickets", upstream)
        await world.rule("allow", "ops", "*/*")
        async with world.agent("ops") as agent:
            result = await agent.call_tool("tickets__huge", {})
            assert result.is_error and len(text(result)) < 200


def test_key_rotation():
    old, new = Fernet.generate_key().decode(), Fernet.generate_key().decode()
    sealed = CredentialBox([old]).seal("s")
    assert CredentialBox([new, old]).open(sealed) == "s"
    with pytest.raises(CredentialError):
        CredentialBox([new]).open(sealed)


# Older protocol versions


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
async def test_agents_on_either_protocol(world, gateway, mode):
    async with world.agent("ops", mode=mode) as agent:
        assert len((await agent.list_tools()).tools) == 4
        result = await agent.call_tool("tickets__search", {"project": "demo"})
        assert result.structured_content == {"project": "demo", "found": 2}


async def test_older_server(world):
    async with run_upstream(legacy_only=True) as upstream, world.gateway():
        server = await world.register("old", upstream)
        assert server["protocol"] == "legacy"
        await world.rule("allow", "ops", "*/*")
        async with world.agent("ops") as agent:
            assert not (await agent.call_tool("old__search", {"project": "demo"})).is_error


OLD_SERVER = """
import sys
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("old", port=int(sys.argv[1]))
@mcp.tool()
def add(a: int, b: int) -> int:
    "Add two numbers."
    return a + b
mcp.run(transport="streamable-http")
"""
OLD_AGENT = """
import asyncio, sys
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
async def main():
    headers = {"authorization": "Bearer " + sys.argv[2]}
    async with streamablehttp_client(sys.argv[1], headers=headers) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            print([tool.name for tool in (await session.list_tools()).tools])
            print((await session.call_tool("old__add", {"a": 2, "b": 3})).content[0].text)
asyncio.run(main())
"""


@asynccontextmanager
async def old_sdk(code: str, *args: str):
    """Run code against version 1 of the MCP SDK, which only knows the older protocol."""
    process = await asyncio.create_subprocess_exec(
        *("uv", "run", "--isolated", "--no-project", "--with", "mcp<2", "python", "-c", code, *args),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        yield process
    finally:
        if process.returncode is None:
            process.terminate()
        await process.wait()


@pytest.mark.skipif(not shutil.which("uv"), reason="needs uv to install the older SDK")
async def test_with_the_previous_sdk_on_both_sides(world):
    port = free_port()
    async with world.gateway() as url, old_sdk(OLD_SERVER, str(port)):
        async with asyncio.timeout(60), httpx2.AsyncClient() as http:
            while True:
                try:
                    await http.get(f"http://127.0.0.1:{port}/mcp")
                    break
                except httpx2.TransportError:
                    await asyncio.sleep(0.1)
        body = {"name": "old", "url": f"http://127.0.0.1:{port}/mcp", "owner": "me"}
        assert (await world.admin("POST", "/servers", json=body))["protocol"] == "legacy"
        await world.approve_all("old")
        await world.rule("allow", "ops", "*/*")
        async with old_sdk(OLD_AGENT, f"{url}/mcp", world.token("ops")) as agent:
            output, errors = await agent.communicate()
        assert output.decode().split() == ["['old__add']", "5"], errors.decode()
