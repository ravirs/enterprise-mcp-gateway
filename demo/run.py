"""Walks through the gateway with the sample servers. Safe to run more than once."""

import asyncio
import os
from contextlib import asynccontextmanager
from typing import Any

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError

GATEWAY = os.environ.get("MCPGW_URL", "http://localhost:8080")
TOKEN_URL = os.environ.get(
    "MCPGW_TOKEN_URL", "http://localhost:8180/realms/demo/protocol/openid-connect/token"
)
CREDENTIAL = os.environ["DEMO_CREDENTIAL"]
# How the gateway reaches each server, and how this script does.
SERVERS = dict(item.split("=", 1) for item in os.environ["DEMO_SERVERS"].split(","))


def heading(text: str) -> None:
    print(f"\n== {text}")


async def token(client_id: str) -> str:
    async with httpx2.AsyncClient() as http:
        response = await http.post(
            TOKEN_URL,
            data={"grant_type": "client_credentials"},
            auth=(client_id, f"{client_id}-demo-secret"),
        )
        return response.raise_for_status().json()["access_token"]


@asynccontextmanager
async def agent(client_id: str):
    headers = {"authorization": f"Bearer {await token(client_id)}"}
    async with httpx2.AsyncClient(headers=headers, timeout=30) as http:
        transport = streamable_http_client(f"{GATEWAY}/mcp", http_client=http)
        async with Client(transport, cache=None) as client:
            yield client


async def show_call(client: Client, tool: str, arguments: dict[str, Any]) -> None:
    try:
        result = await client.call_tool(tool, arguments)
        answer = " ".join(getattr(block, "text", "") for block in result.content)
        print(f"   {tool} {arguments} -> {'REFUSED: ' if result.is_error else ''}{' '.join(answer.split())}")
    except MCPError as error:
        print(f"   {tool} {arguments} -> REFUSED: {error.error.message}")


async def show_tools(name: str) -> None:
    async with agent(name) as client:
        tools = [tool.name for tool in (await client.list_tools()).tools]
        print(f"   {name}: {', '.join(tools) or 'nothing'}")


async def main() -> None:
    headers = {"authorization": f"Bearer {await token('platform-admin')}"}
    async with httpx2.AsyncClient(base_url=f"{GATEWAY}/admin", headers=headers, timeout=60) as admin:

        async def approve_all() -> None:
            for tool in (await admin.get("/tools")).raise_for_status().json():
                if tool["pending_hash"]:
                    path = f"/tools/{tool['server']}/{tool['name']}/approve"
                    (await admin.post(path, json={"hash": tool["pending_hash"]})).raise_for_status()

        heading("An admin registers three servers, reviews their tools, and sets access rules")
        for name, url in SERVERS.items():
            body = {"name": name, "url": url, "owner": "demo", "auth": {"value": CREDENTIAL}}
            response = await admin.post("/servers", json=body)
            if response.status_code != 409:
                server = response.raise_for_status().json()
                print(f"   {name}: {server['warning'] or 'registered'}")
        await approve_all()
        if not (await admin.get("/rules")).raise_for_status().json():
            only_demo = [{"arg": "project", "op": "eq", "value": "demo"}]
            for rule in (
                {"role": "support", "server": "tickets", "tool": "search", "conditions": only_demo},
                {"role": "ops", "server": "*", "tool": "*"},
            ):
                (await admin.post("/rules", json={**rule, "effect": "allow"})).raise_for_status()

        heading("Each agent sees only the tools its role allows")
        await show_tools("support-agent")
        await show_tools("ops-agent")

        heading("The support agent may search one project, and nothing else")
        async with agent("support-agent") as client:
            await show_call(client, "tickets__search", {"project": "demo"})
            await show_call(client, "tickets__search", {"project": "payroll"})
            await show_call(client, "tickets__delete", {"ticket_id": 101})

        heading("One URL reaches all three servers")
        async with agent("ops-agent") as client:
            await show_call(client, "orders__find", {"status": "shipped"})
            await show_call(client, "docs__read", {"page": "refunds"})

        heading("A token meant for another application is rejected")
        async with httpx2.AsyncClient() as http:
            other = {"authorization": f"Bearer {await token('other-app')}"}
            print(f"   HTTP {(await http.post(f'{GATEWAY}/mcp', headers=other)).status_code}")

        heading("The tickets server changes a tool's description, so the gateway blocks that tool")
        async with httpx2.AsyncClient() as http:
            tamper = SERVERS["tickets"].removesuffix("/mcp") + "/tamper"
            (await http.post(tamper)).raise_for_status()
            (await admin.post("/servers/tickets/refresh")).raise_for_status()
            await show_tools("ops-agent")
            (await http.post(tamper)).raise_for_status()
        (await admin.post("/servers/tickets/refresh")).raise_for_status()
        await approve_all()
        print("   Restored and approved again:")
        await show_tools("ops-agent")

        heading("Every call is in the audit log")
        for event in reversed((await admin.get("/audit", params={"limit": 5})).raise_for_status().json()):
            print(
                f"   {event['occurred_at'][11:19]}  {event['agent']:<14} {event['server']}/{event['tool']:<8}"
                f" {event['decision']:<6} {event['reason']:<17} {event['outcome']:<8} {event['arguments']}"
            )


if __name__ == "__main__":
    asyncio.run(main())
