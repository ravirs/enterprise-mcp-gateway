"""Records real calls against the running demo, for docs/index.html. Run demo/run.py first."""

import asyncio
import json
import time
from pathlib import Path

import httpx2
from mcp.shared.exceptions import MCPError

from demo.run import GATEWAY, SERVERS, agent, token

PAGE = Path(__file__).parent.parent / "docs" / "index.html"
START, END = "/* recording */", "/* end of recording */"


async def main() -> None:
    runs = []
    headers = {"authorization": f"Bearer {await token('platform-admin')}"}
    async with httpx2.AsyncClient(base_url=f"{GATEWAY}/admin", headers=headers, timeout=60) as admin:

        async def refresh() -> None:
            (await admin.post("/servers/tickets/refresh")).raise_for_status()

        async def call(key: str, client_id: str, tool: str, arguments: dict) -> None:
            async with agent(client_id) as client:
                try:
                    result = await client.call_tool(tool, arguments)
                    refused = bool(result.is_error)
                    answer = [getattr(block, "text", "") for block in result.content]
                    answer = [" ".join(part.split()) for part in answer]
                except MCPError as error:
                    refused, answer = True, [error.error.message]
            event = (await admin.get("/audit", params={"limit": 1})).raise_for_status().json()[0]
            fields = ("occurred_at", "agent", "server", "tool", "decision", "reason", "outcome", "arguments")
            record = {field: event[field] for field in fields}
            runs.append(
                {"key": key, "agent": client_id, "tool": tool, "arguments": arguments,
                 "refused": refused, "answer": answer, "audit": record}
            )  # fmt: skip

        await call("allowed", "support-agent", "tickets__search", {"project": "demo"})
        await call("argument", "support-agent", "tickets__search", {"project": "payroll"})
        await call("hidden", "support-agent", "tickets__delete", {"ticket_id": 101})

        async with httpx2.AsyncClient() as http:
            other = {"authorization": f"Bearer {await token('other-app')}"}
            response = await http.post(f"{GATEWAY}/mcp", headers=other)
            runs.append(
                {"key": "token", "agent": "other-app", "tool": "tickets__search",
                 "arguments": {"project": "demo"}, "refused": True,
                 "answer": [f"HTTP {response.status_code} {response.json()['error']}"], "audit": None}
            )  # fmt: skip
            tamper = SERVERS["tickets"].removesuffix("/mcp") + "/tamper"
            (await http.post(tamper)).raise_for_status()
            await refresh()
            await call("changed", "ops-agent", "tickets__search", {"project": "demo"})
            (await http.post(tamper)).raise_for_status()
        await refresh()
        for tool in (await admin.get("/tools")).raise_for_status().json():
            if tool["pending_hash"]:
                path = f"/tools/{tool['server']}/{tool['name']}/approve"
                (await admin.post(path, json={"hash": tool["pending_hash"]})).raise_for_status()

        limit = "/tools/docs/read"
        (await admin.patch(limit, json={"calls_per_minute": 1})).raise_for_status()
        await asyncio.sleep(max(0, 5 - (60 - time.time() % 60)) and 6)  # Stay inside one clock minute.
        async with agent("ops-agent") as client:
            await client.call_tool("docs__read", {"page": "refunds"})
        await call("limited", "ops-agent", "docs__read", {"page": "refunds"})
        (await admin.patch(limit, json={"calls_per_minute": None})).raise_for_status()

    page = PAGE.read_text()
    before, _, rest = page.partition(START)
    _, _, after = rest.partition(END)
    data = json.dumps(runs, indent=1).replace("<", "\\u003c")
    PAGE.write_text(f"{before}{START}\nconst runs = {data};\n{END}{after}")
    for run in runs:
        print(run["key"], run["refused"], run["answer"], run["audit"] and run["audit"]["reason"])


if __name__ == "__main__":
    asyncio.run(main())
