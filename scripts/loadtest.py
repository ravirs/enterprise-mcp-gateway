"""Release check 9: the gateway adds under 50 ms at p95, at 50 calls per second.

Sends calls at a fixed rate, whether or not earlier ones have finished, first straight to a sample
server and then through the gateway. Run the demo first, and see docs/loadtest.md.
"""

import argparse
import asyncio
import os
import statistics
import time
from contextlib import asynccontextmanager

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from demo.run import CREDENTIAL, GATEWAY, SERVERS, token

LIMIT_MS = 50


@asynccontextmanager
async def connect(url: str, authorization: str):
    limits = httpx2.Limits(max_connections=200, max_keepalive_connections=200)
    async with httpx2.AsyncClient(
        headers={"authorization": authorization}, timeout=30, limits=limits
    ) as http:
        async with Client(streamable_http_client(url, http_client=http), cache=None) as client:
            await client.list_tools()
            yield client


async def measure(client: Client, tool: str, rate: float, seconds: float) -> list[float]:
    times: list[float] = []
    failures = 0

    async def one() -> None:
        nonlocal failures
        started = time.perf_counter()
        try:
            failed = (await client.call_tool(tool, {"page": "refunds"})).is_error
        except Exception:
            failed = True
        failures += failed
        times.append((time.perf_counter() - started) * 1000)

    for _ in range(10):
        await one()
    times.clear()
    start = time.perf_counter()
    async with asyncio.TaskGroup() as group:
        for i in range(int(rate * seconds)):
            await asyncio.sleep(max(0, start + i / rate - time.perf_counter()))
            group.create_task(one())
    if failures:
        raise SystemExit(f"{failures} calls failed, so the timings are not valid")
    return times


def report(name: str, times: list[float]) -> float:
    cuts = statistics.quantiles(times, n=100)
    print(
        f"{name:<8} {len(times):>5} calls   p50 {cuts[49]:6.1f} ms   p95 {cuts[94]:6.1f} ms"
        f"   p99 {cuts[98]:6.1f} ms"
    )
    return cuts[94]


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rate", type=float, default=50)
    parser.add_argument("--seconds", type=float, default=20)
    args = parser.parse_args()
    agent = os.environ.get("LOADTEST_AGENT", "ops-agent")
    async with connect(SERVERS["docs"], CREDENTIAL) as direct:
        base = report("direct", await measure(direct, "read", args.rate, args.seconds))
    async with connect(f"{GATEWAY}/mcp", f"Bearer {await token(agent)}") as gateway:
        through = report("gateway", await measure(gateway, "docs__read", args.rate, args.seconds))
    added = through - base
    print(f"The gateway adds {added:.1f} ms at p95. Limit: {LIMIT_MS} ms.")
    raise SystemExit(0 if added < LIMIT_MS else 1)


if __name__ == "__main__":
    asyncio.run(main())
