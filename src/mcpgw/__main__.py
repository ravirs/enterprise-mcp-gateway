"""Runs the gateway: `python -m mcpgw`."""

import asyncio
import logging
import os

import uvicorn

from mcpgw.app import build, configure_telemetry
from mcpgw.config import Settings


async def serve() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"), format="%(levelname)s %(name)s %(message)s"
    )
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    configure_telemetry()
    async with build(Settings()) as app:
        config = uvicorn.Config(
            app,
            host=os.environ.get("HOST", "127.0.0.1"),
            port=int(os.environ.get("PORT", "8080")),
            access_log=False,
            log_config=None,
        )
        await uvicorn.Server(config).serve()


if __name__ == "__main__":
    asyncio.run(serve())
