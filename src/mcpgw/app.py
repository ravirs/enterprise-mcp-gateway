"""Puts the gateway together as one ASGI application."""

import asyncio
import contextlib
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx2
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from mcp.server.auth.settings import AuthSettings
from mcp.server.transport_security import TransportSecuritySettings
from opentelemetry import metrics, trace
from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from redis.asyncio import Redis
from redis.exceptions import RedisError

from mcpgw.admin import build_router
from mcpgw.auth import TokenVerifier
from mcpgw.config import Settings
from mcpgw.credentials import CredentialBox
from mcpgw.gateway import Gateway
from mcpgw.limits import RateLimiter
from mcpgw.pinning import Pinner
from mcpgw.store import DATABASE_ERRORS, Store, StoreUnavailable
from mcpgw.upstream import Upstreams


def configure_telemetry() -> None:
    """Always create trace ids, for the audit log. Export only when an OTLP endpoint is set."""
    resource = Resource.create({"service.name": os.environ.get("OTEL_SERVICE_NAME", "mcp-gateway")})
    tracing = TracerProvider(resource=resource)
    readers = []
    if os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"):
        tracing.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
        readers.append(PeriodicExportingMetricReader(OTLPMetricExporter()))
    trace.set_tracer_provider(tracing)
    metrics.set_meter_provider(MeterProvider(resource=resource, metric_readers=readers))


@asynccontextmanager
async def build(settings: Settings) -> AsyncIterator[FastAPI]:
    """Connect to Postgres and Redis, and yield an application that is ready to serve."""
    box = CredentialBox(settings.encryption_key_list)
    store = await Store.connect(settings.database_url)
    redis = Redis.from_url(settings.redis_url, socket_timeout=2, socket_connect_timeout=2)
    upstreams = Upstreams(box, settings.internal_host_set, settings.max_response_bytes)
    async with httpx2.AsyncClient(timeout=5) as idp:
        verifier = TokenVerifier(settings, idp)
        limiter = RateLimiter(redis)
        gateway = Gateway(store, upstreams, limiter, verifier, settings.caller_calls_per_minute)
        pinner = Pinner(store, upstreams, settings.refresh_seconds)
        mcp_app = gateway.server.streamable_http_app(
            json_response=True,
            stateless_http=True,
            # Validated from text, because AnyHttpUrl(...) would add a slash to an issuer without a path.
            auth=AuthSettings.model_validate(
                {
                    "issuer_url": settings.issuer,
                    "resource_server_url": settings.resource,
                    "validate_token_resource": False,  # TokenVerifier checks the audience.
                }
            ),
            token_verifier=verifier,
            transport_security=TransportSecuritySettings(
                enable_dns_rebinding_protection=True,
                allowed_hosts=settings.allowed_hosts,
                allowed_origins=[settings.public_url.rstrip("/")],
            ),
        )

        app = FastAPI(title="MCP Gateway", docs_url=None, redoc_url=None, openapi_url=None)
        app.include_router(build_router(settings, store, verifier, box, pinner))

        async def unavailable(request: Request, error: Exception) -> Response:
            return JSONResponse({"detail": "The database is unavailable"}, 503)

        app.add_exception_handler(StoreUnavailable, unavailable)
        app.add_exception_handler(OSError, unavailable)

        @app.get("/healthz")
        async def healthz() -> dict[str, str]:
            return {"status": "ok"}

        @app.get("/readyz")
        async def readyz() -> Response:
            try:
                await store.pool.fetchval("SELECT 1", timeout=2)
                await redis.ping()
            except (*DATABASE_ERRORS, RedisError):
                return JSONResponse({"status": "unavailable"}, 503)
            return JSONResponse({"status": "ready"})

        app.mount("/", mcp_app)

        async with gateway.server.session_manager.run():
            checker = asyncio.create_task(pinner.run())
            try:
                yield app
            finally:
                checker.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await checker
                await upstreams.close()
                await redis.aclose()
                await store.close()
