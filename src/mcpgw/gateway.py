"""The MCP side of the gateway: what an agent can list, and what happens when it calls a tool."""

import asyncio
import logging
import time
from collections.abc import Mapping
from typing import Any
from uuid import uuid4

from mcp.server import Server as McpServer
from mcp.server.context import ServerRequestContext
from mcp.shared.exceptions import ConnectionClosedError, MCPError
from mcp.types import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    PaginatedRequestParams,
    TextContent,
)
from mcp.types import Tool as McpTool
from opentelemetry import metrics, trace

from mcpgw.auth import Identity, TokenVerifier
from mcpgw.limits import LimiterUnavailable, RateLimiter
from mcpgw.policy import Decision, evaluate, may_list
from mcpgw.store import Snapshot, Store, StoreUnavailable, Tool
from mcpgw.upstream import Upstreams

logger = logging.getLogger(__name__)
meter = metrics.get_meter("mcpgw")
calls = meter.create_counter("mcpgw.tool_calls", description="Tool calls by decision and outcome")
durations = meter.create_histogram("mcpgw.tool_call.duration", unit="ms")
upstream_durations = meter.create_histogram("mcpgw.upstream.duration", unit="ms")

LIST_TTL_MS = 5_000
MAX_LOGGED_NAME = 200
# Errors about the caller's request that the server itself reported, and that are safe to pass on.
PASSED_ON = {INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND}


def _clean(value: Any) -> Any:
    """Remove NUL characters and lone surrogates, which Postgres cannot store."""
    if isinstance(value, str):
        return value.replace("\0", "\ufffd").encode("utf-8", "replace").decode()
    if isinstance(value, dict):
        return {_clean(key): _clean(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_clean(item) for item in value]
    if isinstance(value, float) and value - value != 0:
        return str(value)  # NaN and infinity are not valid JSON.
    return value


def redact(arguments: Mapping[str, Any], tool: Tool | None) -> dict[str, Any]:
    """Keep only the values of fields an admin listed, and only the names the tool declares."""
    properties = ((tool.definition or {}).get("inputSchema") or {}).get("properties") if tool else None
    known = properties if isinstance(properties, dict) else {}
    kept: dict[str, Any] = {}
    unlisted = 0
    for name, value in arguments.items():
        if tool is not None and name in tool.audit_fields:
            kept[_clean(name)] = _clean(value)
        elif name in known:
            kept[_clean(name)] = "[redacted]"
        else:
            unlisted += 1
    if unlisted:
        kept["[undeclared fields]"] = unlisted
    return kept


def _failure(text: str) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=text)], is_error=True)


class Gateway:
    def __init__(
        self,
        store: Store,
        upstreams: Upstreams,
        limiter: RateLimiter,
        verifier: TokenVerifier,
        caller_calls_per_minute: int,
    ) -> None:
        self._store = store
        self._upstreams = upstreams
        self._limiter = limiter
        self._verifier = verifier
        self._caller_limit = caller_calls_per_minute
        self.server: McpServer[Any] = McpServer(
            "enterprise-mcp-gateway",
            version="0.1.0",
            on_list_tools=self.list_tools,
            on_call_tool=self.call_tool,
            get_tool_input_schema=self._input_schema,
        )

    def _input_schema(self, name: str) -> Mapping[str, Any] | None:
        snapshot = self._store.latest
        tool = snapshot.tools.get(name) if snapshot else None
        return tool.definition.get("inputSchema") if tool and tool.definition else None

    def _identity(self, ctx: ServerRequestContext[Any, Any]) -> Identity:
        if ctx.request is None:
            raise MCPError(INTERNAL_ERROR, "The gateway only serves authenticated HTTP requests")
        return self._verifier.identity(ctx.request.user.access_token)

    async def _snapshot(self) -> Snapshot:
        try:
            return await self._store.snapshot()
        except StoreUnavailable as error:
            logger.error("Refusing a request: the policy store is unavailable")
            raise MCPError(INTERNAL_ERROR, "The gateway is temporarily unavailable") from error

    async def list_tools(
        self, ctx: ServerRequestContext[Any, Any], params: PaginatedRequestParams | None
    ) -> ListToolsResult:
        identity = self._identity(ctx)
        snapshot = await self._snapshot()
        # Agents get the approved definition from the database, never the live one from the server.
        tools = [
            McpTool.model_validate({**tool.definition, "name": name})
            for name, tool in sorted(snapshot.tools.items())
            if tool.definition
            and tool.unavailable_reason is None
            and may_list(snapshot.rules, identity.roles, tool.server.name, tool.name)
        ]
        return ListToolsResult(tools=tools, ttl_ms=LIST_TTL_MS, cache_scope="private")

    async def _decide(
        self, identity: Identity, snapshot: Snapshot, tool: Tool | None, arguments: dict[str, Any]
    ) -> Decision:
        if tool is None:
            return Decision(False, "unknown_tool")
        decision = evaluate(snapshot.rules, identity.roles, tool.server.name, tool.name, arguments)
        if not decision.allowed:
            return decision
        if reason := tool.unavailable_reason:
            return Decision(False, reason, decision.rule_id)
        limits = {f"caller:{identity.caller}": self._caller_limit}
        if tool.calls_per_minute is not None:
            limits[f"tool:{identity.caller}:{tool.public_name}"] = tool.calls_per_minute
        try:
            if not await self._limiter.take(limits):
                return Decision(False, "rate_limited", decision.rule_id)
        except LimiterUnavailable:
            logger.error("Refusing a call: the rate limiter is unavailable")
            return Decision(False, "limiter_unavailable", decision.rule_id)
        return decision

    async def call_tool(
        self, ctx: ServerRequestContext[Any, Any], params: CallToolRequestParams
    ) -> CallToolResult:
        started = time.perf_counter()
        identity = self._identity(ctx)
        arguments = params.arguments or {}
        snapshot = await self._snapshot()
        tool = snapshot.tools.get(params.name)
        decision = await self._decide(identity, snapshot, tool, arguments)

        event_id = uuid4()
        span = trace.get_current_span()
        try:
            await self._store.record_decision(
                event_id,
                caller=identity.caller,
                caller_name=identity.caller_name,
                agent=identity.agent,
                server=tool.server.name if tool else None,
                tool=tool.name if tool else _clean(params.name[:MAX_LOGGED_NAME]),
                allowed=decision.allowed,
                reason=decision.reason,
                rule_id=decision.rule_id,
                arguments=redact(arguments, tool),
                trace_id=trace.format_trace_id(span.get_span_context().trace_id),
            )
        except StoreUnavailable as error:
            logger.error("Refusing a call: the audit log is unavailable")
            raise MCPError(INTERNAL_ERROR, "The gateway is temporarily unavailable") from error
        span.set_attributes({"mcpgw.decision": decision.reason, "mcpgw.audit_id": str(event_id)})

        if tool is None or not decision.allowed:
            calls.add(1, {"decision": "deny", "reason": decision.reason})
            visible = tool is not None and may_list(
                snapshot.rules, identity.roles, tool.server.name, tool.name
            )
            return self._refuse(params.name, decision, visible)

        outcome = "cancelled"
        sent = time.perf_counter()
        try:
            result = await self._upstreams.call(tool.server, tool.name, arguments)
            outcome = "tool_error" if result.is_error else "ok"
            if result.meta:
                kept = {k: v for k, v in result.meta.items() if not k.startswith("io.modelcontextprotocol/")}
                result = result.model_copy(update={"meta": kept or None})
            return result
        except TimeoutError:
            outcome = "timeout"
            return _failure(f"The tool did not answer within {tool.server.timeout_seconds:g} seconds.")
        except MCPError as error:
            outcome = "upstream_error"
            if not isinstance(error, ConnectionClosedError) and error.error.code in PASSED_ON:
                raise
            logger.warning("Call %s failed on %s: %s", event_id, tool.server.name, error)
            return _failure(f"The server behind this tool failed. Reference: {event_id}")
        except Exception:
            outcome = "upstream_error"
            logger.warning("Call %s failed on %s", event_id, tool.server.name, exc_info=True)
            return _failure(f"The server behind this tool failed. Reference: {event_id}")
        finally:
            now = time.perf_counter()
            attributes = {"decision": "allow", "server": tool.server.name, "outcome": outcome}
            calls.add(1, attributes)
            durations.record((now - started) * 1000, attributes)
            upstream_durations.record((now - sent) * 1000, attributes)
            await asyncio.shield(self._store.record_outcome(event_id, outcome, (now - started) * 1000))

    @staticmethod
    def _refuse(name: str, decision: Decision, visible: bool) -> CallToolResult:
        if decision.reason == "rate_limited":
            return _failure("Rate limit reached for this minute. Wait before calling again.")
        if decision.reason in ("definition_not_approved", "server_disabled", "tool_disabled", "tool_missing"):
            return _failure("This tool is currently turned off by an administrator or awaiting review.")
        if decision.reason == "limiter_unavailable":
            raise MCPError(INTERNAL_ERROR, "The gateway is temporarily unavailable")
        if visible:
            return _failure("An access rule does not allow this tool with these arguments.")
        # The same answer for hidden and made-up names, so a caller cannot probe for tools.
        raise MCPError(INVALID_PARAMS, f"Unknown tool: {name}")
