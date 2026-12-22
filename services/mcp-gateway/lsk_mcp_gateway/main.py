"""MCP gateway: agents speak standard MCP here; every call is mediated."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from typing import Any

import mcp_types as types
from fastapi import FastAPI, Request
from lsk_shared import metrics
from lsk_shared.db import rows
from lsk_shared.errors import INFRASTRUCTURE_ERRORS, DependencyUnavailable, NotFound, PlatformError
from lsk_shared.pii import get_engine
from lsk_shared.service import Caller, Context, Ctx, create_app, get_principal
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import BaseModel, ConfigDict, Field
from starlette.responses import JSONResponse
from starlette.types import Receive, Scope, Send

from . import registry
from .mediator import Mediator

logger = logging.getLogger(__name__)


def _reply(payload: dict[str, Any], *, is_error: bool = False) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=json.dumps(payload, default=str))],
        structured_content=payload,
        is_error=is_error,
    )


def build_server(mediator: Mediator) -> Server[Any]:
    async def list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        principal = ctx.request.scope["state"]["principal"]
        return types.ListToolsResult(
            tools=[
                types.Tool(name=r["name"], description=r["description"], input_schema=r["input_schema"])
                for r in await mediator.visible_tools(principal)
            ]
        )

    async def call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        # Identity comes from the verified token on this HTTP request, never from arguments or _meta.
        principal = ctx.request.scope["state"]["principal"]
        try:
            try:
                outcome = await mediator.call(principal, params.name, params.arguments or {}, dict(ctx.meta or {}))
            except INFRASTRUCTURE_ERRORS as exc:
                raise DependencyUnavailable("a required dependency is unavailable") from exc
        except PlatformError as exc:
            payload = {"status": "denied" if exc.status_code < 500 else "error", "code": exc.code}
            return _reply({**payload, "message": exc.message, "details": exc.details}, is_error=True)
        return _reply(outcome, is_error=outcome["status"] == "tool_error")

    return Server("lsk-mcp-gateway", on_list_tools=list_tools, on_call_tool=call_tool)


async def _refresh_until_ready(app: FastAPI, context: Context, upstreams: registry.Upstreams) -> None:
    """Upstreams may start after us. Until discovery succeeds, no tool is callable."""
    while True:
        try:
            catalog = await context.policy.data("lsk/tools")
            await registry.refresh(context.database, upstreams, catalog, registry.load_pins())
            app.state.discovered = True
            for tool in catalog:
                metrics.start_at_zero(
                    metrics.TOOL_CALLS, (tool, "ok"), (tool, "tool_error"), (tool, "dependency_unavailable")
                )
            await asyncio.sleep(300)  # keep watching for changed definitions
        except Exception as exc:
            logger.warning("tool discovery failed", extra={"cause": type(exc).__name__})
            await asyncio.sleep(3)


async def lifespan(app: FastAPI, context: Context) -> AsyncIterator[None]:
    upstreams = registry.Upstreams(context.settings)
    app.state.upstreams = upstreams
    app.state.discovered = False
    app.state.mediator = Mediator(context, upstreams, get_engine(context.settings.pii_engine))
    manager = StreamableHTTPSessionManager(
        app=build_server(app.state.mediator),
        json_response=True,
        stateless=True,  # any replica can serve any call
        # Host and Origin checks protect browser-reachable localhost servers. Here every request needs a bearer
        # token that browsers do not attach by themselves, and the Host varies per cluster.
        security_settings=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        max_request_body_size=context.settings.max_body_bytes,
    )
    app.state.manager = manager
    discovery = asyncio.create_task(_refresh_until_ready(app, context, upstreams))
    async with manager.run():
        yield
    discovery.cancel()


app = create_app("mcp-gateway", lifespan=lifespan)


class McpEndpoint:
    """Authenticates, then hands the request to the MCP transport."""

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive)
        try:
            principal = await get_principal(request, app.state.context)
        except PlatformError as exc:
            body = {"error": {"code": exc.code, "message": exc.message}}
            await JSONResponse(body, status_code=exc.status_code)(scope, receive, send)
            return
        scope.setdefault("state", {})["principal"] = principal
        await app.state.manager.asgi_app(scope, receive, send)


_endpoint: Any = McpEndpoint()  # an ASGI app, which add_route accepts at runtime
app.router.add_route("/mcp", _endpoint, methods=["GET", "POST", "DELETE"], include_in_schema=False)


@app.get("/v1/tools")
async def tools(principal: Caller, context: Ctx) -> list[dict[str, Any]]:
    await context.policy.authorize(principal, "mcp.registry.read")
    catalog = await context.policy.data("lsk/tools")
    records = await context.database.fetch(
        "SELECT name, server, description, definition_sha256, status, status_reason, checked_at"
        " FROM mcp.tools ORDER BY name"
    )
    return [{**dict(record), "policy": catalog.get(record["name"])} for record in records]


@app.post("/v1/tools/refresh")
async def refresh_tools(principal: Caller, context: Ctx, request: Request) -> list[dict[str, Any]]:
    await context.policy.authorize(principal, "mcp.registry.refresh")
    catalog = await context.policy.data("lsk/tools")
    return await registry.refresh(context.database, request.app.state.upstreams, catalog, registry.load_pins())


@app.get("/v1/executions")
async def executions(principal: Caller, context: Ctx, tenant: str | None = None) -> list[dict[str, Any]]:
    tenant = tenant if tenant or principal.is_platform else principal.tenant
    await context.policy.authorize(principal, "mcp.executions.read", tenant)
    return rows(
        await context.database.fetch(
            "SELECT execution_id, tool, tenant, subject, application, agent_run_id, approval_id, status, request_id,"
            " started_at, finished_at FROM mcp.executions WHERE ($1::text IS NULL OR tenant = $1)"
            " ORDER BY started_at DESC LIMIT 200",
            tenant,
        )
    )


class PauseAgent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    paused: bool
    reason: str = Field(min_length=3, max_length=300)


@app.put("/v1/agents/{application}/pause")
async def pause(application: str, body: PauseAgent, principal: Caller, context: Ctx) -> dict[str, Any]:
    await context.policy.authorize(principal, "mcp.agent.pause")
    if application not in await context.policy.data("lsk/agents"):
        raise NotFound("unknown agent")
    await context.audit.emit(
        "configuration",
        "agent.pause" if body.paused else "agent.resume",
        f"agent/{application}",
        "allow",
        principal,
        required=True,
        reason=body.reason,
    )
    if body.paused:
        await context.database.execute(
            "INSERT INTO mcp.paused_agents (application, reason, paused_by) VALUES ($1, $2, $3)"
            " ON CONFLICT (application) DO UPDATE SET reason = $2, paused_by = $3, paused_at = now()",
            application,
            body.reason,
            principal.subject,
        )
    else:
        await context.database.execute("DELETE FROM mcp.paused_agents WHERE application = $1", application)
    return {"application": application, "paused": body.paused}
