"""Shared plumbing for the synthetic MCP tool servers: credential checks and dispatch."""

from __future__ import annotations

import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import jwt
import mcp_types as types
from lsk_mcp_gateway.registry import server_key
from lsk_shared.config import Settings
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import Receive, Scope, Send

logger = logging.getLogger(__name__)
Handler = Callable[[dict[str, Any], dict[str, Any]], Awaitable[dict[str, Any]]]


class ToolError(Exception):
    """A business failure that is safe to show to the agent."""


@dataclass
class ToolServer:
    """One MCP server. Handlers receive (arguments, claims); tenant comes only from claims."""

    name: str
    tools: dict[str, tuple[types.Tool, Handler]] = field(default_factory=dict)

    def tool(
        self, name: str, description: str, properties: dict[str, Any], required: list[str] | None = None
    ) -> Callable[[Handler], Handler]:
        def register(handler: Handler) -> Handler:
            schema = {
                "type": "object",
                "properties": properties,
                "required": list(properties) if required is None else required,
                "additionalProperties": False,
            }
            self.tools[name] = (types.Tool(name=name, description=description, input_schema=schema), handler)
            return handler

        return register

    def build(self) -> Server[Any]:
        async def list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
            return types.ListToolsResult(tools=[tool for tool, _ in self.tools.values()])

        async def call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
            claims = ctx.request.scope["state"]["claims"]
            payload: dict[str, Any]
            if params.name not in self.tools or claims["scope"] != params.name or not claims["tenant"]:
                # The credential names one tool. The server checks it even though the gateway already did.
                payload, failed = {"error": "credential does not cover this tool"}, True
            else:
                try:
                    payload = await self.tools[params.name][1](params.arguments or {}, claims)
                    failed = False
                except ToolError as exc:
                    payload, failed = {"error": str(exc)}, True
            text = json.dumps(payload, default=str)
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=text)],
                structured_content=json.loads(text),
                is_error=failed,
            )

        return Server(f"synthetic-{self.name}", on_list_tools=list_tools, on_call_tool=call_tool)


class ToolEndpoint:
    def __init__(self, server: ToolServer, settings: Settings) -> None:
        self._audience = f"tool-server:{server.name}"
        self._key = server_key(settings, server.name)
        self.manager = StreamableHTTPSessionManager(
            app=server.build(),
            json_response=True,
            stateless=True,
            security_settings=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        token = Request(scope).headers.get("authorization", "").removeprefix("Bearer ")
        try:
            claims = jwt.decode(
                token,
                self._key,
                algorithms=["HS256"],
                audience=self._audience,
                issuer="lsk-mcp-gateway",
                options={"require": ["exp", "aud", "iss", "scope", "tenant", "sub", "jti"]},
            )
        except jwt.PyJWTError:
            await JSONResponse({"error": "invalid tool credential"}, status_code=401)(scope, receive, send)
            return
        scope.setdefault("state", {})["claims"] = claims
        await self.manager.asgi_app(scope, receive, send)
