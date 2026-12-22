"""The agent's only access to the outside world: MCP calls through the governed gateway."""

from __future__ import annotations

from typing import Any

import httpx2
from lsk_shared.errors import DependencyUnavailable
from lsk_shared.service import Context
from lsk_shared.telemetry import request_id_var
from mcp import Client
from mcp.client.streamable_http import streamable_http_client


class ToolRefused(Exception):
    def __init__(self, payload: dict[str, Any]) -> None:
        super().__init__(payload.get("message", "tool call refused"))
        self.payload = payload


async def call_tool(context: Context, run_id: str, name: str, arguments: dict[str, Any], **meta: str) -> dict[str, Any]:
    """Call one mediated tool. ``meta`` keys become ``lsk/<key>`` request metadata."""
    headers = {**await context.tokens.headers(), "X-Request-ID": request_id_var.get()}
    metadata: Any = {"lsk/run-id": run_id, **{f"lsk/{key.replace('_', '-')}": value for key, value in meta.items()}}
    try:
        async with (
            httpx2.AsyncClient(headers=headers, timeout=15, trust_env=False) as http,
            Client(
                streamable_http_client(f"{context.settings.mcp_gateway_url}/mcp", http_client=http),
                read_timeout_seconds=15,
                validate_tool_results=False,
            ) as client,
        ):
            reply = await client.call_tool(name, arguments, meta=metadata)
    except Exception as exc:
        raise DependencyUnavailable("MCP gateway is unavailable") from exc
    payload: dict[str, Any] = reply.structured_content or {}
    if reply.is_error:
        raise ToolRefused(payload)
    return payload
