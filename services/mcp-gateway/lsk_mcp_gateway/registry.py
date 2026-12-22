"""Tool registry: what upstream servers offer, compared with what review approved.

Registration is a pull request that adds the tool to ``security/policies`` and
its definition digest to ``tool-pins.json``. At runtime:

* offered, catalogued and digest matches   -> approved
* offered but not catalogued               -> pending (not callable)
* catalogued but the definition changed    -> quarantined (not callable)

The digest covers name, description and schema because a changed *description*
is itself an attack: agents read it as guidance ("tool poisoning").
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import asyncpg
import httpx2
import jwt
from lsk_shared.auth import Principal
from lsk_shared.config import Settings
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

PINS = Path(__file__).with_name("tool-pins.json")
CREDENTIAL_TTL_SECONDS = 30


def definition_digest(name: str, description: str, schema: dict[str, Any]) -> str:
    canonical = json.dumps([name, description, schema], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


class Upstreams:
    """Connections to tool servers using credentials minted for one server, tool, tenant and call."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def credential(self, server: str, tool: str, principal: Principal | None, request_id: str) -> str:
        now = int(time.time())
        claims = {
            "iss": "lsk-mcp-gateway",
            "aud": f"tool-server:{server}",
            "scope": tool,
            "tenant": principal.tenant if principal else "",
            "sub": principal.subject if principal else "registry",
            "roles": sorted(principal.roles) if principal else [],
            "application": principal.application if principal else "",
            "jti": request_id,
            "iat": now,
            "exp": now + CREDENTIAL_TTL_SECONDS,
        }
        # Each server has its own derived key, so one compromised server cannot mint credentials for another.
        return jwt.encode(claims, server_key(self._settings, server), algorithm="HS256")

    @asynccontextmanager
    async def connect(self, server: str, credential: str, request_id: str, timeout: float) -> AsyncIterator[Client]:
        url = f"{self._settings.synthetic_url}/mcp/{server}"
        headers = {"Authorization": f"Bearer {credential}", "X-Request-ID": request_id}
        async with (
            httpx2.AsyncClient(headers=headers, timeout=timeout, trust_env=False) as http,
            Client(
                streamable_http_client(url, http_client=http),
                read_timeout_seconds=timeout,
                validate_tool_results=False,
            ) as client,
        ):
            yield client


def server_key(settings: Settings, server: str) -> str:
    root = settings.tool_credential_key.get_secret_value()
    if len(root) < 32:
        raise ValueError("tool credential key must be at least 32 characters")
    return hashlib.sha256(f"{root}|{server}".encode()).hexdigest()


async def refresh(
    pool: asyncpg.Pool, upstreams: Upstreams, catalog: dict[str, Any], pins: dict[str, str]
) -> list[dict[str, Any]]:
    """Rediscover every upstream and store the resulting status of each tool."""
    outcome = []
    for server in sorted({entry["server"] for entry in catalog.values()}):
        credential = upstreams.credential(server, "tools/list", None, "registry-refresh")
        async with upstreams.connect(server, credential, "registry-refresh", 5) as client:
            offered = (await client.list_tools()).tools
        for tool in offered:
            name = f"{server}.{tool.name}"
            digest = definition_digest(tool.name, tool.description or "", tool.input_schema)
            if name not in catalog:
                status, reason = "pending", "not in the reviewed policy catalog"
            elif pins.get(name) != digest:
                status, reason = "quarantined", "definition differs from the reviewed digest"
            else:
                status, reason = "approved", ""
            await pool.execute(
                "INSERT INTO mcp.tools (name, server, upstream_name, description, input_schema, definition_sha256,"
                " status, status_reason) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (name) DO UPDATE SET"
                " description = $4, input_schema = $5, definition_sha256 = $6, status = $7, status_reason = $8,"
                " checked_at = now()",
                name,
                server,
                tool.name,
                tool.description or "",
                tool.input_schema,
                digest,
                status,
                reason,
            )
            outcome.append({"name": name, "status": status, "reason": reason, "digest": digest})
        # A tool its server no longer offers must stop being callable.
        await pool.execute(
            "UPDATE mcp.tools SET status = 'quarantined', status_reason = 'no longer offered', checked_at = now()"
            " WHERE server = $1 AND NOT (upstream_name = ANY($2))",
            server,
            [tool.name for tool in offered],
        )
    return outcome


def load_pins() -> dict[str, str]:
    return dict(json.loads(PINS.read_text())) if PINS.exists() else {}
