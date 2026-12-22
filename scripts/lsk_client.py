"""Small client for a running platform, shared by the demo and the end-to-end tests."""

from __future__ import annotations

import json
import os
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

ENV_FILE = Path(__file__).resolve().parent.parent / ".stack/env.json"
PORTS = {
    "gateway": 8001,
    "mcp": 8002,
    "approval": 8003,
    "audit": 8004,
    "evaluation": 8005,
    "incidents": 8006,
    "investigator": 8007,
    "synthetic": 8008,
}


class Platform:
    """``PLATFORM_ENV_FILE`` selects the environment; the default is the local stack."""

    def __init__(self) -> None:
        self.env: dict[str, str] = json.loads(Path(os.environ.get("PLATFORM_ENV_FILE", ENV_FILE)).read_text())
        self.http = httpx.Client(timeout=60, trust_env=False)
        self._tokens: dict[tuple[str, str], tuple[str, float]] = {}

    def url(self, service: str) -> str:
        return os.environ.get(f"LSK_TEST_{service.upper()}_URL", f"http://127.0.0.1:{PORTS[service]}")

    def _token(self, key: tuple[str, str], data: dict[str, str], client: str) -> str:
        token, expires = self._tokens.get(key, ("", 0.0))
        if time.monotonic() < expires:
            return token
        secret = self.env["KC_SECRET_" + client.upper().replace("-", "_")]
        response = self.http.post(
            f"{self.env['LSK_OIDC_ISSUER']}/protocol/openid-connect/token", data=data, auth=(client, secret)
        )
        response.raise_for_status()
        body = response.json()
        self._tokens[key] = (body["access_token"], time.monotonic() + body["expires_in"] - 30)
        return str(body["access_token"])

    def user(self, username: str, client: str = "lsk-cli") -> dict[str, str]:
        """Headers for a synthetic user of the development realm."""
        data = {"grant_type": "password", "username": username, "password": self.env["KC_DEMO_USER_PASSWORD"]}
        return {"Authorization": f"Bearer {self._token((client, username), data, client)}"}

    def app(self, client: str) -> dict[str, str]:
        """Headers for an application's own (client credentials) identity."""
        return {"Authorization": f"Bearer {self._token((client, ''), {'grant_type': 'client_credentials'}, client)}"}

    def call(self, method: str, service: str, path: str, headers: dict[str, str], **kwargs: Any) -> httpx.Response:
        return self.http.request(method, f"{self.url(service)}{path}", headers=headers, **kwargs)

    def chat(self, headers: dict[str, str], prompt: str, model: str = "support-assist", **extra: Any) -> httpx.Response:
        body = {"model": model, "messages": [{"role": "user", "content": prompt}], **extra}
        return self.call("POST", "gateway", "/v1/chat/completions", headers, json=body)

    async def tool(
        self,
        headers: dict[str, str],
        name: str,
        arguments: dict[str, Any],
        run_id: str | None = None,
        key: str | None = None,
        approval_id: str | None = None,
    ) -> dict[str, Any]:
        meta: Any = {"lsk/run-id": run_id or uuid.uuid4().hex}
        if key:
            meta["lsk/idempotency-key"] = key
        if approval_id:
            meta["lsk/approval-id"] = approval_id
        async with self.mcp(headers) as client:
            reply = await client.call_tool(name, arguments, meta=meta)
        return dict(reply.structured_content or {})

    def mcp(self, headers: dict[str, str]) -> Client:
        http = httpx2.AsyncClient(headers=headers, timeout=30, trust_env=False)
        return Client(streamable_http_client(f"{self.url('mcp')}/mcp", http_client=http), validate_tool_results=False)

    def fault(self, provider: str, mode: str, delay_seconds: float = 0) -> None:
        headers = {"Authorization": f"Bearer {self.env['LSK_SYNTHETIC_ADMIN_TOKEN']}"}
        body = {"mode": mode, "delay_seconds": delay_seconds}
        self.call("PUT", "synthetic", f"/admin/faults/{provider}", headers, json=body).raise_for_status()

    def ready(self, service: str) -> bool:
        try:
            return self.http.get(f"{self.url(service)}/readyz").status_code == 200
        except httpx.TransportError:
            return False

    @staticmethod
    def until(check: Callable[[], Any], seconds: float, what: str, every: float = 1.0) -> Any:
        """Poll until ``check`` returns something truthy; fail loudly otherwise."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if result := check():
                return result
            time.sleep(every)
        raise TimeoutError(f"timed out after {seconds:.0f}s waiting for {what}")
