"""In-cluster smoke test: identity, policy, retrieval, isolation and the portal proxy."""

from __future__ import annotations

import os
import sys
from typing import Any

import httpx

client = httpx.Client(timeout=30, trust_env=False)
TOKEN_URL = "http://keycloak:8180/realms/lsk/protocol/openid-connect/token"


def token(**grant: str) -> dict[str, str]:
    response = client.post(TOKEN_URL, data=grant, auth=("claims-assistant", os.environ["CLIENT_SECRET"]))
    response.raise_for_status()
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def ask(headers: dict[str, str], collection: str, base: str = "http://security-gateway:8000") -> httpx.Response:
    body: dict[str, Any] = {
        "model": "support-assist",
        "messages": [{"role": "user", "content": "What is the specialist visit copay?"}],
        "lsk": {"retrieval": {"collections": [collection]}},
    }
    return client.post(f"{base}/v1/chat/completions", json=body, headers=headers)


def check(condition: bool, what: str) -> None:
    print(("ok      " if condition else "FAILED  ") + what)
    if not condition:
        sys.exit(1)


alice = token(grant_type="password", username="alice", password=os.environ["USER_PASSWORD"])
answer = ask(alice, "benefits-policies")
check(answer.status_code == 200 and "50 dollars" in answer.text, "authorized question is answered with a source")
check(ask(alice, "banking-procedures").status_code == 403, "another tenant's collection is refused")
check(ask({}, "benefits-policies").status_code == 401, "anonymous request is refused")
through_portal = ask(alice, "benefits-policies", "http://portal:8080/api/gateway")
check(through_portal.status_code == 200, "the portal proxy forwards the API")
check(client.get("http://portal:8080/api/gateway/metrics").status_code == 404, "the portal does not expose metrics")
check(
    "default-src 'none'" in client.get("http://portal:8080/").headers["content-security-policy"],
    "the portal sends its CSP",
)
try:
    httpx.get("https://example.com", timeout=5, trust_env=False)
    reachable = True
except httpx.HTTPError:
    reachable = False
check(not reachable, "a normal service cannot reach the internet")
