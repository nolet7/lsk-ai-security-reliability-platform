"""In-cluster smoke test: identity, policy, retrieval and isolation, run as a service-tier pod."""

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


def ask(headers: dict[str, str], collection: str) -> httpx.Response:
    body: dict[str, Any] = {
        "model": "support-assist",
        "messages": [{"role": "user", "content": "What is the specialist visit copay?"}],
        "lsk": {"retrieval": {"collections": [collection]}},
    }
    return client.post("http://security-gateway:8000/v1/chat/completions", json=body, headers=headers)


def check(condition: bool, what: str) -> None:
    print(("ok      " if condition else "FAILED  ") + what)
    if not condition:
        sys.exit(1)


alice = token(grant_type="password", username="alice", password=os.environ["USER_PASSWORD"])
answer = ask(alice, "benefits-policies")
check(answer.status_code == 200 and "50 dollars" in answer.text, "authorized question is answered with a source")
check(ask(alice, "banking-procedures").status_code == 403, "another tenant's collection is refused")
check(ask({}, "benefits-policies").status_code == 401, "anonymous request is refused")
try:
    httpx.get("https://example.com", timeout=5, trust_env=False)
    reachable = True
except httpx.HTTPError:
    reachable = False
check(not reachable, "a normal service cannot reach the internet")
try:
    client.get("http://portal:8080/healthz", timeout=5)
    reachable = True
except httpx.HTTPError:
    reachable = False
check(not reachable, "a service cannot reach the portal, which it never needs")
