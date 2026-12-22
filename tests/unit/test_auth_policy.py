"""Token verification and policy-client failure modes."""

from __future__ import annotations

import time
from typing import Any

import httpx
import jwt
import pytest
import respx
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from lsk_shared.auth import Principal, TokenVerifier
from lsk_shared.config import Settings
from lsk_shared.errors import DependencyUnavailable, Forbidden, Unauthenticated
from lsk_shared.policy import PolicyClient

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)
JWKS = {"keys": [{**RSAAlgorithm.to_jwk(KEY.public_key(), as_dict=True), "kid": "k1", "use": "sig", "alg": "RS256"}]}
SETTINGS = Settings(oidc_issuer="https://issuer.test/realms/lsk")


def token(key: Any = KEY, kid: str = "k1", algorithm: str = "RS256", **changes: Any) -> str:
    now = int(time.time())
    claims = {
        "iss": SETTINGS.oidc_issuer, "aud": "lsk-platform", "sub": "u1", "iat": now, "exp": now + 60,
        "azp": "claims-assistant", "tenant_id": "acme-health", "roles": ["analyst"], "preferred_username": "alice",
        **changes,
    }  # fmt: skip
    claims = {name: value for name, value in claims.items() if value is not None}
    return jwt.encode(claims, key, algorithm=algorithm, headers={"kid": kid})


@pytest.fixture
async def verifier() -> Any:
    async with httpx.AsyncClient() as client:
        yield TokenVerifier(SETTINGS, client, JWKS)


async def test_valid_token_yields_principal(verifier: TokenVerifier) -> None:
    principal = await verifier.verify(token())
    assert (principal.subject, principal.tenant, principal.application) == ("alice", "acme-health", "claims-assistant")
    assert principal.kind == "user"


@pytest.mark.parametrize(
    "changes",
    [
        {"exp": 1},
        {"aud": "another-api"},
        {"iss": "https://evil.test"},
        {"tenant_id": None},
        {"tenant_id": ""},
        {"azp": None},
        {"sub": None},
    ],
)
async def test_bad_claims_are_rejected(verifier: TokenVerifier, changes: dict[str, Any]) -> None:
    with pytest.raises(Unauthenticated):
        await verifier.verify(token(**changes))


async def test_foreign_signature_and_unsigned_tokens_are_rejected(verifier: TokenVerifier) -> None:
    with pytest.raises(Unauthenticated):
        await verifier.verify(token(key=OTHER))
    with pytest.raises(Unauthenticated):
        await verifier.verify(token(key=None, algorithm="none"))
    with pytest.raises(Unauthenticated):
        await verifier.verify(token(key="k" * 40, algorithm="HS256"))
    with pytest.raises(Unauthenticated):
        await verifier.verify("not-a-token")


@respx.mock
async def test_unknown_key_ids_cannot_hammer_the_issuer(verifier: TokenVerifier) -> None:
    route = respx.get(SETTINGS.jwks_url).respond(json=JWKS)
    for number in range(5):
        with pytest.raises(Unauthenticated):
            await verifier.verify(token(kid=f"random-{number}"))
    assert route.call_count == 0  # keys were loaded moments ago


CALLER = Principal("alice", "acme-health", "claims-assistant", frozenset({"analyst"}))


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(500),
        httpx.Response(200, json={}),  # undefined document
        httpx.Response(200, json={"result": {}}),
        httpx.Response(200, json={"result": {"allow": "true"}}),  # a truthy string is not permission
        httpx.Response(200, text="not json"),
    ],
)
@respx.mock
async def test_policy_client_fails_closed(response: httpx.Response) -> None:
    respx.post("http://opa/v1/data/lsk/model/decision").mock(return_value=response)
    async with httpx.AsyncClient() as client:
        with pytest.raises(DependencyUnavailable):
            await PolicyClient("http://opa", client).decide("model", {})


@respx.mock
async def test_policy_timeout_and_denial() -> None:
    async with httpx.AsyncClient() as client:
        policy = PolicyClient("http://opa", client)
        respx.post("http://opa/v1/data/lsk/admin/decision").mock(side_effect=httpx.ReadTimeout("slow"))
        with pytest.raises(DependencyUnavailable):
            await policy.authorize(CALLER, "audit.read")
        denied = {"result": {"allow": False, "reasons": ["role_missing"], "policy_version": "t"}}
        respx.post("http://opa/v1/data/lsk/admin/decision").respond(json=denied)
        with pytest.raises(Forbidden) as error:
            await policy.authorize(CALLER, "audit.read")
        assert error.value.details == {"reasons": ["role_missing"]}
