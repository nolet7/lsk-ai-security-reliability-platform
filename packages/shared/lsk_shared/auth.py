"""OIDC token verification and service-to-service credentials."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any

import httpx
import jwt
from jwt import PyJWK

from .config import Settings
from .errors import DependencyUnavailable, Unauthenticated

ALGORITHMS = ["RS256", "ES256"]
JWKS_TTL_SECONDS = 300
JWKS_MIN_REFRESH_SECONDS = 10


@dataclass(frozen=True)
class Principal:
    """The verified caller. Built only from signed token claims, never from a request body."""

    subject: str
    tenant: str
    application: str
    roles: frozenset[str] = field(default_factory=frozenset)
    kind: str = "user"

    def as_policy_input(self) -> dict[str, Any]:
        return {
            "id": self.subject,
            "tenant": self.tenant,
            "application": self.application,
            "roles": sorted(self.roles),
            "kind": self.kind,
        }

    @property
    def is_platform(self) -> bool:
        return self.tenant == "platform"


class TokenVerifier:
    """Verifies access tokens against the issuer's published keys, with bounded refresh."""

    def __init__(self, settings: Settings, client: httpx.AsyncClient, jwks: dict[str, Any] | None = None) -> None:
        self._settings = settings
        self._client = client
        self._keys: dict[str, PyJWK] = {}
        self._fetched_at = 0.0
        self._lock = asyncio.Lock()
        if jwks:
            self._load(jwks)

    def _load(self, jwks: dict[str, Any]) -> None:
        self._keys = {
            key["kid"]: PyJWK(key) for key in jwks["keys"] if key.get("use", "sig") == "sig" and key.get("kid")
        }
        self._fetched_at = time.monotonic()

    async def _key(self, kid: str) -> PyJWK:
        age = time.monotonic() - self._fetched_at
        if kid in self._keys and age < JWKS_TTL_SECONDS:
            return self._keys[kid]
        async with self._lock:
            age = time.monotonic() - self._fetched_at
            # An attacker sending random key IDs must not be able to hammer the issuer.
            if not self._keys or age > JWKS_TTL_SECONDS or (kid not in self._keys and age > JWKS_MIN_REFRESH_SECONDS):
                try:
                    response = await self._client.get(self._settings.jwks_url)
                    response.raise_for_status()
                    self._load(response.json())
                except (httpx.HTTPError, ValueError, KeyError) as exc:
                    if kid not in self._keys:
                        raise DependencyUnavailable("identity provider keys are unavailable") from exc
        if kid not in self._keys:
            raise Unauthenticated("token signing key is not recognised")
        return self._keys[kid]

    async def verify(self, token: str) -> Principal:
        try:
            kid = jwt.get_unverified_header(token).get("kid", "")
        except jwt.PyJWTError as exc:
            raise Unauthenticated("malformed access token") from exc
        key = await self._key(kid)
        try:
            claims = jwt.decode(
                token,
                key.key,
                algorithms=ALGORITHMS,
                audience=self._settings.oidc_audience,
                issuer=self._settings.oidc_issuer,
                leeway=10,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as exc:
            raise Unauthenticated(f"access token rejected: {type(exc).__name__}") from exc
        tenant, application = claims.get("tenant_id"), claims.get("azp")
        if not isinstance(tenant, str) or not tenant or not isinstance(application, str) or not application:
            # Missing authorization context is a rejection, never a default tenant.
            raise Unauthenticated("access token carries no tenant or application identity")
        username = str(claims.get("preferred_username", ""))
        is_service = username.startswith("service-account-")
        return Principal(
            subject=username or str(claims["sub"]),
            tenant=tenant,
            application=application,
            roles=frozenset(str(role) for role in claims.get("roles", [])),
            kind="service" if is_service else "user",
        )


class ServiceTokenProvider:
    """Obtains and caches this service's own client-credentials token."""

    def __init__(self, settings: Settings, client: httpx.AsyncClient) -> None:
        self._settings = settings
        self._client = client
        self._token = ""
        self._expires_at = 0.0
        self._lock = asyncio.Lock()

    async def token(self) -> str:
        if time.monotonic() < self._expires_at:
            return self._token
        async with self._lock:
            if time.monotonic() < self._expires_at:
                return self._token
            try:
                response = await self._client.post(
                    self._settings.token_url,
                    data={"grant_type": "client_credentials"},
                    auth=(self._settings.client_id, self._settings.client_secret.get_secret_value()),
                )
                response.raise_for_status()
                payload = response.json()
            except (httpx.HTTPError, ValueError) as exc:
                raise DependencyUnavailable("identity provider is unavailable") from exc
            self._token = str(payload["access_token"])
            self._expires_at = time.monotonic() + max(5, int(payload["expires_in"]) - 30)
            return self._token

    async def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {await self.token()}"}
