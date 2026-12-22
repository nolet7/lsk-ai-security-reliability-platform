"""Client for Open Policy Agent. Every failure path is a denial."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import httpx

from . import metrics
from .auth import Principal
from .errors import DependencyUnavailable, Forbidden


@dataclass(frozen=True)
class Decision:
    policy: str
    allow: bool
    reasons: tuple[str, ...]
    obligations: dict[str, Any] = field(default_factory=dict)
    version: str = "unknown"

    def as_audit(self) -> dict[str, Any]:
        return {
            "policy": self.policy,
            "allow": self.allow,
            "reasons": list(self.reasons),
            "policy_version": self.version,
        }


class PolicyClient:
    def __init__(self, base_url: str, client: httpx.AsyncClient, timeout: float = 2.0) -> None:
        names = ("model", "document", "tool", "approval", "admin", "promotion")
        metrics.start_at_zero(metrics.POLICY_DECISIONS, *((name, "error") for name in names))
        self._base_url = base_url.rstrip("/")
        self._client = client
        self._timeout = timeout

    async def decide(self, policy: str, payload: dict[str, Any]) -> Decision:
        """Evaluate ``lsk.<policy>.decision``.

        Raises DependencyUnavailable when OPA cannot give a well-formed answer:
        an undefined or malformed result is never interpreted as permission.
        """
        try:
            response = await self._client.post(
                f"{self._base_url}/v1/data/lsk/{policy}/decision", json={"input": payload}, timeout=self._timeout
            )
            response.raise_for_status()
            result = response.json()["result"]
            if not isinstance(result["allow"], bool):
                raise TypeError("allow must be a boolean")
            decision = Decision(
                policy=policy,
                allow=result["allow"],
                reasons=tuple(sorted(result.get("reasons", []))),
                obligations=result.get("obligations", {}),
                version=str(result.get("policy_version", "unknown")),
            )
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            metrics.POLICY_DECISIONS.labels(policy, "error").inc()
            raise DependencyUnavailable("policy engine unavailable; request denied") from exc
        metrics.POLICY_DECISIONS.labels(policy, "allow" if decision.allow else "deny").inc()
        return decision

    async def data(self, path: str) -> Any:
        """Read reviewed catalog data (tools, applications) from the active bundle."""
        try:
            response = await self._client.get(f"{self._base_url}/v1/data/{path}", timeout=self._timeout)
            response.raise_for_status()
            return response.json()["result"]
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            raise DependencyUnavailable("policy catalog unavailable") from exc

    async def authorize(self, principal: Principal, action: str, resource_tenant: str | None = None) -> Decision:
        """Authorize an administrative or read action; raise when it is not permitted."""
        decision = await self.decide(
            "admin",
            {"subject": principal.as_policy_input(), "action": action, "resource_tenant": resource_tenant},
        )
        if not decision.allow:
            raise Forbidden(f"action {action} is not permitted", details={"reasons": list(decision.reasons)})
        return decision
