"""Evidence correlation. Deterministic and explainable: rules weigh evidence, not a model.

A language model writes the summary sentence and nothing else. It cannot add a
hypothesis, choose an action or change a parameter.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any


def _samples(evidence: dict[str, Any], metric: str) -> list[dict[str, Any]]:
    return list((evidence.get(f"metric:{metric}") or {}).get("samples", []))


def hypotheses(evidence: dict[str, Any], service: str, now: datetime | None = None) -> list[dict[str, Any]]:
    """Rank possible causes, listing what supports and what weakens each one."""
    now = now or datetime.now(UTC)
    missing = sorted(name for name, value in evidence.items() if value is None)
    found: list[dict[str, Any]] = []

    def add(cause: str, statement: str, score: float, supports: list[str], weakens: list[str], **target: Any) -> None:
        found.append(
            {
                "cause": cause,
                "statement": statement,
                "score": round(score, 2),
                "supporting_evidence": supports,
                "weakening_evidence": weakens,
                "target": target,
            }
        )

    failing = {
        s["labels"]["provider"]: s["value"] for s in _samples(evidence, "provider_failure_ratio") if s["value"] >= 0.2
    }
    open_circuits = [s["labels"] for s in _samples(evidence, "circuit_open") if s["value"] >= 1]
    for provider in sorted(set(failing) | {c["provider"] for c in open_circuits}):
        circuits = sorted(c["route"] for c in open_circuits if c["provider"] == provider)
        supports, weakens = [], []
        if provider in failing:
            supports.append(f"metric provider_failure_ratio: {provider} failing {failing[provider]:.0%} of attempts")
        if circuits:
            supports.append(f"metric circuit_open: open on {', '.join(circuits)}")
        others = [s for s in _samples(evidence, "provider_failure_ratio") if s["labels"]["provider"] != provider]
        if others and all(s["value"] < 0.05 for s in others):
            supports.append("other providers are healthy, which points away from the gateway itself")
        elif len(failing) > 1:
            weakens.append("more than one provider is failing, which could mean a shared network or gateway fault")
        logs = " ".join((evidence.get("logs") or {}).get("lines", []))
        if "provider attempt failed" in logs:
            supports.append("logs: gateway reports failed provider attempts")
        if (evidence.get("traces") or {}).get("traces"):
            supports.append("traces: failed provider spans found")
        add(
            "provider_outage",
            f"Model provider {provider} is failing or timing out",
            0.35 + 0.15 * len(supports) - 0.2 * len(weakens),
            supports,
            weakens,
            provider=provider,
            routes=circuits,
        )

    for metric, cause, statement in (
        ("retrieval_error_ratio", "retrieval_failure", "Document retrieval or its database is failing"),
        ("policy_error_rate", "policy_engine_failure", "The policy engine is unreachable or returning errors"),
    ):
        values = [s["value"] for s in _samples(evidence, metric)]
        if values and max(values) > 0.01:
            add(cause, statement, 0.6, [f"metric {metric}: {max(values):.3f}"], [])

    limited = [s for s in _samples(evidence, "rate_limited_ratio") if s["value"] >= 0.2]
    for sample in limited:
        application = sample["labels"]["application"]
        supports = [f"metric rate_limited_ratio: {application} at {sample['value']:.0%}"]
        add("rate_limit_pressure", f"Application {application} is hitting its rate limit", 0.5, supports,
            ["high demand and abuse look the same in this metric"], application=application)  # fmt: skip

    for deployment in (evidence.get("deployments") or {}).get("deployments", []):
        deployed = datetime.fromisoformat(deployment["deployed_at"])
        if now - deployed < timedelta(hours=2):
            supports = [f"deployment {deployment['deployment_id']} ({deployment['version']}) at {deployed.isoformat()}"]
            weakens = ["timing alone does not show causation"]
            add("recent_change", f"Recent deployment of {service} introduced a fault", 0.35, supports, weakens)

    if not found:
        add("undetermined", "Available evidence does not support a specific cause", 0.0, [], [])
    for item in found:
        # Missing sources cap confidence: absence of evidence was not checked.
        score = max(0.0, item["score"] - 0.1 * len(missing))
        item["score"] = round(min(score, 0.95), 2)
        item["confidence"] = "high" if score >= 0.8 else "medium" if score >= 0.5 else "low"
        item["limitations"] = [
            "correlation from predefined rules; not proof of root cause",
            *([f"evidence unavailable: {', '.join(missing)}"] if missing else []),
        ]
    return sorted(found, key=lambda item: -item["score"])


def recommend(ranked: list[dict[str, Any]], routes: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Map the leading hypothesis to one predefined action, or to none (which means escalate)."""
    top = ranked[0]
    if top["confidence"] == "low" or top["cause"] != "provider_outage":
        return None
    promoted = [r for r in routes if r["enabled"] and r["stage"] == "promoted"]
    candidates = [
        r
        for r in promoted
        if r["provider"] == top["target"]["provider"]
        # Never propose removing a model's last route; that would turn degradation into an outage.
        and any(o["model"] == r["model"] and o["provider"] != r["provider"] for o in promoted)
    ]
    if not candidates:
        return None
    affected = top["target"]["routes"]
    best = max(candidates, key=lambda r: (r["route_id"] in affected, r.get("requests_1h") or 0, r["route_id"]))
    return {
        "tool": "ops.set_model_route",
        "arguments": {
            "route_id": best["route_id"],
            "enabled": False,
            "reason": f"Provider {best['provider']} degraded; use the healthy fallback route",
        },
        "rationale": f"Stops sending {best['model']} traffic to {best['provider']}; another enabled route remains",
        "rollback": {
            "tool": "ops.set_model_route",
            "arguments": {"route_id": best["route_id"], "enabled": True, "reason": "Provider recovered"},
        },
        "also_affected": [r["route_id"] for r in candidates if r is not best],
    }
