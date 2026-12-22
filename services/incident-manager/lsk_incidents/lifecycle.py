"""Incident rules that do not touch I/O: severity, allowed transitions, postmortem text."""

from __future__ import annotations

from datetime import datetime
from typing import Any

SEVERITIES = ("sev1", "sev2", "sev3", "sev4")  # most to least severe

TRANSITIONS: dict[str, frozenset[str]] = {
    "open": frozenset({"acknowledged", "investigating", "mitigated", "resolved"}),
    "acknowledged": frozenset({"investigating", "mitigated", "resolved"}),
    "investigating": frozenset({"mitigated", "resolved"}),
    "mitigated": frozenset({"investigating", "resolved"}),
    "resolved": frozenset({"closed"}),
    "closed": frozenset(),
}


def severity(labels: dict[str, str], tier: int) -> str:
    level = labels.get("severity", "warning")
    if level == "critical":
        # A paging SLO alert on a tier-1 service means users are affected now.
        return "sev1" if tier == 1 and "slo" in labels else "sev2"
    return "sev3" if level == "warning" else "sev4"


def more_severe(a: str, b: str) -> str:
    return min(a, b, key=SEVERITIES.index)


def can_transition(current: str, target: str) -> bool:
    return target in TRANSITIONS[current]


def _minutes(start: datetime | None, end: datetime | None) -> str:
    return f"{(end - start).total_seconds() / 60:.1f} minutes" if start and end else "not recorded"


def postmortem(incident: dict[str, Any], timeline: list[dict[str, Any]], alerts: list[dict[str, Any]]) -> str:
    """Draft from recorded facts only. Anything needing judgement is left for a person, visibly."""
    started = min((alert["starts_at"] for alert in alerts), default=incident["created_at"])
    lines = [
        f"# Postmortem: INC-{incident['number']} {incident['title']}",
        "",
        "Generated from recorded incident data. Sections marked **To complete** need human analysis.",
        "",
        f"- Severity: {incident['severity']}",
        f"- Service: {incident['service']} (owner: {incident['owner_team']})",
        f"- Alerts grouped: {len(alerts)}",
        f"- First alert started: {started.isoformat()}",
        f"- Time to detect (alert start to incident): {_minutes(started, incident['created_at'])}",
        f"- Time to acknowledge: {_minutes(incident['created_at'], incident['acknowledged_at'])}",
        f"- Time to mitigate: {_minutes(incident['created_at'], incident['mitigated_at'])}",
        f"- Time to resolve: {_minutes(incident['created_at'], incident['resolved_at'])}",
        "",
        "## Timeline",
        "",
        *(f"- {e['occurred_at'].isoformat()} [{e['kind']}] {e['actor']}: {e['message']}" for e in timeline),
        "",
        "## Contributing factors",
        "",
        "**To complete.**",
        "",
        "## What went well, what did not",
        "",
        "**To complete.**",
        "",
        "## Follow-up actions (owner, due date)",
        "",
        "**To complete.**",
    ]
    return "\n".join(lines)
