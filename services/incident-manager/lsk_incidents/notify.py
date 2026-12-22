"""Notification adapters.

The synthetic ticket is always created. Slack, PagerDuty and Jira are real API
clients that stay inactive until their credentials are configured; when they
are inactive that is logged as "not configured", never reported as delivered.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import Any

from lsk_shared.service import Context

logger = logging.getLogger(__name__)


async def synthetic_ticket(context: Context, incident: dict[str, Any], message: str) -> str:
    ticket_id = f"INC-{incident['number']}"
    await context.database.execute(
        "INSERT INTO synthetic.tickets (ticket_id, tenant, title, body, created_by) VALUES ($1, 'platform', $2, $3,"
        " 'incident-manager') ON CONFLICT (ticket_id) DO UPDATE SET body = synthetic.tickets.body || E'\\n' || $3",
        ticket_id,
        incident["title"],
        message,
    )
    return "delivered"


async def slack(context: Context, incident: dict[str, Any], message: str) -> str:
    url = context.settings.slack_webhook_url.get_secret_value()
    if not url:
        return "not configured"
    text = f"[{incident['severity']}] INC-{incident['number']} {incident['title']}\n{message}"
    (await context.http.post(url, json={"text": text})).raise_for_status()
    return "delivered"


async def pagerduty(context: Context, incident: dict[str, Any], message: str) -> str:
    key = context.settings.pagerduty_routing_key.get_secret_value()
    if not key:
        return "not configured"
    if incident["severity"] not in ("sev1", "sev2"):
        return "skipped: below paging severity"
    body = {
        "routing_key": key,
        "event_action": "trigger",
        "dedup_key": str(incident["incident_id"]),
        "payload": {
            "summary": f"INC-{incident['number']} {incident['title']}: {message}"[:1024],
            "source": incident["service"],
            "severity": "critical",
        },
    }
    (await context.http.post("https://events.pagerduty.com/v2/enqueue", json=body)).raise_for_status()
    return "delivered"


async def jira(context: Context, incident: dict[str, Any], message: str) -> str:
    settings = context.settings
    if not (settings.jira_base_url and settings.jira_project and settings.jira_api_token.get_secret_value()):
        return "not configured"
    if incident["escalation_level"]:
        return "skipped: issue is created once"
    body = {
        "fields": {
            "project": {"key": settings.jira_project},
            "issuetype": {"name": "Task"},
            "summary": f"INC-{incident['number']} {incident['title']}"[:250],
            "labels": ["lsk-incident", incident["severity"]],
        }
    }
    auth = (settings.jira_user, settings.jira_api_token.get_secret_value())
    (await context.http.post(f"{settings.jira_base_url}/rest/api/3/issue", json=body, auth=auth)).raise_for_status()
    return "delivered"


Adapter = Callable[[Context, dict[str, Any], str], Awaitable[str]]
ADAPTERS: dict[str, Adapter] = {"ticket": synthetic_ticket, "slack": slack, "pagerduty": pagerduty, "jira": jira}


async def notify(context: Context, incident: dict[str, Any], message: str) -> dict[str, str]:
    """Try every adapter. One failing channel must not stop the others."""
    results = {}
    for name, adapter in ADAPTERS.items():
        try:
            results[name] = await adapter(context, incident, message)
        except Exception as exc:
            logger.warning("notification failed", extra={"adapter": name, "cause": type(exc).__name__})
            results[name] = f"failed: {type(exc).__name__}"
    return results
