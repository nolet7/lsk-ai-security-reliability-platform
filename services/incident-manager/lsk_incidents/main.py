"""Incident manager: Alertmanager intake, incident lifecycle and SLO status."""

from __future__ import annotations

import asyncio
import hmac
import logging
from collections.abc import AsyncIterator
from contextlib import suppress
from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

import httpx
import yaml
from fastapi import BackgroundTasks, FastAPI, Header, Request
from lsk_shared import metrics, slo
from lsk_shared.db import rows
from lsk_shared.errors import Conflict, PlatformError, Unauthenticated
from lsk_shared.pii import scrub
from lsk_shared.service import Caller, Context, Ctx, create_app
from pydantic import BaseModel, ConfigDict, Field

from . import lifecycle
from .notify import notify
from .store import IncidentStore

logger = logging.getLogger(__name__)


async def _housekeeping(context: Context, store: IncidentStore) -> None:
    while True:
        try:
            for incident in await store.due_escalations():
                await notify(context, incident, f"Escalation level {incident['escalation_level']}: not acknowledged")
            counts = {
                r["severity"]: r["open"]
                for r in await context.database.fetch(
                    "SELECT severity, count(*) AS open FROM incident.incidents"
                    " WHERE status NOT IN ('resolved', 'closed') GROUP BY 1"
                )
            }
            for level in lifecycle.SEVERITIES:
                metrics.INCIDENTS_OPEN.labels(level).set(counts.get(level, 0))
        except Exception as exc:
            logger.warning("housekeeping failed", extra={"cause": type(exc).__name__})
        await asyncio.sleep(5)


async def lifespan(app: FastAPI, context: Context) -> AsyncIterator[None]:
    catalog = yaml.safe_load(context.settings.service_catalog_file.read_text())["services"]
    app.state.catalog = catalog
    app.state.store = IncidentStore(context.database, catalog, context.settings.escalation_seconds)
    app.state.slos = slo.load(context.settings.slo_file)
    task = asyncio.create_task(_housekeeping(context, app.state.store))
    yield
    task.cancel()
    with suppress(asyncio.CancelledError):
        await task


app = create_app("incident-manager", lifespan=lifespan)


class Alert(BaseModel):
    """The part of Alertmanager's webhook payload we use. Unknown fields are ignored on purpose."""

    status: Literal["firing", "resolved"]
    labels: dict[str, str] = Field(max_length=40)
    annotations: dict[str, str] = Field(default_factory=dict, max_length=20)
    startsAt: datetime  # noqa: N815 - external contract
    endsAt: datetime  # noqa: N815
    fingerprint: str = Field(pattern=r"^[a-f0-9]{8,64}$")


class AlertWebhook(BaseModel):
    version: Literal["4"]
    alerts: list[Alert] = Field(max_length=200)


async def _investigate(context: Context, incident_id: UUID) -> None:
    try:
        response = await context.http.post(
            f"{context.settings.investigator_url}/v1/investigations",
            json={"incident_id": str(incident_id)},
            headers=await context.tokens.headers(),
        )
        response.raise_for_status()
    except (httpx.HTTPError, PlatformError) as exc:
        # The incident is already open and will escalate to a person; the assistant is optional.
        logger.warning("investigation could not be started", extra={"cause": type(exc).__name__})


@app.post("/v1/alerts")
async def alerts(
    body: AlertWebhook,
    context: Ctx,
    request: Request,
    background: BackgroundTasks,
    authorization: Annotated[str, Header()] = "",
) -> dict[str, Any]:
    expected = context.settings.alert_webhook_token.get_secret_value()
    if len(expected) < 16 or not hmac.compare_digest(authorization.encode(), f"Bearer {expected}".encode()):
        raise Unauthenticated("invalid alert webhook credential")
    store: IncidentStore = request.app.state.store
    outcomes = []
    for alert in body.alerts:
        incident, action = await store.ingest(
            {
                "status": alert.status,
                "labels": alert.labels,
                "annotations": scrub(alert.annotations),
                "starts_at": alert.startsAt,
                "ends_at": alert.endsAt,
                "fingerprint": alert.fingerprint,
            }
        )
        outcomes.append({"alert": alert.labels.get("alertname"), "action": action})
        if incident is None or action != "created":
            continue
        await context.audit.emit(
            "incident",
            "incident.create",
            f"incident/{incident['number']}",
            "success",
            severity="high" if incident["severity"] in ("sev1", "sev2") else "low",
            service=incident["service"],
            level=incident["severity"],
        )
        delivered = await notify(context, incident, "Incident opened")
        await store.add_entry(
            context.database, incident["incident_id"], "notification", "system", "responders notified", delivered
        )
        if context.settings.auto_investigate and incident["severity"] in ("sev1", "sev2"):
            background.add_task(_investigate, context, incident["incident_id"])
    return {"processed": outcomes}


@app.get("/v1/incidents")
async def list_incidents(
    principal: Caller, context: Ctx, status: str | None = None, service: str | None = None, hours: int = 24 * 7
) -> list[dict[str, Any]]:
    await context.policy.authorize(principal, "incident.read")
    return rows(
        await context.database.fetch(
            "SELECT i.*, (SELECT v.status FROM incident.investigations v WHERE v.incident_id = i.incident_id"
            " ORDER BY v.created_at DESC LIMIT 1) AS investigation_status FROM incident.incidents i"
            " WHERE ($1::text IS NULL OR status = $1 OR ($1 = 'active' AND status NOT IN ('resolved', 'closed')))"
            " AND ($2::text IS NULL OR service = $2) AND created_at > now() - make_interval(hours => $3)"
            " ORDER BY created_at DESC LIMIT 200",
            status,
            service,
            hours,
        )
    )


@app.get("/v1/incidents/{incident_id}")
async def get_incident(incident_id: UUID, principal: Caller, context: Ctx, request: Request) -> dict[str, Any]:
    await context.policy.authorize(principal, "incident.read")
    details: dict[str, Any] = await request.app.state.store.details(incident_id)
    return details


class Transition(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["acknowledged", "investigating", "mitigated", "resolved", "closed"]
    note: str = Field(default="", max_length=1000)


class Note(BaseModel):
    model_config = ConfigDict(extra="forbid")
    message: str = Field(min_length=1, max_length=2000)
    data: dict[str, Any] = Field(default_factory=dict)


class Assign(BaseModel):
    model_config = ConfigDict(extra="forbid")
    assignee: str = Field(pattern=r"^[A-Za-z0-9._@-]{2,80}$")


async def _audit(context: Context, principal: Any, action: str, incident_id: UUID, **detail: Any) -> None:
    await context.audit.emit("incident", action, f"incident/{incident_id}", "success", principal, **detail)


@app.post("/v1/incidents/{incident_id}/transition")
async def transition(
    incident_id: UUID, body: Transition, principal: Caller, context: Ctx, request: Request
) -> dict[str, Any]:
    await context.policy.authorize(principal, "incident.update")
    if principal.kind != "user" and body.status in ("resolved", "closed"):
        raise Conflict("only a person may resolve or close an incident")
    updated: dict[str, Any] = await request.app.state.store.transition(
        incident_id, body.status, principal.subject, body.note
    )
    await _audit(context, principal, "incident.transition", incident_id, status=body.status)
    return updated


@app.post("/v1/incidents/{incident_id}/notes", status_code=201)
async def add_note(incident_id: UUID, body: Note, principal: Caller, context: Ctx, request: Request) -> dict[str, str]:
    await context.policy.authorize(principal, "incident.update")
    store: IncidentStore = request.app.state.store
    await store.get(incident_id)
    kind = "note" if principal.kind == "user" else "assistant"
    await store.add_entry(context.database, incident_id, kind, principal.subject, scrub(body.message), scrub(body.data))
    await _audit(context, principal, "incident.note", incident_id)
    return {"status": "recorded"}


@app.put("/v1/incidents/{incident_id}/assignee")
async def assign(incident_id: UUID, body: Assign, principal: Caller, context: Ctx, request: Request) -> dict[str, Any]:
    await context.policy.authorize(principal, "incident.update")
    store: IncidentStore = request.app.state.store
    await store.get(incident_id)
    await context.database.execute(
        "UPDATE incident.incidents SET assignee = $2 WHERE incident_id = $1", incident_id, body.assignee
    )
    await store.add_entry(
        context.database, incident_id, "assignment", principal.subject, f"assigned to {body.assignee}"
    )
    await _audit(context, principal, "incident.assign", incident_id, assignee=body.assignee)
    return await store.get(incident_id)


@app.post("/v1/incidents/{incident_id}/postmortem")
async def postmortem(incident_id: UUID, principal: Caller, context: Ctx, request: Request) -> dict[str, str]:
    await context.policy.authorize(principal, "incident.update")
    store: IncidentStore = request.app.state.store
    details = await store.details(incident_id)
    if details["status"] not in ("resolved", "closed"):
        raise Conflict("resolve the incident before drafting its postmortem")
    text = lifecycle.postmortem(details, details["timeline"], details["alerts"])
    await context.database.execute(
        "UPDATE incident.incidents SET postmortem = $2 WHERE incident_id = $1", incident_id, text
    )
    await _audit(context, principal, "incident.postmortem", incident_id)
    return {"postmortem": text}


@app.get("/v1/slo")
async def slo_status(
    principal: Caller, context: Ctx, request: Request, window: Literal["1h", "6h", "24h", "3d", "30d"] = "24h"
) -> dict[str, Any]:
    """Measured SLIs from Prometheus. No traffic yields null, not 100%."""
    await context.policy.authorize(principal, "slo.read")
    definitions: slo.SloFile = request.app.state.slos

    async def measure(item: slo.Slo) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "name": item.name,
            "description": item.description,
            "service": item.service,
            "objective": item.objective,
        }
        try:
            response = await context.http.get(
                f"{context.settings.prometheus_url}/api/v1/query", params={"query": item.error_ratio(window)}
            )
            response.raise_for_status()
            result = response.json()["data"]["result"]
        except (httpx.HTTPError, ValueError, KeyError):
            return {**entry, "state": "metrics_unavailable", "sli": None, "budget_consumed": None}
        if not result or result[0]["value"][1] == "NaN":
            return {**entry, "state": "no_data", "sli": None, "budget_consumed": None}
        ratio = max(0.0, float(result[0]["value"][1]))
        consumed = slo.budget_consumed(ratio, item.objective)
        state = "healthy" if consumed < 0.8 else "at_risk" if consumed <= 1 else "exhausted"
        return {**entry, "state": state, "sli": round(1 - ratio, 6), "budget_consumed": round(consumed, 4)}

    return {"window": window, "slos": list(await asyncio.gather(*(measure(item) for item in definitions.slos)))}
