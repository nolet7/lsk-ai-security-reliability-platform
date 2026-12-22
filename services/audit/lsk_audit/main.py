"""Audit service: sole writer of the audit log, and source of governance evidence."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
from collections.abc import AsyncIterator
from contextlib import suppress
from datetime import UTC, datetime
from typing import Annotated, Any

import httpx
import yaml
from fastapi import FastAPI, Query, Request
from fastapi.responses import StreamingResponse
from lsk_shared.audit import AuditEvent
from lsk_shared.db import rows
from lsk_shared.service import Caller, Context, Ctx, create_app

from .chain import AuditLog, drain_spool


async def lifespan(app: FastAPI, context: Context) -> AsyncIterator[None]:
    app.state.log = AuditLog(context.database, context.settings.audit_signing_key.get_secret_value())
    drain = asyncio.create_task(drain_spool(context.cache, app.state.log))
    yield
    drain.cancel()
    with suppress(asyncio.CancelledError):
        await drain


app = create_app("audit", database=lambda s: s.audit_database_url.get_secret_value(), lifespan=lifespan)


@app.post("/v1/events", status_code=201)
async def append(event: AuditEvent, principal: Caller, context: Ctx, request: Request) -> dict[str, int]:
    await context.policy.authorize(principal, "audit.append")
    return {"seq": await request.app.state.log.append(event, principal.application)}


def _tenant(principal: Any, tenant: str | None) -> str | None:
    return tenant if tenant or principal.is_platform else principal.tenant


_FILTER = (
    "occurred_at > now() - make_interval(hours => $1) AND ($2::text IS NULL OR tenant = $2)"
    " AND ($3::text IS NULL OR category = $3) AND ($4::text IS NULL OR application = $4)"
    " AND ($5::text IS NULL OR correlation_id = $5)"
)
Hours = Annotated[int, Query(ge=1, le=24 * 366)]


@app.get("/v1/events")
async def search(
    principal: Caller,
    context: Ctx,
    tenant: str | None = None,
    category: str | None = None,
    application: str | None = None,
    correlation_id: str | None = None,
    decision: str | None = None,
    hours: Hours = 24,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[dict[str, Any]]:
    tenant = _tenant(principal, tenant)
    await context.policy.authorize(principal, "audit.read", tenant)
    return rows(
        await context.database.fetch(
            "SELECT seq, event_id, occurred_at, category, action, resource, decision, severity, actor, application,"
            f" tenant, correlation_id, trace_id, detail FROM audit.events WHERE {_FILTER}"
            " AND ($6::text IS NULL OR decision = $6) ORDER BY seq DESC LIMIT $7",
            hours,
            tenant,
            category,
            application,
            correlation_id,
            decision,
            limit,
        )
    )


@app.get("/v1/summary")
async def summary(
    principal: Caller, context: Ctx, tenant: str | None = None, application: str | None = None, hours: Hours = 24
) -> dict[str, Any]:
    tenant = _tenant(principal, tenant)
    await context.policy.authorize(principal, "audit.read", tenant)
    scope = (
        "occurred_at > now() - make_interval(hours => $1) AND ($2::text IS NULL OR tenant = $2)"
        " AND ($3::text IS NULL OR application = $3)"
    )
    pool = context.database
    by_category = await pool.fetch(
        f"SELECT category, decision, count(*) AS events FROM audit.events WHERE {scope} GROUP BY 1, 2 ORDER BY 1, 2",
        hours,
        tenant,
        application,
    )
    security = await pool.fetch(
        "SELECT action, severity, application, tenant, count(*) AS events, max(occurred_at) AS last_seen"
        f" FROM audit.events WHERE category = 'security' AND {scope} GROUP BY 1, 2, 3, 4 ORDER BY events DESC LIMIT 50",
        hours,
        tenant,
        application,
    )
    denials = await pool.fetch(
        "SELECT reason, count(*) AS events FROM audit.events, jsonb_array_elements_text(detail->'reasons') AS reason"
        f" WHERE decision = 'deny' AND category <> 'security' AND jsonb_typeof(detail->'reasons') = 'array' AND {scope}"
        " GROUP BY 1 ORDER BY 2 DESC LIMIT 20",
        hours,
        tenant,
        application,
    )
    # "Suspicious" is a transparent rule, not a model: repeated denied or blocked actions by one identity.
    suspicious = await pool.fetch(
        "SELECT actor, application, tenant, count(*) AS denied, count(DISTINCT action) AS distinct_actions,"
        f" max(occurred_at) AS last_seen FROM audit.events WHERE decision = 'deny' AND {scope}"
        " GROUP BY 1, 2, 3 HAVING count(*) >= 5 ORDER BY 4 DESC LIMIT 20",
        hours,
        tenant,
        application,
    )
    return {
        "by_category": rows(by_category),
        "security_events": rows(security),
        "denial_reasons": rows(denials),
        "suspicious_actors": rows(suspicious),
    }


@app.get("/v1/verify")
async def verify(principal: Caller, context: Ctx, request: Request) -> dict[str, Any]:
    await context.policy.authorize(principal, "audit.verify")
    result: dict[str, Any] = await request.app.state.log.verify()
    return result


@app.get("/v1/controls")
async def controls(principal: Caller, context: Ctx) -> list[dict[str, Any]]:
    """The control matrix joined with live evidence counts from the audit log."""
    tenant = _tenant(principal, None)
    await context.policy.authorize(principal, "audit.read", tenant)
    catalog = yaml.safe_load(context.settings.controls_file.read_text())["controls"]
    counts = await context.database.fetch(
        "SELECT category, action, count(*) AS events, max(occurred_at) AS latest FROM audit.events"
        " WHERE occurred_at > now() - interval '30 days' AND ($1::text IS NULL OR tenant = $1) GROUP BY 1, 2",
        tenant,
    )
    result = []
    for control in catalog:
        wanted = control.get("audit_evidence", [])
        matching = [r for r in counts if r["category"] in wanted or f"{r['category']}:{r['action']}" in wanted]
        result.append(
            {
                **control,
                "evidence_events_30d": sum(r["events"] for r in matching),
                "latest_evidence": max((r["latest"] for r in matching), default=None),
            }
        )
    return result


@app.get("/v1/export")
async def export(
    principal: Caller, context: Ctx, request: Request, tenant: str | None = None, hours: Hours = 24
) -> StreamingResponse:
    """JSON Lines evidence export ending in a signed manifest."""
    tenant = _tenant(principal, tenant)
    decision = await context.policy.authorize(principal, "audit.export", tenant)
    log: AuditLog = request.app.state.log
    await context.audit.emit(
        "data_access",
        "audit.export",
        f"audit/{tenant or 'all'}",
        "allow",
        principal,
        required=True,
        hours=hours,
        policy_version=decision.version,
    )
    anchor = await log.checkpoint_now()
    key = context.settings.audit_signing_key.get_secret_value().encode()

    async def lines() -> AsyncIterator[str]:
        digest, count = hashlib.sha256(), 0
        async with context.database.acquire() as connection, connection.transaction(readonly=True):
            cursor = connection.cursor(
                "SELECT * FROM audit.events WHERE occurred_at > now() - make_interval(hours => $1)"
                " AND ($2::text IS NULL OR tenant = $2) AND seq <= $3 ORDER BY seq",
                hours,
                tenant,
                anchor["seq"],
                prefetch=500,
            )
            async for row in cursor:
                line = json.dumps(dict(row), default=str, sort_keys=True) + "\n"
                digest.update(line.encode())
                count += 1
                yield line
        manifest = {
            "manifest": {
                "exported_at": datetime.now(UTC).isoformat(),
                "exported_by": principal.subject,
                "tenant": tenant,
                "events": count,
                "content_sha256": digest.hexdigest(),
                "chain_anchor": {key_: anchor[key_] for key_ in ("seq", "event_hash", "signature")},
            }
        }
        body = json.dumps(manifest["manifest"], sort_keys=True)
        manifest["signature"] = hmac.new(key, body.encode(), hashlib.sha256).hexdigest()  # type: ignore[assignment]
        yield json.dumps(manifest, sort_keys=True) + "\n"

    name = f"audit-evidence-{datetime.now(UTC):%Y%m%dT%H%M%SZ}.jsonl"
    return StreamingResponse(
        lines(), media_type="application/x-ndjson", headers={"Content-Disposition": f'attachment; filename="{name}"'}
    )


_COMPONENTS = {
    "security-gateway": "gateway_url",
    "mcp-gateway": "mcp_gateway_url",
    "approval": "approval_url",
    "evaluation": "evaluation_url",
    "incident-manager": "incident_url",
    "incident-investigator": "investigator_url",
}


@app.get("/v1/platform-health")
async def platform_health(principal: Caller, context: Ctx) -> list[dict[str, Any]]:
    """Live readiness of every component, measured when asked."""
    await context.policy.authorize(principal, "audit.read", _tenant(principal, None))

    async def probe(name: str, url: str) -> dict[str, Any]:
        try:
            response = await context.http.get(url, timeout=2)
            return {"component": name, "ready": response.status_code == 200}
        except httpx.HTTPError as exc:
            return {"component": name, "ready": False, "cause": type(exc).__name__}

    probes = [probe(name, f"{getattr(context.settings, field)}/readyz") for name, field in _COMPONENTS.items()]
    return list(await asyncio.gather(*probes, probe("policy-engine", f"{context.settings.opa_url}/health?bundles")))
