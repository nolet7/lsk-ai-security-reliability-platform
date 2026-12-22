"""AI security gateway: the only network path from applications to model providers."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import StreamingResponse
from lsk_shared import metrics
from lsk_shared.db import rows
from lsk_shared.errors import NotFound
from lsk_shared.pii import get_engine
from lsk_shared.retrieval import DocumentStore
from lsk_shared.service import Caller, Context, Ctx, create_app
from lsk_shared.telemetry import Stopwatch

from .limits import Limiter
from .models import ChatRequest, PromoteRoute, RateOverride, RouteUpdate
from .pipeline import Pipeline
from .routing import Router


async def _initialise_metrics(context: Context) -> None:
    catalog = await context.policy.data("lsk/applications")
    metrics.start_at_zero(
        metrics.INFERENCE,
        *(
            (application, model, outcome)
            for application, details in catalog.items()
            for model in details["models"]
            for outcome in metrics.INFERENCE_OUTCOMES
        ),
    )
    metrics.start_at_zero(
        metrics.PROVIDER_ATTEMPTS,
        *(
            (route["provider"], route["route_id"], outcome)
            for route in await context.database.fetch("SELECT provider, route_id FROM gateway.model_routes")
            for outcome in ("success", "error", "timeout", "short_circuited")
        ),
    )
    metrics.start_at_zero(metrics.RETRIEVAL, ("success",), ("empty",), ("error",))
    chat = "/v1/chat/completions"
    metrics.start_at_zero(
        metrics.HTTP_REQUESTS, *(("security-gateway", chat, "POST", code) for code in ("200", "500", "502", "503"))
    )


async def lifespan(app: FastAPI, context: Context) -> AsyncIterator[None]:
    engine = get_engine(context.settings.pii_engine)
    engine.analyze("warm up the language model for Jane Example")
    app.state.router_ = Router(context.settings, context.database)
    await _initialise_metrics(context)
    app.state.limiter = Limiter(context.cache, context.database)
    app.state.pipeline = Pipeline(
        context, app.state.router_, app.state.limiter, DocumentStore(context.database), engine
    )
    yield


async def ready(context: Context) -> None:
    # Without policy every protected request would be denied, so stop receiving traffic instead.
    await context.policy.data("lsk/meta/version")


app = create_app("security-gateway", lifespan=lifespan, readiness=ready)


@app.post("/v1/chat/completions", response_model=None)
async def chat(body: ChatRequest, principal: Caller, request: Request) -> dict[str, Any] | StreamingResponse:
    pipeline: Pipeline = request.app.state.pipeline
    admission = await pipeline.admit(body, principal, Stopwatch())
    if not body.stream:
        return await pipeline.complete(admission)
    mode = admission.decision.obligations["stream_mode"]
    return StreamingResponse(
        pipeline.stream(admission),
        media_type="text/event-stream",
        headers={"X-LSK-Output-Check": mode, "X-Accel-Buffering": "no"},
    )


@app.get("/v1/me")
async def me(principal: Caller) -> dict[str, Any]:
    return principal.as_policy_input()


def _scope(principal: Any, tenant: str | None) -> str | None:
    """Platform staff may ask for all tenants (None); everyone else defaults to their own."""
    return tenant if tenant or principal.is_platform else principal.tenant


@app.get("/v1/admin/usage")
async def usage(
    principal: Caller, context: Ctx, tenant: str | None = None, application: str | None = None, hours: int = 24
) -> dict[str, Any]:
    tenant = _scope(principal, tenant)
    await context.policy.authorize(principal, "gateway.overview", tenant)
    hours = max(1, min(hours, 24 * 31))
    where = (
        "occurred_at > now() - make_interval(hours => $1) AND ($2::text IS NULL OR tenant = $2)"
        " AND ($3::text IS NULL OR application = $3)"
    )
    pool = context.database
    totals = await pool.fetch(
        "SELECT application, tenant, model, count(*) AS requests,"
        " count(*) FILTER (WHERE outcome = 'success') AS succeeded,"
        " count(*) FILTER (WHERE outcome IN ('denied', 'blocked')) AS denied,"
        " count(*) FILTER (WHERE outcome IN ('provider_error', 'dependency_error', 'invalid_output')) AS failed,"
        " sum(input_tokens) AS input_tokens, sum(output_tokens) AS output_tokens,"
        " sum(cost_usd)::float8 AS estimated_cost_usd, bool_or(synthetic) AS includes_synthetic,"
        " percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE outcome = 'success') AS p95_ms"
        f" FROM gateway.usage_events WHERE {where} GROUP BY 1, 2, 3 ORDER BY requests DESC LIMIT 200",
        hours,
        tenant,
        application,
    )
    series = await pool.fetch(
        "SELECT to_timestamp(floor(extract(epoch FROM occurred_at) / $4) * $4) AS bucket, count(*) AS requests,"
        " sum(input_tokens + output_tokens) AS tokens, count(*) FILTER (WHERE outcome <> 'success') AS unsuccessful"
        f" FROM gateway.usage_events WHERE {where} GROUP BY 1 ORDER BY 1",
        hours,
        tenant,
        application,
        max(60, hours * 3600 // 48),
    )
    return {"totals": rows(totals), "series": rows(series), "hours": hours}


@app.get("/v1/admin/applications")
async def applications(principal: Caller, context: Ctx) -> list[dict[str, Any]]:
    tenant = _scope(principal, None)
    await context.policy.authorize(principal, "gateway.overview", tenant)
    catalog = await context.policy.data("lsk/applications")
    return [
        {"application": name, **details}
        for name, details in sorted(catalog.items())
        if tenant is None or tenant in details["tenants"]
    ]


@app.get("/v1/admin/routes")
async def list_routes(principal: Caller, context: Ctx, request: Request) -> list[dict[str, Any]]:
    await context.policy.authorize(principal, "gateway.route.read")
    router: Router = request.app.state.router_
    records = await context.database.fetch(
        "SELECT r.route_id, r.model, r.version, r.provider, r.stage, r.enabled, r.disabled_reason, r.updated_by,"
        " r.updated_at, count(u.*) AS requests_1h, count(u.*) FILTER (WHERE u.outcome = 'success') AS succeeded_1h"
        " FROM gateway.model_routes r LEFT JOIN gateway.usage_events u"
        " ON u.route_id = r.route_id AND u.occurred_at > now() - interval '1 hour'"
        " GROUP BY r.route_id ORDER BY r.model, r.priority"
    )
    return [
        {
            **dict(record),
            "circuit_open": router.circuit_open(record["route_id"]),
            "synthetic": router.is_synthetic(record["provider"]),
        }
        for record in records
    ]


@app.patch("/v1/admin/routes/{route_id}")
async def update_route(route_id: str, body: RouteUpdate, principal: Caller, context: Ctx) -> dict[str, Any]:
    decision = await context.policy.authorize(principal, "gateway.route.update")
    # Audited first: an unrecorded configuration change must not happen.
    await context.audit.emit(
        "configuration",
        "route.update",
        f"route/{route_id}",
        "allow",
        principal,
        required=True,
        enabled=body.enabled,
        reason=body.reason,
        policy_version=decision.version,
    )
    record = await context.database.fetchrow(
        "UPDATE gateway.model_routes SET enabled = $2, disabled_reason = CASE WHEN $2 THEN NULL ELSE $3 END,"
        " updated_by = $4, updated_at = now() WHERE route_id = $1 RETURNING route_id, model, provider, enabled",
        route_id,
        body.enabled,
        body.reason,
        principal.subject,
    )
    if record is None:
        raise NotFound("unknown model route")
    return dict(record)


@app.post("/v1/admin/promotions")
async def promote(body: PromoteRoute, principal: Caller, context: Ctx) -> dict[str, Any]:
    """Called by the evaluation service after the deterministic gate has passed."""
    await context.policy.authorize(principal, "gateway.route.promote")
    await context.audit.emit(
        "deployment",
        "model.promote",
        f"model/{body.model}@{body.version}",
        "allow",
        principal,
        required=True,
        promotion_id=body.promotion_id,
    )
    async with context.database.acquire() as connection, connection.transaction():
        promoted = await connection.fetch(
            "UPDATE gateway.model_routes SET stage = 'promoted', updated_by = $3, updated_at = now()"
            " WHERE model = $1 AND version = $2 AND stage <> 'retired' RETURNING route_id",
            body.model,
            body.version,
            principal.subject,
        )
        if not promoted:
            raise NotFound("no deployable route exists for this model version")
        # The previous version stays available as a candidate, which makes rollback a promotion.
        await connection.execute(
            "UPDATE gateway.model_routes SET stage = 'candidate', updated_by = $3, updated_at = now()"
            " WHERE model = $1 AND version <> $2 AND stage = 'promoted'",
            body.model,
            body.version,
            principal.subject,
        )
    return {"model": body.model, "version": body.version, "routes": [r["route_id"] for r in promoted]}


@app.put("/v1/admin/rate-overrides/{application}")
async def rate_override(application: str, body: RateOverride, principal: Caller, context: Ctx) -> dict[str, Any]:
    await context.policy.authorize(principal, "gateway.rate.update")
    if application not in await context.policy.data("lsk/applications"):
        raise NotFound("unknown application")
    await context.audit.emit(
        "configuration",
        "rate.override",
        f"application/{application}",
        "allow",
        principal,
        required=True,
        requests_per_minute=body.requests_per_minute,
        ttl_minutes=body.ttl_minutes,
    )
    record = await context.database.fetchrow(
        "INSERT INTO gateway.rate_overrides VALUES ($1, $2, $3, now() + make_interval(mins => $4))"
        " ON CONFLICT (application) DO UPDATE SET requests_per_minute = $2, updated_by = $3,"
        " expires_at = excluded.expires_at RETURNING application, requests_per_minute, expires_at",
        application,
        body.requests_per_minute,
        principal.subject,
        body.ttl_minutes,
    )
    return dict(record)
