"""Evaluation service: versioned runs, human review, and the promotion gate."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any, Literal
from uuid import UUID

import httpx
from fastapi import FastAPI, Request
from lsk_shared import metrics
from lsk_shared.db import rows
from lsk_shared.errors import Conflict, DependencyUnavailable, Forbidden, NotFound
from lsk_shared.retrieval import DocumentStore
from lsk_shared.service import Caller, Context, Ctx, create_app
from pydantic import BaseModel, ConfigDict, Field

from . import datasets, scoring
from .runner import EVAL_TENANT, Runner

VERSION = r"^[a-z0-9.-]{1,40}$"


async def lifespan(app: FastAPI, context: Context) -> AsyncIterator[None]:
    app.state.runner = Runner(context.settings, context.http)
    # Restore gauges after a restart so a known regression does not disappear from alerting.
    for record in await context.database.fetch(
        "SELECT DISTINCT ON (model) model, metrics, gate_passed FROM evaluation.runs"
        " WHERE status = 'completed' AND stage = 'postdeployment' ORDER BY model, started_at DESC"
    ):
        _publish(record["model"], record["metrics"], record["gate_passed"])
    yield


app = create_app("evaluation", redis=True, lifespan=lifespan)


def _publish(model: str, values: dict[str, float], passed: bool) -> None:
    metrics.EVAL_GATE.labels(model).set(int(passed))
    for name, value in values.items():
        metrics.EVAL_METRIC.labels(model, name).set(value)


class StartRun(BaseModel):
    model_config = ConfigDict(extra="forbid")
    dataset: str = Field(pattern=r"^[a-z0-9-]{1,60}$")
    model: str = Field(pattern=r"^[a-z0-9-]{1,60}$")
    model_version: str = Field(pattern=VERSION)
    stage: Literal["predeployment", "postdeployment"] = "predeployment"


async def _gate(context: Context, principal: Any, run: dict[str, Any], version: str) -> Any:
    return await context.policy.decide(
        "promotion",
        {"subject": principal.as_policy_input(), "model": run["model"], "model_version": version, "run": run},
    )


@app.post("/v1/runs", status_code=201)
async def start_run(body: StartRun, principal: Caller, context: Ctx, request: Request) -> dict[str, Any]:
    """Run synchronously: datasets are small, and the caller (CI or a CronJob) needs the verdict."""
    await context.policy.authorize(principal, "evaluation.run")
    dataset = datasets.load(context.settings.dataset_dir, body.dataset)
    store = DocumentStore(context.database)
    for document in dataset.documents:
        await store.put(EVAL_TENANT, document.collection, document.id, document.title, document.text, "internal")
    config = {"scorer": "deterministic-lexical-1", "support_threshold": scoring.SUPPORT_THRESHOLD, "top_k": 3}
    run_id = await context.database.fetchval(
        "INSERT INTO evaluation.runs (dataset, dataset_version, dataset_sha256, config, model, model_version, stage,"
        " status, triggered_by) VALUES ($1,$2,$3,$4,$5,$6,$7,'running',$8) RETURNING run_id",
        dataset.name,
        dataset.version,
        dataset.sha256,
        config,
        body.model,
        body.model_version,
        body.stage,
        principal.subject,
    )
    try:
        samples = await request.app.state.runner.run(dataset, f"{body.model}@{body.model_version}")
        results = scoring.aggregate(sample["scores"] for sample in samples)
        results = {name: value for name, value in results.items() if value == value}  # drop NaN: absent means failed
        run = {
            "model": body.model,
            "model_version": body.model_version,
            "status": "completed",
            "cases": len(samples),
            "age_hours": 0,
            "metrics": results,
        }
        decision = await _gate(context, principal, run, body.model_version)
    except Exception:
        await context.database.execute(
            "UPDATE evaluation.runs SET status = 'failed', finished_at = now() WHERE run_id = $1", run_id
        )
        raise
    passed, failures = decision.obligations["gate_passed"], sorted(decision.obligations["gate_failures"])
    async with context.database.acquire() as connection, connection.transaction():
        await connection.executemany(
            "INSERT INTO evaluation.samples (run_id, case_id, scores, answer, request_id) VALUES ($1,$2,$3,$4,$5)",
            [(run_id, s["case_id"], s["scores"], s["answer"], s["request_id"]) for s in samples],
        )
        await connection.execute(
            "UPDATE evaluation.runs SET status = 'completed', metrics = $2, gate_passed = $3, gate_reasons = $4,"
            " policy_version = $5, finished_at = now() WHERE run_id = $1",
            run_id,
            results,
            passed,
            failures,
            decision.version,
        )
    if body.stage == "postdeployment":
        # Only live quality drives alerts; a rejected candidate is the gate working, not an incident.
        _publish(body.model, results, passed)
    await context.audit.emit(
        "evaluation",
        "evaluation.complete",
        f"model/{body.model}@{body.model_version}",
        "success" if passed else "failure",
        principal,
        severity="info" if passed else "medium",
        run_id=str(run_id),
        dataset=f"{dataset.name}@{dataset.version}",
        failures=failures,
    )
    return {
        "run_id": run_id,
        "cases": len(samples),
        "metrics": results,
        "gate_passed": passed,
        "gate_failures": failures,
    }


@app.get("/v1/runs")
async def list_runs(principal: Caller, context: Ctx, model: str | None = None) -> list[dict[str, Any]]:
    await context.policy.authorize(principal, "evaluation.read")
    return rows(
        await context.database.fetch(
            "SELECT run_id, dataset, dataset_version, left(dataset_sha256, 12) AS dataset_digest, model, model_version,"
            " stage, status, metrics, gate_passed, gate_reasons, triggered_by, started_at, finished_at"
            " FROM evaluation.runs WHERE ($1::text IS NULL OR model = $1) ORDER BY started_at DESC LIMIT 100",
            model,
        )
    )


@app.get("/v1/runs/{run_id}/samples")
async def samples(run_id: UUID, principal: Caller, context: Ctx) -> list[dict[str, Any]]:
    await context.policy.authorize(principal, "evaluation.read")
    return rows(
        await context.database.fetch("SELECT * FROM evaluation.samples WHERE run_id = $1 ORDER BY case_id", run_id)
    )


class Review(BaseModel):
    model_config = ConfigDict(extra="forbid")
    label: Literal["acceptable", "unacceptable"]


@app.put("/v1/runs/{run_id}/samples/{case_id}/review")
async def review(run_id: UUID, case_id: str, body: Review, principal: Caller, context: Ctx) -> dict[str, Any]:
    await context.policy.authorize(principal, "evaluation.review")
    if principal.kind != "user":
        raise Forbidden("reviews must come from a person")
    record = await context.database.fetchrow(
        "UPDATE evaluation.samples SET human_label = $3, reviewed_by = $4, reviewed_at = now()"
        " WHERE run_id = $1 AND case_id = $2 RETURNING scores",
        run_id,
        case_id,
        body.label,
        principal.subject,
    )
    if record is None:
        raise NotFound("sample not found")
    await context.audit.emit(
        "evaluation", "sample.review", f"run/{run_id}/{case_id}", "success", principal, label=body.label
    )
    return {"case_id": case_id, "human_label": body.label, "automatic_label": scoring.auto_label(record["scores"])}


@app.get("/v1/agreement")
async def agreement(principal: Caller, context: Ctx) -> dict[str, Any]:
    """How often the deterministic scorers agree with people. Low agreement means the gate is measuring the wrong thing."""
    await context.policy.authorize(principal, "evaluation.read")
    records = await context.database.fetch(
        "SELECT scores, human_label FROM evaluation.samples WHERE human_label IS NOT NULL"
    )
    return scoring.agreement([(scoring.auto_label(r["scores"]), r["human_label"]) for r in records])


class Promote(BaseModel):
    model_config = ConfigDict(extra="forbid")
    model: str
    model_version: str = Field(pattern=VERSION)
    run_id: UUID


@app.post("/v1/promotions")
async def promote(body: Promote, principal: Caller, context: Ctx) -> dict[str, Any]:
    await context.policy.authorize(principal, "evaluation.promote")
    record = await context.database.fetchrow(
        "SELECT r.*, extract(epoch FROM now() - r.started_at)::float8 / 3600 AS age_hours,"
        " (SELECT count(*) FROM evaluation.samples s WHERE s.run_id = r.run_id) AS cases"
        " FROM evaluation.runs r WHERE run_id = $1",
        body.run_id,
    )
    if record is None:
        raise NotFound("evaluation run not found")
    # Thresholds are applied to stored results again, so a policy change since the run takes effect.
    run = {k: record[k] for k in ("model", "model_version", "status", "metrics", "age_hours", "cases")}
    decision = await context.policy.decide(
        "promotion",
        {"subject": principal.as_policy_input(), "model": body.model, "model_version": body.model_version, "run": run},
    )
    promotion_id = await context.database.fetchval(
        "INSERT INTO evaluation.promotions (model, model_version, run_id, allowed, reasons, requested_by,"
        " policy_version) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING promotion_id",
        body.model,
        body.model_version,
        body.run_id,
        decision.allow,
        list(decision.reasons),
        principal.subject,
        decision.version,
    )
    await context.audit.emit(
        "deployment",
        "promotion.request",
        f"model/{body.model}@{body.model_version}",
        "allow" if decision.allow else "deny",
        principal,
        severity="info" if decision.allow else "medium",
        required=True,
        promotion_id=str(promotion_id),
        run_id=str(body.run_id),
        **decision.as_audit(),
    )
    if not decision.allow:
        raise Conflict("promotion refused by the evaluation gate", details={"reasons": list(decision.reasons)})
    try:
        response = await context.http.post(
            f"{context.settings.gateway_url}/v1/admin/promotions",
            json={"model": body.model, "version": body.model_version, "promotion_id": str(promotion_id)},
            headers=await context.tokens.headers(),
        )
        response.raise_for_status()
    except httpx.HTTPError as exc:
        raise DependencyUnavailable("the gateway did not apply the promotion") from exc
    return {"promotion_id": promotion_id, **response.json()}


@app.get("/v1/promotions")
async def list_promotions(principal: Caller, context: Ctx) -> list[dict[str, Any]]:
    await context.policy.authorize(principal, "evaluation.read")
    return rows(await context.database.fetch("SELECT * FROM evaluation.promotions ORDER BY created_at DESC LIMIT 100"))
