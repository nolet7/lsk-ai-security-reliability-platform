"""Incident investigation assistant service."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import suppress
from typing import Any
from uuid import UUID

import asyncpg
import httpx
from fastapi import FastAPI, Request
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.types import Command
from lsk_shared import metrics
from lsk_shared.db import rows
from lsk_shared.errors import Conflict, NotFound, PlatformError
from lsk_shared.service import Caller, Context, Ctx, create_app
from lsk_shared.telemetry import new_request_id, request_id_var, tracer
from psycopg import AsyncConnection
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool
from pydantic import BaseModel, ConfigDict

from . import graph

logger = logging.getLogger(__name__)
AGENT = "incident-investigator"
_REPORT = ("summary", "hypotheses", "runbooks", "recommendation", "approval", "decision", "execution", "verification")


class Service:
    def __init__(self, context: Context, workflow: Any) -> None:
        self._ctx, self._workflow = context, workflow
        outcomes = ("completed", "escalated", "rejected", "failed")
        metrics.start_at_zero(metrics.AGENT_RUNS, *((AGENT, outcome) for outcome in outcomes))
        self._tasks: set[asyncio.Task[None]] = set()

    def spawn(self, investigation_id: str, payload: Any) -> None:
        task = asyncio.create_task(self._advance(investigation_id, payload))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _advance(self, investigation_id: str, payload: Any) -> None:
        """Run until the next pause or the end, then store the report."""
        request_id_var.set(new_request_id(investigation_id))
        status = "failed"
        state: dict[str, Any] = {}
        with tracer.start_as_current_span("agent.investigate") as span:
            span.set_attribute("lsk.agent_run_id", investigation_id)
            try:
                config = {"configurable": {"thread_id": investigation_id}, "recursion_limit": 25}
                async with asyncio.timeout(180):
                    state = await self._workflow.ainvoke(payload, config)
                status = "awaiting_approval" if state.get("__interrupt__") else state["outcome"]
            except Exception:
                logger.exception("investigation failed")
        report = {key: state[key] for key in _REPORT if key in state}
        await self._ctx.database.execute(
            "UPDATE incident.investigations SET status = $2, report = report || $3, approval_id = $4, updated_at = now()"
            " WHERE investigation_id = $1",
            UUID(investigation_id),
            status,
            report,
            UUID(state["approval"]["approval_id"]) if state.get("approval") else None,
        )
        if status != "awaiting_approval":
            metrics.AGENT_RUNS.labels(AGENT, status).inc()
        await self._ctx.audit.emit(
            "incident",
            "investigation.update",
            f"investigation/{investigation_id}",
            "pending" if status == "awaiting_approval" else "failure" if status == "failed" else "success",
            status=status,
        )

    async def start(self, incident: dict[str, Any]) -> UUID:
        try:
            investigation_id: UUID = await self._ctx.database.fetchval(
                "INSERT INTO incident.investigations (incident_id, status) VALUES ($1, 'running')"
                " RETURNING investigation_id",
                incident["incident_id"],
            )
        except asyncpg.UniqueViolationError as exc:
            raise Conflict("an investigation is already in progress for this incident") from exc
        wanted = ("number", "title", "service", "severity")
        summary = {**{key: incident[key] for key in wanted}, "incident_id": str(incident["incident_id"])}
        self.spawn(str(investigation_id), {"run_id": str(investigation_id), "incident": summary})
        return investigation_id

    async def poll_decisions(self) -> None:
        """Resume paused investigations once a human has decided (or the approval expired)."""
        while True:
            await asyncio.sleep(2)
            try:
                await self.recover()
                waiting = await self._ctx.database.fetch(
                    "SELECT investigation_id, approval_id FROM incident.investigations"
                    " WHERE status = 'awaiting_approval' AND approval_id IS NOT NULL"
                )
                for record in waiting:
                    response = await self._ctx.http.get(
                        f"{self._ctx.settings.approval_url}/v1/approvals/{record['approval_id']}",
                        headers=await self._ctx.tokens.headers(),
                    )
                    response.raise_for_status()
                    decision = response.json()["status"]
                    if decision == "pending":
                        continue
                    # Compare-and-set so that only one replica resumes the run.
                    claimed = await self._ctx.database.fetchval(
                        "UPDATE incident.investigations SET status = 'running', updated_at = now()"
                        " WHERE investigation_id = $1 AND status = 'awaiting_approval' RETURNING true",
                        record["investigation_id"],
                    )
                    if claimed:
                        self.spawn(str(record["investigation_id"]), Command(resume=decision))
            except (httpx.HTTPError, asyncpg.PostgresError, asyncpg.InterfaceError, OSError, PlatformError) as exc:
                logger.warning("approval polling failed", extra={"cause": type(exc).__name__})

    async def recover(self) -> None:
        """A crash leaves runs marked 'running'. Mark them failed so a person or a new run can take over."""
        stale = await self._ctx.database.fetch(
            "UPDATE incident.investigations SET status = 'failed', updated_at = now()"
            " WHERE status = 'running' AND updated_at < now() - interval '5 minutes' RETURNING investigation_id"
        )
        for _ in stale:
            metrics.AGENT_RUNS.labels(AGENT, "failed").inc()

    async def close(self) -> None:
        for task in list(self._tasks):
            task.cancel()


async def lifespan(app: FastAPI, context: Context) -> AsyncIterator[None]:
    dsn = context.settings.database_url.get_secret_value()
    options = {"autocommit": True, "row_factory": dict_row, "options": "-c search_path=investigator"}
    pool: AsyncConnectionPool[AsyncConnection[dict[str, Any]]] = AsyncConnectionPool(
        dsn,
        min_size=1,
        max_size=5,
        kwargs=options,
        open=False,
        check=AsyncConnectionPool.check_connection,  # discard connections that died with a database restart
    )
    async with pool:
        saver = AsyncPostgresSaver(pool)
        await saver.setup()
        service = Service(context, graph.build(context, saver))
        await service.recover()
        app.state.service = service
        poller = asyncio.create_task(service.poll_decisions())
        yield
        poller.cancel()
        with suppress(asyncio.CancelledError):
            await poller
        await service.close()


app = create_app("incident-investigator", lifespan=lifespan)


class StartInvestigation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    incident_id: UUID


@app.post("/v1/investigations", status_code=202)
async def start(body: StartInvestigation, principal: Caller, context: Ctx, request: Request) -> dict[str, Any]:
    await context.policy.authorize(principal, "investigation.start")
    incident = await context.database.fetchrow(
        "SELECT incident_id, number, title, service, severity, status FROM incident.incidents WHERE incident_id = $1",
        body.incident_id,
    )
    if incident is None:
        raise NotFound("incident not found")
    if incident["status"] in ("resolved", "closed"):
        raise Conflict("the incident is already resolved")
    service: Service = request.app.state.service
    investigation_id = await service.start(dict(incident))
    await context.audit.emit(
        "incident", "investigation.start", f"investigation/{investigation_id}", "success", principal
    )
    return {"investigation_id": investigation_id, "status": "running"}


@app.get("/v1/investigations")
async def list_investigations(principal: Caller, context: Ctx) -> list[dict[str, Any]]:
    await context.policy.authorize(principal, "investigation.read")
    return rows(await context.database.fetch("SELECT * FROM incident.investigations ORDER BY created_at DESC LIMIT 50"))
