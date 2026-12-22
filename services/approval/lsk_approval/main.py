"""Human approval service. Approvals are bound, expiring and single-use."""

from __future__ import annotations

from typing import Any, Literal
from uuid import UUID

from lsk_shared.auth import Principal
from lsk_shared.db import rows
from lsk_shared.errors import Conflict, Forbidden, NotFound
from lsk_shared.service import Caller, Ctx, create_app
from pydantic import BaseModel, ConfigDict, Field

from .binding import binding_digest

app = create_app("approval")

_COLUMNS = (
    "approval_id, action, parameters, tenant, requester, application, approver_role, risk, justification,"
    " CASE WHEN status IN ('pending', 'approved') AND expires_at <= now() THEN 'expired' ELSE status END AS status,"
    " created_at, expires_at, decided_by, decided_at, decision_note, consumed_at"
)


class Subject(BaseModel):
    """The identity the broker verified; approvals are requested on its behalf."""

    model_config = ConfigDict(extra="forbid")
    id: str
    tenant: str
    application: str


class CreateApproval(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: str = Field(max_length=120)
    parameters: dict[str, Any]
    subject: Subject
    approver_role: str = Field(min_length=2, max_length=40)
    risk: Literal["low", "medium", "high"]
    justification: str = Field(default="", max_length=1000)


class DecideApproval(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["approve", "reject"]
    note: str = Field(default="", max_length=500)


class ConsumeApproval(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: str
    parameters: dict[str, Any]
    subject: Subject


@app.post("/v1/approvals", status_code=201)
async def create(body: CreateApproval, principal: Caller, context: Ctx) -> dict[str, Any]:
    await context.policy.authorize(principal, "approval.create")
    digest = binding_digest(
        action=body.action,
        parameters=body.parameters,
        tenant=body.subject.tenant,
        requester=body.subject.id,
        application=body.subject.application,
    )
    async with context.database.acquire() as connection, connection.transaction():
        # Two identical concurrent requests must converge on one pending approval.
        await connection.execute("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", digest)
        record = await connection.fetchrow(
            f"SELECT {_COLUMNS} FROM approval.requests WHERE binding_sha256 = $1 AND status = 'pending'"
            " AND expires_at > now() LIMIT 1",
            digest,
        )
        if record is None:
            record = await connection.fetchrow(
                "INSERT INTO approval.requests (binding_sha256, action, parameters, tenant, requester, application,"
                " approver_role, risk, justification, expires_at)"
                " VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9, now() + make_interval(secs => $10))"
                f" RETURNING {_COLUMNS}",
                digest,
                body.action,
                body.parameters,
                body.subject.tenant,
                body.subject.id,
                body.subject.application,
                body.approver_role,
                body.risk,
                body.justification,
                context.settings.approval_ttl_seconds,
            )
    on_behalf = Principal(body.subject.id, body.subject.tenant, body.subject.application)
    await context.audit.emit(
        "approval",
        "approval.request",
        f"approval/{record['approval_id']}",
        "pending",
        on_behalf,
        requested_action=body.action,
        risk=body.risk,
        binding=digest,
    )
    return dict(record)


@app.get("/v1/approvals")
async def list_approvals(
    principal: Caller, context: Ctx, status: str | None = None, tenant: str | None = None
) -> list[dict[str, Any]]:
    tenant = tenant if tenant or principal.is_platform else principal.tenant
    await context.policy.authorize(principal, "approval.read", tenant)
    records = await context.database.fetch(
        f"SELECT * FROM (SELECT {_COLUMNS} FROM approval.requests WHERE ($1::text IS NULL OR tenant = $1)) q"
        " WHERE ($2::text IS NULL OR status = $2) ORDER BY created_at DESC LIMIT 200",
        tenant,
        status,
    )
    return rows(records)


async def _get(context: Ctx, approval_id: UUID) -> dict[str, Any]:
    record = await context.database.fetchrow(
        f"SELECT {_COLUMNS} FROM approval.requests WHERE approval_id = $1", approval_id
    )
    if record is None:
        raise NotFound("approval not found")
    return dict(record)


@app.get("/v1/approvals/{approval_id}")
async def get_approval(approval_id: UUID, principal: Caller, context: Ctx) -> dict[str, Any]:
    record = await _get(context, approval_id)
    await context.policy.authorize(principal, "approval.read", record["tenant"])
    return record


@app.post("/v1/approvals/{approval_id}/decision")
async def decide(approval_id: UUID, body: DecideApproval, principal: Caller, context: Ctx) -> dict[str, Any]:
    record = await _get(context, approval_id)
    decision = await context.policy.decide(
        "approval",
        {
            "subject": principal.as_policy_input(),
            "request": {key: record[key] for key in ("requester", "tenant", "approver_role")},
        },
    )
    resource = f"approval/{approval_id}"
    if not decision.allow:
        await context.audit.emit(
            "approval", "approval.decide", resource, "deny", principal, severity="high", **decision.as_audit()
        )
        raise Forbidden("you may not decide this approval", details={"reasons": list(decision.reasons)})
    # The decision is recorded before it takes effect; without an audit trail it is refused.
    await context.audit.emit(
        "approval",
        f"approval.{body.decision}",
        resource,
        "allow" if body.decision == "approve" else "deny",
        principal,
        required=True,
        requested_action=record["action"],
        requester=record["requester"],
        policy_version=decision.version,
    )
    updated = await context.database.fetchrow(
        "UPDATE approval.requests SET status = $2, decided_by = $3, decided_at = now(), decision_note = $4"
        f" WHERE approval_id = $1 AND status = 'pending' AND expires_at > now() RETURNING {_COLUMNS}",
        approval_id,
        "approved" if body.decision == "approve" else "rejected",
        principal.subject,
        body.note,
    )
    if updated is None:
        raise Conflict("approval is no longer pending or has expired")
    return dict(updated)


@app.post("/v1/approvals/{approval_id}/consume")
async def consume(approval_id: UUID, body: ConsumeApproval, principal: Caller, context: Ctx) -> dict[str, Any]:
    """Atomically spend an approval. Succeeds at most once, and only for the exact bound action."""
    await context.policy.authorize(principal, "approval.consume")
    digest = binding_digest(
        action=body.action,
        parameters=body.parameters,
        tenant=body.subject.tenant,
        requester=body.subject.id,
        application=body.subject.application,
    )
    record = await context.database.fetchrow(
        "UPDATE approval.requests SET status = 'consumed', consumed_at = now() WHERE approval_id = $1"
        " AND binding_sha256 = $2 AND status = 'approved' AND expires_at > now() RETURNING approval_id, decided_by",
        approval_id,
        digest,
    )
    on_behalf = Principal(body.subject.id, body.subject.tenant, body.subject.application)
    if record is None:
        current = await context.database.fetchrow(
            "SELECT status, binding_sha256, expires_at <= now() AS expired FROM approval.requests"
            " WHERE approval_id = $1",
            approval_id,
        )
        if current is None:
            reason = "unknown_approval"
        elif current["binding_sha256"] != digest:
            reason = "binding_mismatch"
        elif current["status"] == "consumed":
            reason = "already_consumed"
        elif current["expired"]:
            reason = "expired"
        else:
            reason = f"status_{current['status']}"
        severity: Literal["high", "low"] = "low" if reason == "status_pending" else "high"
        await context.audit.emit(
            "security",
            "approval_rejected",
            f"approval/{approval_id}",
            "deny",
            on_behalf,
            severity=severity,
            reason=reason,
        )
        raise Conflict("approval cannot be used for this action", details={"reason": reason})
    await context.audit.emit(
        "approval",
        "approval.consume",
        f"approval/{approval_id}",
        "success",
        on_behalf,
        approved_by=record["decided_by"],
    )
    return dict(record)
