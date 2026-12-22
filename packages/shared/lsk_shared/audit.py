"""Audit emission.

Events go to the audit service, the only component holding a database role
that can append to the audit log. If delivery fails:

* ``required=True``  -> raise, so the consequential action does not happen
* ``required=False`` -> spool to Redis; the audit service drains the spool
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field
from redis.asyncio import Redis
from redis.exceptions import RedisError

from . import metrics
from .auth import Principal, ServiceTokenProvider
from .errors import DependencyUnavailable, PlatformError
from .pii import scrub
from .telemetry import current_trace_id, new_request_id, request_id_var

logger = logging.getLogger(__name__)
ANONYMOUS = Principal("anonymous", "unknown", "unknown")
SPOOL_KEY = "lsk:audit:spool"

Category = Literal[
    "authentication",
    "authorization",
    "policy_decision",
    "model_usage",
    "data_access",
    "tool_call",
    "approval",
    "incident",
    "deployment",
    "evaluation",
    "configuration",
    "security",
]
Outcome = Literal["allow", "deny", "success", "failure", "pending"]


class AuditEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    occurred_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    category: Category
    action: str = Field(max_length=120)
    resource: str = Field(max_length=300)
    decision: Outcome
    actor: str = Field(max_length=200)
    application: str = Field(max_length=120)
    tenant: str = Field(max_length=80)
    correlation_id: str = Field(max_length=64)
    trace_id: str = Field(default="", max_length=32)
    severity: Literal["info", "low", "medium", "high", "critical"] = "info"
    detail: dict[str, Any] = Field(default_factory=dict)


class AuditClient:
    def __init__(
        self, service: str, audit_url: str, client: httpx.AsyncClient, tokens: ServiceTokenProvider, spool: Redis | None
    ) -> None:
        self._service = service
        metrics.start_at_zero(
            metrics.AUDIT_DELIVERY, *((service, outcome) for outcome in ("delivered", "refused", "spooled", "logged"))
        )
        self._url = f"{audit_url.rstrip('/')}/v1/events"
        self._client = client
        self._tokens = tokens
        self._spool = spool

    async def emit(
        self,
        category: Category,
        action: str,
        resource: str,
        decision: Outcome,
        principal: Principal | None = None,
        *,
        severity: Literal["info", "low", "medium", "high", "critical"] = "info",
        required: bool = False,
        **detail: Any,
    ) -> str:
        # Events without a caller are the service's own actions.
        principal = principal or Principal(f"service:{self._service}", "platform", self._service, kind="service")
        event = AuditEvent(
            category=category,
            action=action,
            resource=resource[:300],
            decision=decision,
            actor=principal.subject,
            application=principal.application,
            tenant=principal.tenant,
            correlation_id=request_id_var.get() or new_request_id(),
            trace_id=current_trace_id(),
            severity=severity,
            detail=scrub(detail),
        )
        if category == "security":
            metrics.SECURITY_EVENTS.labels(self._service, action, severity).inc()
        body = event.model_dump_json()
        try:
            response = await self._client.post(
                self._url,
                content=body,
                headers={**await self._tokens.headers(), "Content-Type": "application/json"},
                timeout=3.0,
            )
            response.raise_for_status()
            metrics.AUDIT_DELIVERY.labels(self._service, "delivered").inc()
        except (httpx.HTTPError, PlatformError) as exc:
            if required:
                metrics.AUDIT_DELIVERY.labels(self._service, "refused").inc()
                raise DependencyUnavailable("audit service unavailable; action refused") from exc
            await self._spool_event(body)
        return str(event.event_id)

    async def _spool_event(self, body: str) -> None:
        try:
            if self._spool is None:
                raise RedisError("no spool configured")
            await self._spool.rpush(SPOOL_KEY, body)
            metrics.AUDIT_DELIVERY.labels(self._service, "spooled").inc()
        except RedisError:
            # Last resort: the event is already redacted, so the log pipeline can hold it.
            metrics.AUDIT_DELIVERY.labels(self._service, "logged").inc()
            logger.error("audit event could not be delivered", extra={"audit_event": json.loads(body)})
