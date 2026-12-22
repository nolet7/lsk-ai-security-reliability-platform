"""Mediation of one tool call. Order matters and is documented in docs/architecture.md."""

from __future__ import annotations

import hashlib
import json
import logging
import time
from typing import Any

import asyncpg
import httpx
import jsonschema
from lsk_shared import metrics
from lsk_shared.auth import Principal
from lsk_shared.errors import (
    Conflict,
    DependencyUnavailable,
    Forbidden,
    LimitExceeded,
    NotFound,
    PlatformError,
    Unprocessable,
)
from lsk_shared.guardrails import detect_injection
from lsk_shared.pii import PiiEngine, scrub
from lsk_shared.policy import Decision
from lsk_shared.service import Context
from lsk_shared.telemetry import Stopwatch, request_id_var, set_span, tracer
from redis.exceptions import RedisError

from .registry import Upstreams

logger = logging.getLogger(__name__)

# Charge one call (and one write) against an agent run, atomically.
_CHARGE = """
redis.call('HSETNX', KEYS[1], 'started', ARGV[1])
redis.call('EXPIRE', KEYS[1], 86400)
if tonumber(ARGV[1]) - tonumber(redis.call('HGET', KEYS[1], 'started')) > tonumber(ARGV[5]) then return 'max_seconds' end
if tonumber(redis.call('HGET', KEYS[1], 'calls') or '0') >= tonumber(ARGV[3]) then return 'max_calls' end
if ARGV[2] == '1' and tonumber(redis.call('HGET', KEYS[1], 'writes') or '0') >= tonumber(ARGV[4]) then return 'max_writes' end
redis.call('HINCRBY', KEYS[1], 'calls', 1)
if ARGV[2] == '1' then redis.call('HINCRBY', KEYS[1], 'writes', 1) end
return 'ok'
"""


def digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Mediator:
    def __init__(self, context: Context, upstreams: Upstreams, pii: PiiEngine) -> None:
        self._ctx, self._upstreams, self._pii = context, upstreams, pii

    async def visible_tools(self, principal: Principal) -> list[asyncpg.Record]:
        """Discovery shows an agent only what its reviewed grant contains."""
        agents = await self._ctx.policy.data("lsk/agents")
        granted = agents.get(principal.application, {}).get("tools", [])
        return list(
            await self._ctx.database.fetch(
                "SELECT name, description, input_schema FROM mcp.tools"
                " WHERE status = 'approved' AND name = ANY($1) ORDER BY name",
                granted,
            )
        )

    async def call(
        self, principal: Principal, name: str, arguments: dict[str, Any], meta: dict[str, Any]
    ) -> dict[str, Any]:
        """Return a structured outcome. Raises PlatformError when the call is refused."""
        run_id = str(meta.get("lsk/run-id") or "")[:64]
        set_span(lsk__tool=name, lsk__agent_run_id=run_id)
        try:
            outcome = await self._call(principal, name, arguments, run_id, meta)
        except PlatformError as exc:
            label = name if await self._known(name) else "unregistered"
            metrics.TOOL_CALLS.labels(label, exc.code).inc()
            await self._ctx.audit.emit(
                "tool_call",
                "tool.call",
                f"tool/{name}"[:300],
                "deny" if exc.status_code < 500 else "failure",
                principal,
                severity="medium",
                error=exc.code,
                agent_run_id=run_id,
                **exc.details,
            )
            if isinstance(exc, Forbidden | NotFound):
                await self._ctx.audit.emit(
                    "security",
                    "unauthorized_tool",
                    f"tool/{name}"[:300],
                    "deny",
                    principal,
                    severity="high",
                    **exc.details,
                )
            raise
        metrics.TOOL_CALLS.labels(name, outcome["status"]).inc()
        return outcome

    async def _known(self, name: str) -> bool:
        return bool(await self._ctx.database.fetchval("SELECT true FROM mcp.tools WHERE name = $1", name))

    async def _call(
        self, principal: Principal, name: str, arguments: dict[str, Any], run_id: str, meta: dict[str, Any]
    ) -> dict[str, Any]:
        tool = await self._ctx.database.fetchrow("SELECT * FROM mcp.tools WHERE name = $1", name)
        if tool is None:
            raise NotFound("tool is not registered", details={"reasons": ["tool_not_registered"]})
        if tool["status"] != "approved":
            raise Forbidden("tool is not approved", details={"reasons": [f"tool_{tool['status']}"]})
        try:
            jsonschema.validate(arguments, {**tool["input_schema"], "additionalProperties": False})
        except jsonschema.ValidationError as exc:
            raise Unprocessable("tool arguments do not match the schema", details={"path": exc.json_path}) from exc

        paused = await self._ctx.database.fetchval(
            "SELECT true FROM mcp.paused_agents WHERE application = $1", principal.application
        )
        decision = await self._ctx.policy.decide(
            "tool",
            {
                "subject": principal.as_policy_input(),
                "tool": name,
                "arguments": arguments,
                "agent_paused": bool(paused),
            },
        )
        await self._ctx.audit.emit(
            "policy_decision",
            "tool.invoke",
            f"tool/{name}",
            "allow" if decision.allow else "deny",
            principal,
            agent_run_id=run_id,
            **decision.as_audit(),
        )
        if not decision.allow:
            raise Forbidden("tool use is not permitted", details={"reasons": list(decision.reasons)})
        if not run_id:
            raise Unprocessable("agent run id is required so execution budgets can be applied")

        rules = decision.obligations
        write = rules["operation"] == "write" and arguments.get("dry_run") is not True
        key = str(meta.get("lsk/idempotency-key") or "")[:128] or None
        if write and key is None:
            raise Unprocessable("write tools require an idempotency key")
        arguments_digest = digest(arguments)
        if key and (previous := await self._previous(principal, name, key, arguments_digest)):
            return previous  # before budget and approval: a retry costs nothing and repeats nothing

        approval_id = str(meta.get("lsk/approval-id") or "")
        if rules["approval_required"] and not approval_id:
            return await self._request_approval(
                principal, name, arguments, rules, str(meta.get("lsk/justification") or "")
            )
        await self._charge(principal, run_id, write, rules)
        if rules["approval_required"]:
            await self._consume(principal, name, arguments, approval_id)
        return await self._execute(
            principal, tool, arguments, arguments_digest, run_id, key, approval_id, decision, write
        )

    async def _previous(
        self, principal: Principal, name: str, key: str, arguments_digest: str
    ) -> dict[str, Any] | None:
        record = await self._ctx.database.fetchrow(
            "SELECT status, arguments_sha256, result, execution_id FROM mcp.executions"
            " WHERE tenant = $1 AND subject = $2 AND tool = $3 AND idempotency_key = $4",
            principal.tenant,
            principal.subject,
            name,
            key,
        )
        if record is None:
            return None
        if record["arguments_sha256"] != arguments_digest:
            raise Conflict("idempotency key was already used with different arguments")
        if record["status"] == "succeeded":
            return {
                "status": "ok",
                "replayed": True,
                "execution_id": str(record["execution_id"]),
                "result": record["result"],
            }
        # running, failed or unknown: the effect may have happened, so never silently run it again.
        raise Conflict("a previous attempt did not finish cleanly", details={"previous_status": record["status"]})

    async def _charge(self, principal: Principal, run_id: str, write: bool, rules: dict[str, Any]) -> None:
        try:
            verdict = await self._ctx.cache.eval(
                _CHARGE,
                1,
                f"lsk:run:{principal.tenant}:{principal.subject}:{run_id}",
                time.time(),
                int(write),
                rules["max_calls"],
                rules["max_writes"],
                rules["max_seconds"],
            )
        except (RedisError, OSError) as exc:
            raise DependencyUnavailable("execution budget cannot be verified; call refused") from exc
        if verdict != "ok":
            raise LimitExceeded("agent execution budget exhausted", details={"limit": verdict})

    def _subject(self, principal: Principal) -> dict[str, str]:
        return {"id": principal.subject, "tenant": principal.tenant, "application": principal.application}

    async def _approval_api(self, path: str, body: dict[str, Any]) -> httpx.Response:
        try:
            return await self._ctx.http.post(
                f"{self._ctx.settings.approval_url}/v1/approvals{path}",
                json=body,
                headers={**await self._ctx.tokens.headers(), "X-Request-ID": request_id_var.get()},
            )
        except httpx.HTTPError as exc:
            raise DependencyUnavailable("approval service unavailable; action refused") from exc

    async def _request_approval(
        self, principal: Principal, name: str, arguments: dict[str, Any], rules: dict[str, Any], justification: str
    ) -> dict[str, Any]:
        response = await self._approval_api(
            "",
            {
                "action": name,
                "parameters": arguments,
                "subject": self._subject(principal),
                "approver_role": rules["approver_role"],
                "risk": rules["risk"],
                "justification": justification[:1000],
            },
        )
        if response.status_code != 201:
            raise DependencyUnavailable("approval could not be requested; action refused")
        record = response.json()
        return {
            "status": "approval_required",
            "approval_id": record["approval_id"],
            "expires_at": record["expires_at"],
            "approver_role": record["approver_role"],
        }

    async def _consume(self, principal: Principal, name: str, arguments: dict[str, Any], approval_id: str) -> None:
        if len(approval_id) != 36:
            raise Unprocessable("malformed approval id")
        response = await self._approval_api(
            f"/{approval_id}/consume",
            {"action": name, "parameters": arguments, "subject": self._subject(principal)},
        )
        if response.status_code == 200:
            return
        if response.status_code in (404, 409, 422):
            details = response.json().get("error", {}).get("details", {})
            raise Conflict(
                "approval is not valid for this action", details={"reason": details.get("reason", "invalid")}
            )
        raise DependencyUnavailable("approval service unavailable; action refused")

    async def _execute(
        self,
        principal: Principal,
        tool: asyncpg.Record,
        arguments: dict[str, Any],
        arguments_digest: str,
        run_id: str,
        key: str | None,
        approval_id: str,
        decision: Decision,
        write: bool,
    ) -> dict[str, Any]:
        name, pool = tool["name"], self._ctx.database
        try:
            execution_id = await pool.fetchval(
                "INSERT INTO mcp.executions (tool, tenant, subject, application, agent_run_id, idempotency_key,"
                " arguments_sha256, approval_id, status, request_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'running',$9)"
                " RETURNING execution_id",
                name,
                principal.tenant,
                principal.subject,
                principal.application,
                run_id,
                key,
                arguments_digest,
                approval_id or None,
                request_id_var.get(),
            )
        except asyncpg.UniqueViolationError as exc:
            raise Conflict("an identical call is already in progress") from exc
        # Writes need a durable record of intent before anything changes.
        await self._ctx.audit.emit(
            "tool_call",
            "tool.start",
            f"tool/{name}",
            "allow",
            principal,
            required=write,
            execution_id=str(execution_id),
            agent_run_id=run_id,
            approval_id=approval_id,
            arguments_sha256=arguments_digest,
            write=write,
        )
        watch, status, result = Stopwatch(), "unknown", None
        try:
            with tracer.start_as_current_span("mcp.tool") as span:
                span.set_attributes({"lsk.tool": name, "lsk.tool.write": write})
                timeout = float(decision.obligations["timeout_seconds"])
                credential = self._upstreams.credential(
                    tool["server"], tool["upstream_name"], principal, request_id_var.get()
                )
                async with self._upstreams.connect(tool["server"], credential, request_id_var.get(), timeout) as client:
                    reply = await client.call_tool(tool["upstream_name"], arguments)
            status = "failed" if reply.is_error else "succeeded"
            result = reply.structured_content
            if result is None:
                result = {"text": "\n".join(getattr(item, "text", "") for item in reply.content)}
        except Exception as exc:
            # The request may have reached the tool, so a write is "unknown", not "failed".
            status = "unknown" if write else "failed"
            logger.warning("tool upstream failed", extra={"tool": name, "cause": type(exc).__name__})
        finally:
            metrics.TOOL_SECONDS.labels(name).observe(watch.seconds)
        safe, flagged = self._screen(result)
        await pool.execute(
            "UPDATE mcp.executions SET status = $2, result = $3, finished_at = now() WHERE execution_id = $1",
            execution_id,
            status,
            safe,
        )
        await self._ctx.audit.emit(
            "tool_call",
            "tool.finish",
            f"tool/{name}",
            "success" if status == "succeeded" else "failure",
            principal,
            execution_id=str(execution_id),
            agent_run_id=run_id,
            status=status,
            seconds=round(watch.seconds, 3),
        )
        if flagged:
            await self._ctx.audit.emit(
                "security",
                "indirect_prompt_injection",
                f"tool/{name}",
                "deny",
                principal,
                severity="high",
                rules=flagged,
            )
        if status == "unknown" or result is None:
            raise DependencyUnavailable("tool did not respond in time", details={"execution_status": status})
        return {
            "status": "ok" if status == "succeeded" else "tool_error",
            "execution_id": str(execution_id),
            "result": safe,
        }

    def _screen(self, result: Any) -> tuple[Any, list[str]]:
        """Redact PII and withhold text that tries to instruct the agent."""
        if result is None:
            return None, []
        flagged: set[str] = set()

        def visit(value: Any) -> Any:
            if isinstance(value, str):
                hit = detect_injection(value)
                if hit.blocked:
                    flagged.update(hit.rules)
                    return "[withheld: content attempted to instruct the agent]"
                return value
            if isinstance(value, dict):
                return {name: visit(item) for name, item in value.items()}
            if isinstance(value, list):
                return [visit(item) for item in value]
            return value

        return scrub(visit(result), self._pii), sorted(flagged)
