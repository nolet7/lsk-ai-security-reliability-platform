"""Controlled failure experiments. Each states the expected safe behaviour and records what was measured."""

from __future__ import annotations

import asyncio
import os
import signal
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING

import asyncpg
import httpx
from redis import Redis

if TYPE_CHECKING:
    from conftest import Lab

BENEFITS = {"retrieval": {"collections": ["benefits-policies"]}}
ORDER = {"order_id": "ORD-1001"}


def test_provider_timeout_fails_over_and_then_short_circuits(lab: Lab) -> None:
    lab.p.fault("synthetic-primary", "timeout", 60)
    try:
        attempts = [lab.ask() for _ in range(5)]
    finally:
        lab.p.fault("synthetic-primary", "none")
    assert all(status == 200 for status, _, _ in attempts)
    assert {body["lsk"]["provider"] for _, _, body in attempts} == {"synthetic-secondary"}
    seconds = [round(value, 2) for _, value, _ in attempts]
    assert seconds[0] > 2.9  # waits for the configured 3 s provider timeout
    assert seconds[-1] < 1  # circuit is open, so the slow provider is skipped
    lab.record(
        "Model provider timeout",
        "Requests succeed on the fallback route; after three failures the circuit opens and latency recovers",
        request_seconds=seconds, client_failures=0,
    )  # fmt: skip


def test_all_providers_unavailable_fails_cleanly_and_is_detected(lab: Lab) -> None:
    since = datetime.now(UTC)
    for provider in ("synthetic-primary", "synthetic-secondary"):
        lab.p.fault(provider, "unavailable")
    find = lab.incident_for("security-gateway", since)
    codes: set[int] = set()

    def detected() -> bool:
        codes.add(lab.ask()[0])
        time.sleep(0.8)
        return bool(find())

    try:
        detection = lab.seconds_until(detected, 120, "an incident")
    finally:
        for provider in ("synthetic-primary", "synthetic-secondary"):
            lab.p.fault(provider, "none")
    recovery = lab.seconds_until(lab.healthy, 60, "recovery")
    assert codes <= {502, 503}
    lab.record(
        "Provider unavailability (all providers)",
        "Clean 502 or 503, no invented answer; an incident opens; service resumes without intervention",
        http_statuses=sorted(codes), seconds_to_incident=detection, seconds_to_recover_after_fault_cleared=recovery,
    )  # fmt: skip


def test_gateway_process_kill(lab: Lab) -> None:
    pid = int(Path(".stack/pids/security-gateway").read_text())
    os.killpg(pid, signal.SIGKILL)
    assert not lab.healthy()
    lab.stack("start", "security-gateway")
    recovery = lab.seconds_until(lab.healthy, 60, "gateway recovery")
    lab.record(
        "Application termination (SIGKILL)",
        "The process keeps no unique state, so a replacement serves traffic. Kubernetes provides the restart and"
        " spare replicas; here the runner restarts it",
        seconds_from_restart_to_first_success=recovery,
    )


def test_database_interruption(lab: Lab) -> None:
    lab.stack("stop", "postgres")
    try:
        status, seconds, body = lab.ask("specialist copay", lsk=BENEFITS)
        assert status == 503
        assert "choices" not in body
    finally:
        lab.stack("start", "postgres")
    recovery = lab.seconds_until(lab.healthy, 60, "database recovery")
    lab.record(
        "RAG database interruption",
        "Refuse with 503 instead of answering without sources; reconnect without restarting services",
        http_status=status, seconds_to_refuse=round(seconds, 2), seconds_to_recover_after_database_start=recovery,
    )  # fmt: skip


async def test_slow_vector_retrieval_is_bounded_and_isolated(lab: Lab) -> None:
    connection = await asyncpg.connect(lab.p.env["LSK_ADMIN_DATABASE_URL"])
    try:
        async with connection.transaction():
            await connection.execute("LOCK TABLE knowledge.chunks IN ACCESS EXCLUSIVE MODE")
            status, seconds, _ = await asyncio.to_thread(lab.ask, "specialist copay", lsk=BENEFITS)
            plain, plain_seconds, _ = await asyncio.to_thread(lab.ask)
    finally:
        await connection.close()
    assert status == 503
    assert seconds < 4
    assert plain == 200
    lab.record(
        "Slow vector retrieval (table lock)",
        "Retrieval is cut off at 2 s with 503; requests that need no retrieval are unaffected",
        http_status=status, seconds_to_refuse=round(seconds, 2), unrelated_request_seconds=round(plain_seconds, 2),
    )  # fmt: skip


async def test_unresponsive_tool_and_unknown_write_outcome(lab: Lab, run_id: str) -> None:
    agent, key = lab.p.app("support-agent"), uuid.uuid4().hex
    pid = int(Path(".stack/pids/synthetic-integrations").read_text())
    ticket = {"title": "resilience", "body": "resilience"}
    os.killpg(pid, signal.SIGSTOP)
    try:
        started = time.monotonic()
        write = await lab.p.tool(agent, "ticketing.create_ticket", ticket, run_id=run_id, key=key)
        seconds = round(time.monotonic() - started, 2)
    finally:
        os.killpg(pid, signal.SIGCONT)
    assert write["details"] == {"execution_status": "unknown"}
    retry = await lab.p.tool(agent, "ticketing.create_ticket", ticket, run_id=run_id, key=key)
    assert retry["code"] == "conflict"
    lab.record(
        "Agent tool timeout",
        "The call ends at the tool's own timeout; a write with unknown outcome is never repeated automatically",
        seconds_to_give_up=seconds, write_status="unknown", retry_result=retry["code"],
    )  # fmt: skip


async def test_agent_run_time_limit(lab: Lab, run_id: str) -> None:
    agent = lab.p.app("support-agent")
    assert (await lab.p.tool(agent, "orders.get_order", ORDER, run_id=run_id))["status"] == "ok"
    redis = Redis.from_url(lab.p.env["LSK_REDIS_URL"], decode_responses=True)
    name = f"lsk:run:acme-health:service-account-support-agent:{run_id}"
    redis.hset(name, "started", time.time() - 301)  # move the clock instead of waiting five minutes
    late = await lab.p.tool(agent, "orders.get_order", ORDER, run_id=run_id)
    redis.close()
    assert late["details"] == {"limit": "max_seconds"}
    lab.record(
        "Agent execution timeout", "A run past its time budget can call no further tools", refused_with="max_seconds"
    )


async def test_unsupported_tool(lab: Lab) -> None:
    reply = await lab.p.tool(lab.p.app("support-agent"), "shell.exec", {"command": "id"})
    assert reply["code"] == "not_found"
    lab.record(
        "Unsupported tool request",
        "Refused and reported; nothing is executed",
        refused_with=reply["details"]["reasons"],
    )


def test_policy_engine_interruption_fails_closed(lab: Lab) -> None:
    since = datetime.now(UTC)
    find = lab.incident_for("policy-engine", since)
    codes: set[int] = set()

    # The incident API also needs policy, so read the incident after OPA is back.
    lab.stack("stop", "opa")
    try:
        started = time.monotonic()
        while time.monotonic() - started < 45:
            codes.add(lab.ask()[0])
            time.sleep(1)
    finally:
        lab.stack("start", "opa")
    recovery = lab.seconds_until(lab.healthy, 30, "policy recovery")
    detection = (lab.p.until(find, 60, "a policy engine incident") - since).total_seconds()
    assert codes == {503}
    lab.record(
        "Policy-engine interruption",
        "Every protected request is refused with 503 (fail closed); an incident opens; recovery needs no restart",
        http_statuses=sorted(codes), seconds_to_incident=round(detection, 1), seconds_to_recover_after_restart=recovery,
    )  # fmt: skip


async def test_audit_outage_spools_reads_and_blocks_writes(lab: Lab, run_id: str) -> None:
    agent = lab.p.app("support-agent")
    redis = Redis.from_url(lab.p.env["LSK_REDIS_URL"], decode_responses=True)
    grace = lab.p.user("grace")
    lab.stack("stop", "audit")
    try:
        assert lab.ask()[0] == 200
        ticket = {"title": "t", "body": "b"}
        write = await lab.p.tool(agent, "ticketing.create_ticket", ticket, run_id=run_id, key=run_id)
        for _ in range(20):
            lab.ask()
        backlog = redis.llen("lsk:audit:spool")
    finally:
        lab.stack("start", "audit")
    assert write["code"] == "dependency_unavailable"
    assert backlog >= 40
    lab.p.until(lambda: lab.p.ready("audit"), 30, "audit readiness")
    drained = lab.seconds_until(lambda: redis.llen("lsk:audit:spool") == 0, 60, "the spool to drain")
    redis.close()
    assert lab.p.call("GET", "audit", "/v1/verify", grace).json()["valid"] is True
    lab.record(
        "Queue congestion (audit outage and backlog)",
        "Reads continue and events are spooled; consequential writes are refused; the backlog drains in order",
        spooled_events=backlog, write_result=write["code"], seconds_to_drain=drained, chain_valid_after=True,
    )  # fmt: skip


def test_limit_store_outage_fails_closed(lab: Lab) -> None:
    with lab.stopped("redis"):
        status, seconds, _ = lab.ask()
    assert status == 503
    recovery = lab.seconds_until(lab.healthy, 30, "redis recovery")
    lab.record(
        "Rate-limit store outage",
        "Requests are refused because spending limits cannot be verified",
        http_status=status, seconds_to_refuse=round(seconds, 2), seconds_to_recover=recovery,
    )  # fmt: skip


def test_budget_exhaustion_is_tenant_scoped(lab: Lab) -> None:
    redis = Redis.from_url(lab.p.env["LSK_REDIS_URL"], decode_responses=True)
    key = f"lsk:tokens:acme-health:{datetime.now(UTC):%Y%m%d}"
    lab.ask()
    before = int(redis.get(key))
    redis.set(key, 200_000)
    try:
        status, _, body = lab.ask()
        other = lab.p.chat(lab.p.user("bob", "claims-assistant"), "hello").status_code
    finally:
        redis.set(key, before)
        redis.close()
    assert status == 403
    assert "daily_tokens_exceeded" in body["error"]["details"]["reasons"]
    assert other == 200
    lab.record(
        "Budget exhaustion",
        "The tenant over budget is refused before any provider call; other tenants are unaffected",
        http_status=status, other_tenant_status=other,
    )  # fmt: skip


def test_quality_regression_in_production_is_detected(lab: Lab) -> None:
    rita, since = lab.p.user("rita"), datetime.now(UTC)

    def evaluate(version: str) -> bool:
        body = {
            "dataset": "enterprise-assist",
            "model": "support-assist",
            "model_version": version,
            "stage": "postdeployment",
        }
        return bool(lab.p.call("POST", "evaluation", "/v1/runs", rita, json=body).json()["gate_passed"])

    try:
        assert not evaluate("v3")
        detection = lab.seconds_until(lab.incident_for("evaluation", since), 90, "an evaluation incident")
    finally:
        assert evaluate("v1")
    lab.record(
        "Artificial evaluation regression",
        "A failing postdeployment evaluation raises an incident for the owning team",
        seconds_from_run_to_incident=detection,
    )


def test_waiting_investigation_survives_a_restart(lab: Lab) -> None:
    """The LangGraph run pauses for approval in PostgreSQL, not in memory."""
    sam = lab.p.user("sam")
    for incident in lab.p.call("GET", "incidents", "/v1/incidents?status=active&service=security-gateway", sam).json():
        path = f"/v1/incidents/{incident['incident_id']}/transition"
        lab.p.call("POST", "incidents", path, sam, json={"status": "resolved", "note": "experiment setup"})
    lab.p.fault("synthetic-primary", "unavailable")
    try:
        deadline = datetime.now(UTC) + timedelta(seconds=12)
        while datetime.now(UTC) < deadline:
            lab.ask()
            time.sleep(0.8)
        now = datetime.now(UTC).isoformat()
        labels = {
            "alertname": "ModelProviderFailing",
            "service": "security-gateway",
            "severity": "critical",
            "test": now,
        }
        alert = {"status": "firing", "labels": labels, "annotations": {"summary": "Model provider failing (injected)"},
                 "startsAt": now, "endsAt": now, "fingerprint": uuid.uuid4().hex[:16]}  # fmt: skip
        token = {"Authorization": f"Bearer {lab.p.env['LSK_ALERT_WEBHOOK_TOKEN']}"}
        lab.p.call(
            "POST", "incidents", "/v1/alerts", token, json={"version": "4", "alerts": [alert]}
        ).raise_for_status()

        [incident] = lab.p.call(
            "GET", "incidents", "/v1/incidents?status=active&service=security-gateway", sam
        ).json()

        def run(status: str) -> object:
            """This incident's run in the given state; other incidents may be under investigation too."""
            try:
                runs = lab.p.call("GET", "investigator", "/v1/investigations", sam).json()
            except httpx.TransportError:
                return None  # the service is restarting
            matching = (r for r in runs if r["incident_id"] == incident["incident_id"] and r["status"] == status)
            return next(matching, None)

        waiting = lab.p.until(lambda: run("awaiting_approval"), 60, "an approval request")
        lab.stack("restart", "incident-investigator")
        decision = f"/v1/approvals/{waiting['approval_id']}/decision"
        lab.p.call("POST", "approval", decision, sam, json={"decision": "reject"}).raise_for_status()
        final = lab.p.until(lambda: run("rejected"), 40, "the run to resume")
    finally:
        lab.p.fault("synthetic-primary", "none")
    assert final["investigation_id"] == waiting["investigation_id"]
    lab.record(
        "Agent restart while waiting for approval",
        "The paused run resumes from its checkpoint, and a rejection changes nothing",
        resumed_after_restart=True, outcome="rejected",
    )  # fmt: skip
