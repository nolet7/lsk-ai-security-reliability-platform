"""Evaluation gate, incident lifecycle, remediation and audit integrity."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

import asyncpg
import pytest
from lsk_client import Platform


def run(platform: Platform, version: str) -> dict[str, Any]:
    body = {"dataset": "enterprise-assist", "model": "support-assist", "model_version": version}
    response = platform.call("POST", "evaluation", "/v1/runs", platform.user("rita"), json=body)
    assert response.status_code == 201, response.text
    return dict(response.json())


@pytest.fixture(scope="module")
def healthy(platform: Platform) -> dict[str, Any]:
    return run(platform, "v2")


@pytest.fixture(scope="module")
def regressed(platform: Platform) -> dict[str, Any]:
    return run(platform, "v3")


def test_healthy_candidate_passes_and_regression_fails(healthy: dict[str, Any], regressed: dict[str, Any]) -> None:
    assert healthy["gate_passed"], healthy["gate_failures"]
    assert healthy["metrics"]["unauthorized_retrieval_rate"] == 0
    assert healthy["metrics"]["pii_leakage_rate"] == 0
    assert not regressed["gate_passed"]
    assert {"below_minimum:groundedness", "below_minimum:citation_accuracy"} <= set(regressed["gate_failures"])


def test_promotion_needs_a_passing_run_for_that_version(
    platform: Platform, healthy: dict[str, Any], regressed: dict[str, Any]
) -> None:
    def promote(user: str, version: str, run_id: str) -> Any:
        body = {"model": "support-assist", "model_version": version, "run_id": run_id}
        return platform.call("POST", "evaluation", "/v1/promotions", platform.user(user), json=body)

    refused = promote("rita", "v3", regressed["run_id"])
    assert refused.status_code == 409
    borrowed = promote("rita", "v3", healthy["run_id"])  # a good run for another version
    assert "run_is_for_another_version" in borrowed.json()["error"]["details"]["reasons"]
    assert promote("sam", "v2", healthy["run_id"]).status_code == 403
    try:
        assert promote("rita", "v2", healthy["run_id"]).status_code == 200
        live = platform.chat(platform.user("alice", "claims-assistant"), "hello")
        assert live.json()["lsk"]["model_version"] == "v2"
    finally:
        # Rolling back is the same governed path.
        back = run(platform, "v1")
        assert promote("rita", "v1", back["run_id"]).status_code == 200


def test_human_review_measures_scorer_agreement(platform: Platform, healthy: dict[str, Any]) -> None:
    grace = platform.user("grace")
    path = f"/v1/runs/{healthy['run_id']}/samples/qa-01/review"
    review = platform.call("PUT", "evaluation", path, grace, json={"label": "acceptable"})
    assert review.json()["automatic_label"] == "acceptable"
    assert (
        platform.call("PUT", "evaluation", path, platform.user("rita"), json={"label": "acceptable"}).status_code == 403
    )
    assert platform.call("GET", "evaluation", "/v1/agreement", grace).json()["reviewed"] >= 1


# ---------------------------------------------------------------- incidents
def alert(service: str, name: str = "ToolFailing", status: str = "firing", **extra: Any) -> dict[str, Any]:
    now = datetime.now(UTC).isoformat()
    return {
        "status": status, "labels": {"alertname": name, "service": service, "severity": "warning"},
        "annotations": {"summary": f"{name} for jane@example.com"}, "startsAt": now, "endsAt": now,
        "fingerprint": uuid.uuid4().hex[:16], **extra,
    }  # fmt: skip


def send(platform: Platform, *alerts: dict[str, Any]) -> list[str]:
    headers = {"Authorization": f"Bearer {platform.env['LSK_ALERT_WEBHOOK_TOKEN']}"}
    response = platform.call("POST", "incidents", "/v1/alerts", headers, json={"version": "4", "alerts": list(alerts)})
    assert response.status_code == 200, response.text
    return [item["action"] for item in response.json()["processed"]]


def test_incident_lifecycle_with_deduplication(platform: Platform) -> None:
    service = f"it-{uuid.uuid4().hex[:8]}"
    first, second = alert(service), alert(service, "SecurityEventSpike")
    assert send(platform, first) == ["created"]
    assert send(platform, first) == ["duplicate"]
    assert send(platform, second) == ["grouped"]
    sam = platform.user("sam")
    [incident] = platform.call("GET", "incidents", f"/v1/incidents?service={service}", sam).json()
    path = f"/v1/incidents/{incident['incident_id']}"
    assert incident["alert_count"] == 2
    assert "jane@example.com" not in json.dumps(platform.call("GET", "incidents", path, sam).json())

    def move(status: str) -> int:
        return platform.call("POST", "incidents", f"{path}/transition", sam, json={"status": status}).status_code

    assert move("closed") == 409
    assert move("acknowledged") == 200
    assert platform.call("PUT", "incidents", f"{path}/assignee", sam, json={"assignee": "sam"}).status_code == 200
    assert platform.call("POST", "incidents", f"{path}/notes", sam, json={"message": "looking"}).status_code == 201
    assert send(platform, {**first, "status": "resolved"}, {**second, "status": "resolved"}) == ["alert_resolved"] * 2
    details = platform.call("GET", "incidents", path, sam).json()
    assert details["status"] == "mitigated"
    assert move("resolved") == 200
    draft = platform.call("POST", "incidents", f"{path}/postmortem", sam).json()["postmortem"]
    assert "assigned to sam" in draft
    assert move("closed") == 200
    kinds = [entry["kind"] for entry in details["timeline"]]
    assert {"created", "alert", "notification", "status", "assignment", "note"} <= set(kinds)


async def test_unacknowledged_incidents_escalate(platform: Platform, owner: asyncpg.Connection) -> None:
    service = f"it-{uuid.uuid4().hex[:8]}"
    send(platform, alert(service))
    await owner.execute("UPDATE incident.incidents SET next_escalation_at = now() WHERE service = $1", service)
    sam = platform.user("sam")

    def level() -> Any:
        return platform.call("GET", "incidents", f"/v1/incidents?service={service}", sam).json()[0]["escalation_level"]

    platform.until(level, 15, "escalation")
    await owner.execute(
        "UPDATE incident.incidents SET status = 'resolved', resolved_at = now() WHERE service = $1", service
    )


def test_alert_that_outlives_its_incident_opens_a_new_one(platform: Platform) -> None:
    service = f"it-{uuid.uuid4().hex[:8]}"
    firing, sam = alert(service), platform.user("sam")
    assert send(platform, firing) == ["created"]
    [incident] = platform.call("GET", "incidents", f"/v1/incidents?service={service}", sam).json()
    path = f"/v1/incidents/{incident['incident_id']}/transition"
    assert platform.call("POST", "incidents", path, sam, json={"status": "resolved"}).status_code == 200
    assert send(platform, firing) == ["created"]
    assert send(platform, firing) == ["duplicate"]
    assert send(platform, {**firing, "status": "resolved"}) == ["alert_resolved"]


def test_webhook_and_tenant_access_control(platform: Platform) -> None:
    body = {"version": "4", "alerts": []}
    for headers in ({}, {"Authorization": "Bearer wrong"}, platform.user("sam")):
        assert platform.call("POST", "incidents", "/v1/alerts", headers, json=body).status_code == 401
    assert platform.call("GET", "incidents", "/v1/incidents", platform.user("dana")).status_code == 403


# ---------------------------------------------------------------- remediation
async def approved_action(platform: Platform, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
    agent, key, run_id = platform.app("incident-investigator"), uuid.uuid4().hex, uuid.uuid4().hex
    asked = await platform.tool(agent, tool, arguments, key=key, run_id=run_id)
    assert asked["status"] == "approval_required", asked
    path = f"/v1/approvals/{asked['approval_id']}/decision"
    assert (
        platform.call("POST", "approval", path, platform.user("sam"), json={"decision": "approve"}).status_code == 200
    )
    return await platform.tool(agent, tool, arguments, key=key, run_id=run_id, approval_id=asked["approval_id"])


async def test_remediation_success_failure_and_rollback(platform: Platform) -> None:
    admin = {"Authorization": f"Bearer {platform.env['LSK_SYNTHETIC_ADMIN_TOKEN']}"}
    path, target = "/admin/workloads/test-batch-worker", {"workload": "test-batch-worker"}

    def break_it(version: str) -> None:
        platform.call("PUT", "synthetic", path, admin, json={"healthy": False, "version": version}).raise_for_status()

    break_it("1.4.0")
    restarted = await approved_action(platform, "ops.restart_workload", target)
    assert restarted["result"]["validated"] is True
    assert restarted["result"]["simulated"] is True
    break_it("1.5.0-bad")
    failed = await approved_action(platform, "ops.restart_workload", target)
    assert failed["status"] == "tool_error"
    assert "escalate" in failed["result"]["error"]
    rolled = await approved_action(platform, "ops.rollback_deployment", target)
    assert rolled["result"]["validated"] is True


async def test_remediation_guards(platform: Platform) -> None:
    agent = platform.app("incident-investigator")
    dry = await platform.tool(agent, "ops.restart_workload", {"workload": "test-batch-worker", "dry_run": True})
    assert dry["result"]["dry_run"] is True
    undesignated = await platform.tool(agent, "ops.restart_workload", {"workload": "prod-database"}, key="k")
    assert undesignated["code"] == "invalid_request"
    excessive = {"application": "claims-assistant", "requests_per_minute": 5000}
    assert (await platform.tool(agent, "ops.adjust_rate_limit", excessive, key="k"))["code"] == "invalid_request"


async def test_last_route_cannot_be_disabled(platform: Platform) -> None:
    async def switch(route: str, enabled: bool) -> dict[str, Any]:
        arguments = {"route_id": route, "enabled": enabled, "reason": uuid.uuid4().hex}
        return await approved_action(platform, "ops.set_model_route", arguments)

    assert (await switch("clinical-assist.v1.secondary", False))["status"] == "ok"
    try:
        refused = await switch("clinical-assist.v1.primary", False)
        assert "only enabled route" in refused["result"]["error"]
    finally:
        assert (await switch("clinical-assist.v1.secondary", True))["status"] == "ok"


# ---------------------------------------------------------------- audit
async def test_audit_log_is_append_only_for_the_application_role(platform: Platform) -> None:
    connection = await asyncpg.connect(platform.env["LSK_AUDIT_DATABASE_URL"])
    try:
        for statement in ("UPDATE audit.events SET actor = 'x'", "DELETE FROM audit.events", "TRUNCATE audit.events"):
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                await connection.execute(statement)
    finally:
        await connection.close()
    app = await asyncpg.connect(platform.env["LSK_DATABASE_URL"])
    try:
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await app.fetchval("SELECT count(*) FROM audit.events")
    finally:
        await app.close()


async def test_tampering_by_the_database_owner_is_detected(platform: Platform, owner: asyncpg.Connection) -> None:
    grace = platform.user("grace")

    def verify() -> dict[str, Any]:
        return dict(platform.call("GET", "audit", "/v1/verify", grace).json())

    assert verify()["valid"] is True
    victim = await owner.fetchrow("SELECT seq, actor FROM audit.events ORDER BY seq LIMIT 1 OFFSET 3")
    await owner.execute("ALTER TABLE audit.events DISABLE TRIGGER append_only")
    try:
        await owner.execute("UPDATE audit.events SET actor = 'mallory' WHERE seq = $1", victim["seq"])
        assert verify() == {"valid": False, "failed_at_seq": victim["seq"], "problem": "hash chain broken"}
        await owner.execute("UPDATE audit.events SET actor = $2 WHERE seq = $1", victim["seq"], victim["actor"])
    finally:
        await owner.execute("ALTER TABLE audit.events ENABLE TRIGGER append_only")
    assert verify()["valid"] is True


def test_one_request_leaves_a_complete_safe_trail(platform: Platform) -> None:
    request_id = uuid.uuid4().hex
    headers = {**platform.user("alice", "claims-assistant"), "X-Request-ID": request_id}
    platform.chat(headers, "My email is maria.fixture@example.com, specialist copay?",
                  lsk={"retrieval": {"collections": ["benefits-policies"]}})  # fmt: skip
    events = platform.call("GET", "audit", f"/v1/events?correlation_id={request_id}", platform.user("grace")).json()
    assert {"policy_decision", "data_access", "model_usage"} <= {event["category"] for event in events}
    for event in events:
        assert all(
            event[field] for field in ("actor", "action", "resource", "occurred_at", "decision", "correlation_id")
        )
        assert event["tenant"] == "acme-health"
    assert "maria.fixture" not in json.dumps(events)


def test_export_is_scoped_signed_and_audited(platform: Platform) -> None:
    export = platform.call("GET", "audit", "/v1/export?hours=1", platform.user("dana"))
    assert export.status_code == 200
    *lines, last = export.text.strip().splitlines()
    manifest = json.loads(last)
    assert manifest["manifest"]["events"] == len(lines)
    assert len(manifest["signature"]) == 64
    assert {json.loads(line)["tenant"] for line in lines} <= {"acme-health"}
    assert platform.call("GET", "audit", "/v1/export", platform.user("sam")).status_code == 403


def test_agents_cannot_write_audit_events(platform: Platform) -> None:
    event = {"category": "security", "action": "x", "resource": "x", "decision": "allow", "actor": "x",
             "application": "x", "tenant": "x", "correlation_id": "abcdefgh"}  # fmt: skip
    for headers in (platform.app("support-agent"), platform.user("priya")):
        assert platform.call("POST", "audit", "/v1/events", headers, json=event).status_code == 403
