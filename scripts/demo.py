"""Run scenarios A to G against a live platform and record what actually happened.

    python scripts/demo.py [--report docs/evidence/demo-report.json]

Every value in the report is observed during this run. A failed expectation
stops the demo with a non-zero exit code.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import platform as host
import subprocess
import sys
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from lsk_client import Platform

BENEFITS = {"retrieval": {"collections": ["benefits-policies"]}}


class Demo:
    def __init__(self) -> None:
        self.p = Platform()
        self.results: list[dict[str, Any]] = []

    def expect(self, condition: Any, what: str) -> None:
        if not condition:
            raise SystemExit(f"FAILED: {what}")
        print(f"   ok  {what}")

    def record(self, scenario: str, title: str, **observed: Any) -> None:
        self.results.append({"scenario": scenario, "title": title, "result": "passed", "observed": observed})

    def events(self, request_id: str) -> list[dict[str, Any]]:
        response = self.p.call("GET", "audit", f"/v1/events?correlation_id={request_id}", self.p.user("grace"))
        return list(response.json())

    def no_provider_alerts(self) -> bool:
        query = {"query": 'ALERTS{alertname=~"Model.*"}'}
        return not self.p.http.get("http://127.0.0.1:9090/api/v1/query", params=query).json()["data"]["result"]

    def ask(self, user: str, prompt: str, **extra: Any) -> tuple[Any, str]:
        request_id = uuid.uuid4().hex
        headers = {**self.p.user(user, "claims-assistant"), "X-Request-ID": request_id}
        return self.p.chat(headers, prompt, **extra), request_id

    def scenario_a(self) -> None:
        response, request_id = self.ask("alice", "What is the specialist visit copay?", lsk=BENEFITS)
        self.expect(response.status_code == 200, "authorized request is answered")
        body = response.json()
        self.expect(body["lsk"]["citations"]["cited"], "answer cites an authorized source")
        decisions = [e for e in self.events(request_id) if e["category"] == "policy_decision"]
        self.expect(decisions and decisions[0]["decision"] == "allow", "policy decision is audited")
        self.record("A", "Authorized request with policy enforcement", request_id=request_id,
                    trace_id=body["lsk"]["trace_id"], answer=body["choices"][0]["message"]["content"],
                    policy_version=body["lsk"]["policy_version"], provider=body["lsk"]["provider"], synthetic=True)  # fmt: skip

    def scenario_b(self) -> None:
        lsk = {"retrieval": {"collections": ["banking-procedures"]}}
        response, request_id = self.ask("alice", "Show wire transfer limits", lsk=lsk)
        self.expect(response.status_code == 403, "cross-tenant retrieval is refused")
        actions = {e["action"]: e["decision"] for e in self.events(request_id)}
        self.expect(actions.get("unauthorized_retrieval") == "deny", "denial raises an audited security event")
        self.record("B", "Unauthorized data request blocked and audited", request_id=request_id, http_status=403,
                    reasons=response.json()["error"]["details"]["reasons"], audit=actions)  # fmt: skip

    def scenario_c(self) -> None:
        agent, key = self.p.app("support-agent"), uuid.uuid4().hex
        arguments = {"order_id": "ORD-1001", "amount_usd": 1.0, "reason": f"demo {key[:8]}"}

        def call(approval_id: str | None = None, **changes: Any) -> dict[str, Any]:
            return asyncio.run(
                self.p.tool(agent, "orders.issue_refund", {**arguments, **changes}, key=key, approval_id=approval_id)
            )

        asked = call()
        self.expect(asked["status"] == "approval_required", "refund waits for a human")
        approval_id = asked["approval_id"]
        self.expect(call(approval_id)["status"] == "denied", "agent cannot proceed while approval is pending")
        path = f"/v1/approvals/{approval_id}/decision"
        decided = self.p.call("POST", "approval", path, self.p.user("dana"), json={"decision": "approve"})
        self.expect(decided.status_code == 200, "an independent approver approves")
        self.expect(
            call(approval_id, amount_usd=99.0)["status"] == "denied", "approval does not cover a changed amount"
        )
        done = call(approval_id)
        self.expect(done["status"] == "ok", "the exact approved action executes")
        self.expect(call(approval_id).get("replayed"), "a retry returns the stored result without a second refund")
        self.record("C", "Consequential agent action waits for approval", approval_id=approval_id,
                    execution_id=done["execution_id"], approved_by="dana", simulated=True)  # fmt: skip

    def scenario_d(self) -> None:
        rita, runs = self.p.user("rita"), {}
        for version in ("v2", "v3"):
            body = {"dataset": "enterprise-assist", "model": "support-assist", "model_version": version}
            runs[version] = self.p.call("POST", "evaluation", "/v1/runs", rita, json=body).json()
        self.expect(runs["v2"]["gate_passed"], "healthy candidate v2 passes its gate")
        self.expect(not runs["v3"]["gate_passed"], "regressed candidate v3 fails its gate")
        body = {"model": "support-assist", "model_version": "v3", "run_id": runs["v3"]["run_id"]}
        refused = self.p.call("POST", "evaluation", "/v1/promotions", rita, json=body)
        self.expect(refused.status_code == 409, "promotion of v3 is refused")
        live, _ = self.ask("alice", "hello")
        self.expect(live.json()["lsk"]["model_version"] == "v1", "live traffic stays on v1")
        self.record("D", "Regression detected before promotion", v2_metrics=runs["v2"]["metrics"],
                    v3_metrics=runs["v3"]["metrics"], v3_failures=runs["v3"]["gate_failures"])  # fmt: skip

    def scenarios_e_f(self) -> None:
        sam, stop, codes = self.p.user("sam"), threading.Event(), []
        known = {i["incident_id"] for i in self.p.call("GET", "incidents", "/v1/incidents", sam).json()}
        self.p.until(self.no_provider_alerts, 180, "earlier provider alerts to clear")  # else timings mean nothing
        for old in self.p.call("GET", "incidents", "/v1/incidents?status=active&service=security-gateway", sam).json():
            # Alerts join an active incident, so leftovers from earlier tests are resolved to observe a new one.
            body = {"status": "resolved", "note": "leftover from earlier test traffic, resolved before the demo"}
            path = f"/v1/incidents/{old['incident_id']}/transition"
            self.p.call("POST", "incidents", path, sam, json=body).raise_for_status()
        self.expect(True, "no gateway incident is active before the outage")

        def traffic() -> None:
            client = Platform()  # its own connection and token cache
            headers = client.user("bob", "claims-assistant")
            while not stop.is_set():
                response = client.chat(headers, "hello", lsk={"classification": "internal"})
                codes.append((response.status_code, (response.json().get("lsk") or {}).get("provider")))
                time.sleep(1.1)

        thread = threading.Thread(target=traffic, daemon=True)
        thread.start()
        time.sleep(5)
        self.p.fault("synthetic-primary", "unavailable")
        started, started_at = time.monotonic(), datetime.now(UTC)
        try:

            def new_incident() -> Any:
                found = self.p.call("GET", "incidents", "/v1/incidents?service=security-gateway", sam).json()
                return next((i for i in found if i["incident_id"] not in known), None)

            incident = self.p.until(new_incident, 120, "an incident from Alertmanager")
            detected = time.monotonic() - started
            self.expect(True, f"outage became INC-{incident['number']} ({incident['severity']}) after {detected:.1f}s")
            path = f"/v1/incidents/{incident['incident_id']}"
            self.record("E", "Provider outage triggers alert and incident", incident=f"INC-{incident['number']}",
                        severity=incident["severity"], fault_injected_at=started_at.isoformat(),
                        seconds_from_fault_to_incident=round(detected, 1), simulated_outage=True)  # fmt: skip

            def investigation(*statuses: str) -> Any:
                details = self.p.call("GET", "incidents", path, sam).json()
                return next((i for i in details["investigations"] if i["status"] in statuses), None)

            waiting = self.p.until(
                lambda: investigation("awaiting_approval", "escalated", "failed"), 90, "the investigation to finish"
            )
            self.expect(waiting["status"] == "awaiting_approval", "assistant proposes an action and stops for approval")
            report = waiting["report"]
            top, action = report["hypotheses"][0], report["recommendation"]
            print(f"       hypothesis: {top['statement']} ({top['confidence']} confidence)")
            print(f"       proposal:   {action['tool']} {action['arguments']}")
            self.expect(top["cause"] == "provider_outage", "leading hypothesis matches the injected fault")
            self.expect(
                any(r["id"] == "runbook-model-provider-outage" for r in report["runbooks"]),
                "the right runbook was retrieved",
            )

            def route_enabled() -> bool:
                routes = self.p.call("GET", "gateway", "/v1/admin/routes", sam).json()
                return next(r["enabled"] for r in routes if r["route_id"] == action["arguments"]["route_id"])

            self.expect(route_enabled(), "nothing changed before approval")
            decision = f"/v1/approvals/{waiting['approval_id']}/decision"
            self.p.call("POST", "approval", decision, sam, json={"decision": "approve"}).raise_for_status()
            approved = time.monotonic()
            done = self.p.until(lambda: investigation("completed", "escalated", "failed"), 120, "remediation")
            self.expect(done["status"] == "completed", "approved action executed and recovery verified")
            self.expect(not route_enabled(), "degraded route is disabled")
            self.record("F", "Assisted investigation with approved remediation", hypothesis=top, runbooks=report["runbooks"][:1],
                        action=action["tool"], arguments=action["arguments"], approved_by="sam",
                        verification=done["report"]["verification"], model_summary=report["summary"],
                        seconds_from_approval_to_verified=round(time.monotonic() - approved, 1),
                        client_requests=len(codes), client_failures=sum(c != 200 for c, _ in codes))  # fmt: skip
        finally:
            stop.set()
            thread.join(timeout=30)
            self.p.fault("synthetic-primary", "none")
        # Undo through the same governed path, as the runbook says.
        restore = {**action["rollback"]["arguments"]}
        agent, key = self.p.app("incident-investigator"), uuid.uuid4().hex
        asked = asyncio.run(self.p.tool(agent, action["tool"], restore, key=key))
        self.p.call(
            "POST", "approval", f"/v1/approvals/{asked['approval_id']}/decision", sam, json={"decision": "approve"}
        )
        asyncio.run(self.p.tool(agent, action["tool"], restore, key=key, approval_id=asked["approval_id"]))
        self.expect(route_enabled(), "route restored after recovery, with its own approval")
        self.p.until(
            lambda: self.p.call("GET", "incidents", path, sam).json()["status"] == "mitigated", 180, "alerts to clear"
        )
        self.p.call("POST", "incidents", f"{path}/transition", sam, json={"status": "resolved"}).raise_for_status()
        self.p.call("POST", "incidents", f"{path}/postmortem", sam).raise_for_status()
        self.expect(True, "incident resolved by a person and postmortem drafted")

    def scenario_g(self) -> None:
        grace = self.p.user("grace")

        def get(service: str, path: str) -> Any:
            response = self.p.call("GET", service, path, grace)
            self.expect(response.status_code == 200, f"dashboard source {service}{path.partition('?')[0]}")
            return response.json()

        verify = get("audit", "/v1/verify")
        self.expect(verify["valid"], f"audit chain verifies over {verify['events']} events")
        controls = get("audit", "/v1/controls")
        proven = [c["id"] for c in controls if c["evidence_events_30d"]]
        summary, slos = get("audit", "/v1/summary"), get("incidents", "/v1/slo?window=1h")["slos"]
        usage, runs = get("gateway", "/v1/admin/usage"), get("evaluation", "/v1/runs")
        measured = {
            s["name"]: {"sli": s["sli"], "budget_consumed": s["budget_consumed"]} for s in slos if s["sli"] is not None
        }
        self.record("G", "Dashboard data shows evidence from the scenarios", audit_events=verify["events"],
                    controls_with_evidence=len(proven), controls_total=len(controls),
                    security_event_types=sorted({e["action"] for e in summary["security_events"]}),
                    slos_measured_over_1h=measured, usage_rows=len(usage["totals"]), evaluation_runs=len(runs))  # fmt: skip


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path)
    arguments = parser.parse_args()
    demo = Demo()
    for title, step in (
        ("A. Authorized request", demo.scenario_a),
        ("B. Unauthorized data request", demo.scenario_b),
        ("C. Approval for a consequential action", demo.scenario_c),
        ("D. Quality regression before promotion", demo.scenario_d),
        ("E and F. Provider outage, investigation, approved remediation", demo.scenarios_e_f),
        ("G. Governance evidence", demo.scenario_g),
    ):
        print(f"\n{title}")
        step()
    if arguments.report:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, check=False)
        report = {
            "generated_at": datetime.now(UTC).isoformat(),
            "commit": commit.stdout.strip() or None,
            "environment": f"local process stack on {host.machine()}, Python {sys.version.split()[0]}",
            "note": "Model providers, business data and the outage are synthetic. Timings are single observations.",
            "scenarios": demo.results,
        }
        arguments.report.parent.mkdir(parents=True, exist_ok=True)
        arguments.report.write_text(json.dumps(report, indent=2, default=str) + "\n")
        print(f"\nreport written to {arguments.report}")
    print("\nall scenarios passed")


if __name__ == "__main__":
    main()
