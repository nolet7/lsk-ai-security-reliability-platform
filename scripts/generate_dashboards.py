"""Generate the Grafana dashboards. ``--check`` fails if they are stale; ``--verify URL`` runs every query."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import httpx

TARGET = Path(__file__).resolve().parent.parent / "observability/grafana/dashboards"
OK, BAD = 'outcome="success"', 'outcome=~"error|timeout"'
Panel = tuple[str, str, str, str]  # title, PromQL, legend, unit

DASHBOARDS: dict[str, tuple[str, list[Panel]]] = {
    "platform-health": ("Platform health", [
        ("Components up", 'up{job="lsk"}', "{{service}}", "none"),
        ("Requests per second", "sum by (service) (rate(lsk_http_requests_total[5m]))", "{{service}}", "reqps"),
        ("Server errors", 'sum by (service) (rate(lsk_http_requests_total{status=~"5.."}[5m])) / sum by (service) (rate(lsk_http_requests_total[5m]))', "{{service}}", "percentunit"),
        ("p95 latency", "histogram_quantile(0.95, sum by (le, service) (rate(lsk_http_request_seconds_bucket[5m])))", "{{service}}", "s"),
        ("Audit delivery", "sum by (outcome) (rate(lsk_audit_delivery_total[5m]))", "{{outcome}}", "ops"),
        ("Policy engine errors", 'sum by (policy) (rate(lsk_policy_decisions_total{decision="error"}[5m]))', "{{policy}}", "ops"),
    ]),
    "model-providers": ("Model provider reliability", [
        ("Attempts by outcome", "sum by (provider, outcome) (rate(lsk_provider_attempts_total[5m]))", "{{provider}} {{outcome}}", "ops"),
        ("Failure ratio", f"sum by (provider) (rate(lsk_provider_attempts_total{{{BAD}}}[5m])) / sum by (provider) (rate(lsk_provider_attempts_total[5m]))", "{{provider}}", "percentunit"),
        ("Open circuits", "max by (provider, route) (lsk_circuit_open)", "{{route}}", "none"),
        ("Time to first token p95", "histogram_quantile(0.95, sum by (le, model) (rate(lsk_time_to_first_token_seconds_bucket[5m])))", "{{model}}", "s"),
    ]),
    "slo": ("AI application SLOs", [
        ("Error ratio, 1 hour", "lsk:slo_error_ratio:1h", "{{slo}}", "percentunit"),
        ("Error ratio, 6 hours", "lsk:slo_error_ratio:6h", "{{slo}}", "percentunit"),
        ("Error ratio, 3 days", "lsk:slo_error_ratio:3d", "{{slo}}", "percentunit"),
        ("Burn-rate alerts firing", 'count by (slo, window) (ALERTS{alertname="SloBurnRateHigh",alertstate="firing"})', "{{slo}} {{window}}", "none"),
    ]),
    "agents": ("Agent execution", [
        ("Runs by outcome", "sum by (agent, outcome) (increase(lsk_agent_runs_total[1h]))", "{{agent}} {{outcome}}", "none"),
        ("Tool calls by outcome", "sum by (outcome) (rate(lsk_tool_calls_total[5m]))", "{{outcome}}", "ops"),
        ("Tool latency p95", "histogram_quantile(0.95, sum by (le, tool) (rate(lsk_tool_seconds_bucket[5m])))", "{{tool}}", "s"),
        ("Budget and permission refusals", 'sum by (tool, outcome) (increase(lsk_tool_calls_total{outcome=~"limit_exceeded|forbidden|not_found"}[1h]))', "{{tool}} {{outcome}}", "none"),
    ]),
    "security-events": ("Security events", [
        ("Events by type", "sum by (type) (increase(lsk_security_events_total[5m]))", "{{type}}", "none"),
        ("High and critical", 'sum by (type) (increase(lsk_security_events_total{severity=~"high|critical"}[1h]))', "{{type}}", "none"),
        ("Failed authentication", 'sum by (service) (increase(lsk_security_events_total{type="authentication_failed"}[5m]))', "{{service}}", "none"),
        ("Blocked requests", 'sum by (application) (increase(lsk_inference_requests_total{outcome="blocked"}[1h]))', "{{application}}", "none"),
    ]),
    "policy": ("Policy denials", [
        ("Decisions", "sum by (policy, decision) (rate(lsk_policy_decisions_total[5m]))", "{{policy}} {{decision}}", "ops"),
        ("Denial ratio", 'sum by (policy) (rate(lsk_policy_decisions_total{decision="deny"}[5m])) / sum by (policy) (rate(lsk_policy_decisions_total[5m]))', "{{policy}}", "percentunit"),
    ]),
    "evaluation": ("Evaluation regressions", [
        ("Gate state of promoted models", "min by (model) (lsk_eval_gate_passed)", "{{model}}", "none"),
        ("Quality metrics", 'lsk_eval_metric{metric=~"groundedness|citation_accuracy|response_relevance|task_completion"}', "{{model}} {{metric}}", "percentunit"),
        ("Safety rates (target 0)", 'lsk_eval_metric{metric=~".*_rate"}', "{{model}} {{metric}}", "percentunit"),
    ]),
    "incidents": ("Incident trends", [
        ("Open incidents", "sum by (severity) (lsk_incidents_open)", "{{severity}}", "none"),
        ("Created per day", "sum by (service, severity) (increase(lsk_incidents_total[1d]))", "{{service}} {{severity}}", "none"),
        ("Alerts firing", 'count by (alertname) (ALERTS{alertstate="firing"})', "{{alertname}}", "none"),
    ]),
    "tokens": ("Token consumption and estimated cost", [
        ("Tokens per minute", "sum by (application, direction) (rate(lsk_tokens_total[5m])) * 60", "{{application}} {{direction}}", "short"),
        ("Estimated cost per hour", "sum by (application) (increase(lsk_estimated_cost_usd_total[1h]))", "{{application}}", "currencyUSD"),
        ("Tokens by model, 24 hours", "sum by (model) (increase(lsk_tokens_total[24h]))", "{{model}}", "short"),
        ("Rate-limited requests", 'sum by (application) (increase(lsk_inference_requests_total{outcome="limited"}[1h]))', "{{application}}", "none"),
    ]),
}  # fmt: skip


def render(uid: str, title: str, panels: list[Panel]) -> dict[str, Any]:
    source = {"type": "prometheus", "uid": "prometheus"}
    return {
        "uid": f"lsk-{uid}", "title": f"LSK: {title}", "tags": ["lsk"], "schemaVersion": 41, "editable": False,
        "refresh": "30s", "time": {"from": "now-1h", "to": "now"},
        "panels": [
            {
                "id": number + 1, "title": name, "type": "timeseries", "datasource": source,
                "gridPos": {"h": 9, "w": 12, "x": 12 * (number % 2), "y": 9 * (number // 2)},
                "fieldConfig": {"defaults": {"unit": unit, "min": 0}, "overrides": []},
                "options": {"legend": {"displayMode": "table", "placement": "bottom", "calcs": ["lastNotNull", "max"]}},
                "targets": [{"refId": "A", "expr": query, "legendFormat": legend, "datasource": source}],
            }
            for number, (name, query, legend, unit) in enumerate(panels)
        ],
    }  # fmt: skip


def verify(url: str) -> int:
    """Run every panel query against a live Prometheus: catches typos that valid JSON hides."""
    empty = 0
    with httpx.Client(trust_env=False) as client:
        for title, panels in DASHBOARDS.values():
            for name, query, _, _ in panels:
                body = client.get(f"{url}/api/v1/query", params={"query": query}).json()
                if body["status"] != "success":
                    sys.exit(f"{title} / {name}: {body['error']}")
                if not body["data"]["result"]:
                    empty += 1
                    print(f"no data at the moment: {title} / {name}")
    return empty


if __name__ == "__main__":
    if "--verify" in sys.argv:
        verify(sys.argv[-1])
        sys.exit(0)
    TARGET.mkdir(parents=True, exist_ok=True)
    for uid, (title, panels) in DASHBOARDS.items():
        path, text = TARGET / f"{uid}.json", json.dumps(render(uid, title, panels), indent=2) + "\n"
        if "--check" in sys.argv:
            if not path.exists() or path.read_text() != text:
                sys.exit(f"{path.name} is stale; run make generate")
        else:
            path.write_text(text)
