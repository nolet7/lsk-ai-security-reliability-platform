"""Prometheus metrics.

Label names are restricted to ALLOWED_LABELS (enforced by a unit test). Tenant,
user, request and trace identifiers are deliberately absent: they are high
cardinality and sensitive, so they live in traces, logs and Postgres instead.
"""

from __future__ import annotations

from prometheus_client import Counter, Gauge, Histogram

ALLOWED_LABELS = frozenset(
    [
        "service",
        "route",
        "method",
        "status",
        "application",
        "model",
        "outcome",
        "provider",
        "direction",
        "policy",
        "decision",
        "type",
        "severity",
        "tool",
        "agent",
        "metric",
        "name",
    ]
)

_LATENCY = (0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 3, 5, 10, 20, 30)

HTTP_REQUESTS = Counter("lsk_http_requests_total", "HTTP requests", ["service", "route", "method", "status"])
HTTP_SECONDS = Histogram("lsk_http_request_seconds", "HTTP latency", ["service", "route"], buckets=_LATENCY)

INFERENCE = Counter("lsk_inference_requests_total", "Inference requests", ["application", "model", "outcome"])
INFERENCE_SECONDS = Histogram("lsk_inference_seconds", "End-to-end inference latency", ["model"], buckets=_LATENCY)
TTFT_SECONDS = Histogram("lsk_time_to_first_token_seconds", "Time to first token", ["model"], buckets=_LATENCY)
PROVIDER_ATTEMPTS = Counter("lsk_provider_attempts_total", "Upstream attempts", ["provider", "route", "outcome"])
CIRCUIT_OPEN = Gauge("lsk_circuit_open", "1 when the route circuit is open", ["provider", "route"])
TOKENS = Counter("lsk_tokens_total", "Tokens", ["application", "model", "direction"])
COST = Counter("lsk_estimated_cost_usd_total", "Estimated cost from configured list prices", ["application", "model"])

RETRIEVAL = Counter("lsk_retrieval_total", "Retrieval operations", ["outcome"])
RETRIEVAL_SECONDS = Histogram("lsk_retrieval_seconds", "Retrieval latency", buckets=_LATENCY)

POLICY_DECISIONS = Counter("lsk_policy_decisions_total", "Policy decisions", ["policy", "decision"])
SECURITY_EVENTS = Counter("lsk_security_events_total", "Security events", ["service", "type", "severity"])
AUDIT_DELIVERY = Counter("lsk_audit_delivery_total", "Audit event delivery", ["service", "outcome"])

TOOL_CALLS = Counter("lsk_tool_calls_total", "Mediated MCP tool calls", ["tool", "outcome"])
TOOL_SECONDS = Histogram("lsk_tool_seconds", "Upstream tool latency", ["tool"], buckets=_LATENCY)
AGENT_RUNS = Counter("lsk_agent_runs_total", "Agent workflow runs", ["agent", "outcome"])

EVAL_METRIC = Gauge("lsk_eval_metric", "Latest evaluation metric", ["model", "metric"])
EVAL_GATE = Gauge("lsk_eval_gate_passed", "1 when the latest evaluation passed its gate", ["model"])

INCIDENTS = Counter("lsk_incidents_total", "Incidents created", ["service", "severity"])
INCIDENTS_OPEN = Gauge("lsk_incidents_open", "Incidents not yet resolved", ["severity"])

INFERENCE_OUTCOMES = (
    "success",
    "provider_error",
    "dependency_error",
    "invalid_output",
    "blocked",
    "limited",
)


def start_at_zero(metric: Counter, *label_sets: tuple[str, ...]) -> None:
    """Create series before their first event.

    Prometheus ``rate()`` needs two samples, so a series born at 1 hides its first
    event. For rare failures that is the difference between an alert and silence.
    """
    for labels in label_sets:
        metric.labels(*labels)
