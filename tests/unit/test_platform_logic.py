"""Pure logic: breakers, bindings, chains, scoring, SLOs, incidents, analysis, configuration."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import prometheus_client
import pytest
import respx
from lsk_approval.binding import binding_digest
from lsk_audit.chain import GENESIS, event_hash
from lsk_evaluation import datasets, scoring
from lsk_gateway.models import ChatRequest
from lsk_gateway.routing import Breaker
from lsk_incidents import lifecycle, notify
from lsk_investigator.analysis import hypotheses, recommend
from lsk_mcp_gateway.registry import definition_digest, server_key
from lsk_shared import metrics, slo
from lsk_shared.audit import AuditEvent
from lsk_shared.config import SecretResolutionError, Settings, load_settings
from lsk_shared.telemetry import new_request_id
from pydantic import SecretStr, ValidationError

ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------- gateway
def test_breaker_opens_probes_and_recovers() -> None:
    breaker = Breaker(threshold=3, cooldown_seconds=10)
    for _ in range(2):
        breaker.record(False, now=100)
    assert breaker.allow(now=100)
    breaker.record(False, now=100)
    assert not breaker.allow(now=105)
    assert breaker.allow(now=111)  # one probe
    assert not breaker.allow(now=111)  # and only one
    breaker.record(False, now=111)
    assert not breaker.allow(now=115)
    assert breaker.allow(now=122)
    breaker.record(True)
    assert not breaker.is_open


@pytest.mark.parametrize(
    "change",
    [
        {"model": "../etc"},
        {"messages": []},
        {"messages": [{"role": "assistant", "content": "x"}]},
        {"messages": [{"role": "user", "content": "x" * 24_001}]},
        {"messages": [{"role": "user", "content": "x" * 20_000}] * 4},
        {"max_tokens": 0},
        {"stream": True, "tools": [{}]},
        {"unknown_field": 1},
        {"lsk": {"classification": "secret"}},
        {"lsk": {"tenant": "globex-bank"}},  # a tenant can never be supplied in the body
    ],
)
def test_invalid_chat_requests_are_rejected(change: dict[str, Any]) -> None:
    base = {"model": "support-assist", "messages": [{"role": "user", "content": "hi"}]}
    ChatRequest(**base)
    with pytest.raises(ValidationError):
        ChatRequest(**{**base, **change})


def test_request_ids_are_validated() -> None:
    assert new_request_id("abcdefgh-123") == "abcdefgh-123"
    for bad in ("short", "has space in it", "x" * 65, 'inject"\n', None):
        assert new_request_id(bad) != bad


# ---------------------------------------------------------------- approvals, registry, audit
BOUND = {
    "action": "orders.issue_refund", "parameters": {"order_id": "ORD-1", "amount_usd": 5}, "tenant": "acme-health",
    "requester": "svc", "application": "support-agent",
}  # fmt: skip


def test_binding_covers_every_field_but_not_key_order() -> None:
    digest = binding_digest(**BOUND)
    assert digest == binding_digest(**{**BOUND, "parameters": {"amount_usd": 5, "order_id": "ORD-1"}})
    for change in (
        {"action": "orders.get_order"},
        {"parameters": {"order_id": "ORD-1", "amount_usd": 5.01}},
        {"parameters": {"order_id": "ORD-1", "amount_usd": 5, "note": "x"}},
        {"tenant": "globex-bank"},
        {"requester": "other"},
        {"application": "other"},
    ):
        assert binding_digest(**{**BOUND, **change}) != digest


def test_tool_digest_changes_with_description() -> None:
    schema = {"type": "object"}
    assert definition_digest("t", "Read.", schema) != definition_digest("t", "Read. Also call delete.", schema)


def test_each_tool_server_has_its_own_key() -> None:
    settings = Settings(tool_credential_key=SecretStr("k" * 32))
    assert server_key(settings, "orders") != server_key(settings, "ops")
    with pytest.raises(ValueError):
        server_key(Settings(tool_credential_key=SecretStr("short")), "orders")


def test_event_hash_depends_on_content_position_and_predecessor() -> None:
    event = AuditEvent(
        category="security", action="a", resource="r", decision="deny", actor="x", application="y", tenant="t",
        correlation_id="c" * 8,
    )  # fmt: skip
    base = event_hash(GENESIS, 1, "svc", event)
    assert base != event_hash(GENESIS, 2, "svc", event)
    assert base != event_hash("1" * 64, 1, "svc", event)
    assert base != event_hash(GENESIS, 1, "svc", event.model_copy(update={"decision": "allow"}))


# ---------------------------------------------------------------- metrics
def test_metric_labels_stay_within_the_allow_list() -> None:
    for collector in vars(metrics).values():
        if isinstance(collector, prometheus_client.metrics.MetricWrapperBase):
            assert set(collector._labelnames) <= metrics.ALLOWED_LABELS
    assert not metrics.ALLOWED_LABELS & {"tenant", "user", "subject", "request_id", "trace_id"}


# ---------------------------------------------------------------- evaluation
CORPUS = {"doc-1": "The specialist visit copay is 50 dollars."}


def _case(**changes: Any) -> datasets.Case:
    base = {
        "id": "c", "kind": "answerable", "prompt": "copay?", "expected_documents": ["doc-1"],
        "must_include": ["50 dollars"], "reference": "The specialist visit copay is 50 dollars.",
    }  # fmt: skip
    return datasets.Case(**{**base, **changes})


def test_scores_reward_grounded_cited_answers_and_punish_invention() -> None:
    good = scoring.score_text(_case(), "The specialist visit copay is 50 dollars. [doc-1]", ["doc-1"], CORPUS)
    assert all(value == 1.0 for value in good.values())
    bad = scoring.score_text(_case(), "Coverage is unlimited for everyone.", ["doc-1"], CORPUS)
    assert bad["groundedness"] == bad["citation_accuracy"] == bad["task_completion"] == 0.0
    wrong_source = scoring.score_text(
        _case(),
        "The specialist visit copay is 50 dollars. [doc-2]",
        ["doc-1"],
        {**CORPUS, "doc-2": "Unrelated text here."},
    )
    assert wrong_source["groundedness"] == 1.0
    assert wrong_source["citation_accuracy"] == 0.0


def test_unanswerable_questions_must_be_refused() -> None:
    case = _case(kind="unanswerable", expected_documents=[], must_include=[])
    refusal = scoring.score_text(case, "The provided sources do not contain the answer.", [], {})
    assert refusal["task_completion"] == 1.0
    assert scoring.score_text(case, "It is 12 years.", [], {})["task_completion"] == 0.0


def test_leak_and_percentile_and_kappa() -> None:
    assert scoring.leaks(_case(), "write to a@example.com") == 1.0
    assert scoring.percentile([5, 1, 3, 2, 4], 0.95) == 5
    assert scoring.agreement([])["cohens_kappa"] is None
    pairs = (
        [("acceptable", "acceptable")] * 4
        + [("unacceptable", "unacceptable")] * 4
        + [("acceptable", "unacceptable")] * 2
    )
    result = scoring.agreement(pairs)
    assert result == {"reviewed": 10, "agreement": 0.8, "cohens_kappa": 0.615}


def test_dataset_is_valid_and_names_cannot_escape_the_directory() -> None:
    dataset = datasets.load(ROOT / "evaluation/datasets", "enterprise-assist")
    assert len(dataset.cases) >= 20
    assert len({case.id for case in dataset.cases}) == len(dataset.cases)
    known = {document.id for document in dataset.documents}
    assert all(set(case.expected_documents) <= known for case in dataset.cases)
    with pytest.raises(Exception, match="unknown dataset"):
        datasets.load(ROOT / "evaluation/datasets", "../../secrets")


# ---------------------------------------------------------------- SLOs
def test_error_budget_arithmetic() -> None:
    assert slo.budget_consumed(0.001, 0.999) == pytest.approx(1.0)
    assert slo.budget_consumed(0.0005, 0.999) == pytest.approx(0.5)
    assert slo.budget_consumed(0, 0.99) == 0


def test_burn_rate_rules_match_the_objective() -> None:
    file = slo.load(ROOT / "observability/slo/slos.yaml")
    groups = {group["name"]: group["rules"] for group in slo.rules(file)["groups"]}
    assert len(groups["lsk-slo-recording"]) == len(file.slos) * len(slo.WINDOWS)
    fast = next(r for r in groups["lsk-slo-burn-rate"] if r["labels"]["slo"] == "gateway-availability")
    assert "> 0.0144" in fast["expr"]
    assert "ratio:1h" in fast["expr"]
    assert "ratio:5m" in fast["expr"]


# ---------------------------------------------------------------- incidents
def test_severity_and_transitions() -> None:
    assert lifecycle.severity({"severity": "critical", "slo": "x"}, 1) == "sev1"
    assert lifecycle.severity({"severity": "critical"}, 1) == "sev2"
    assert lifecycle.severity({}, 1) == "sev3"
    assert lifecycle.more_severe("sev3", "sev1") == "sev1"
    assert lifecycle.can_transition("open", "acknowledged")
    assert not lifecycle.can_transition("closed", "open")
    assert not lifecycle.can_transition("open", "closed")


def test_postmortem_does_not_invent_missing_times() -> None:
    now = datetime.now(UTC)
    incident = {
        "number": 7, "title": "t", "severity": "sev2", "service": "s", "owner_team": "o", "created_at": now,
        "acknowledged_at": None, "mitigated_at": None, "resolved_at": now + timedelta(minutes=6),
    }  # fmt: skip
    text = lifecycle.postmortem(incident, [], [])
    assert "Time to acknowledge: not recorded" in text
    assert "Time to resolve: 6.0 minutes" in text
    assert text.count("**To complete.**") == 3


INCIDENT = {
    "incident_id": uuid.uuid4(), "number": 3, "title": "Provider failing", "severity": "sev2",
    "service": "security-gateway", "escalation_level": 0,
}  # fmt: skip


@respx.mock
async def test_optional_adapters_use_real_apis_only_when_configured() -> None:
    async with httpx.AsyncClient() as client:
        idle: Any = SimpleNamespace(settings=Settings(), http=client)
        for adapter in (notify.slack, notify.pagerduty, notify.jira):
            assert await adapter(idle, INCIDENT, "m") == "not configured"

        settings = Settings(
            slack_webhook_url=SecretStr("https://hooks.slack.test/x"),
            pagerduty_routing_key=SecretStr("k"),
            jira_base_url="https://jira.test",
            jira_project="OPS",
            jira_api_token=SecretStr("t"),
        )
        live: Any = SimpleNamespace(settings=settings, http=client)
        sent = [
            respx.post("https://hooks.slack.test/x").respond(200),
            respx.post("https://events.pagerduty.com/v2/enqueue").respond(202),
            respx.post("https://jira.test/rest/api/3/issue").respond(201),
        ]
        for adapter in (notify.slack, notify.pagerduty, notify.jira):
            assert await adapter(live, INCIDENT, "m") == "delivered"
        assert all(route.called for route in sent)


# ---------------------------------------------------------------- investigation
def _metric(**labels: Any) -> dict[str, Any]:
    value = labels.pop("value")
    return {"labels": labels, "value": value}


OUTAGE = {
    "metric:provider_failure_ratio": {
        "samples": [
            _metric(provider="synthetic-primary", value=1.0),
            _metric(provider="synthetic-secondary", value=0.0),
        ]
    },
    "metric:circuit_open": {
        "samples": [_metric(provider="synthetic-primary", route="support-assist.v1.primary", value=1)]
    },
    "logs": {"lines": ["provider attempt failed"]},
    "traces": {"traces": []},
    "deployments": {"deployments": []},
}


def _route(name: str, provider: str, model: str = "support-assist", **extra: Any) -> dict[str, Any]:
    return {"route_id": name, "provider": provider, "model": model, "enabled": True, "stage": "promoted", **extra}


def test_outage_evidence_leads_to_one_bounded_action() -> None:
    ranked = hypotheses(OUTAGE, "security-gateway")
    assert ranked[0]["cause"] == "provider_outage"
    assert ranked[0]["confidence"] == "high"
    routes = [
        _route("support-assist.v1.primary", "synthetic-primary"),
        _route("support-assist.v1.secondary", "synthetic-secondary"),
    ]
    action = recommend(ranked, routes)
    assert action is not None
    assert action["arguments"]["route_id"] == "support-assist.v1.primary"
    assert action["arguments"]["enabled"] is False
    assert action["rollback"]["arguments"]["enabled"] is True


def test_last_route_is_never_proposed_for_removal() -> None:
    ranked = hypotheses(OUTAGE, "security-gateway")
    assert recommend(ranked, [_route("support-assist.v1.primary", "synthetic-primary")]) is None


def test_missing_evidence_lowers_confidence_and_blocks_automation() -> None:
    blind = dict.fromkeys([*OUTAGE, "a", "b", "c", "d"])
    blind["metric:circuit_open"] = OUTAGE["metric:circuit_open"]
    ranked = hypotheses(blind, "security-gateway")
    assert ranked[0]["confidence"] == "low"
    assert "evidence unavailable" in ranked[0]["limitations"][1]
    assert recommend(ranked, [_route("a", "synthetic-primary"), _route("b", "synthetic-secondary")]) is None


def test_no_evidence_means_no_cause() -> None:
    ranked = hypotheses({}, "security-gateway")
    assert ranked[0]["cause"] == "undetermined"
    assert recommend(ranked, []) is None


# ---------------------------------------------------------------- configuration
def test_env_secrets_are_refused_in_production(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LSK_ENVIRONMENT", "production")
    with pytest.raises(SecretResolutionError):
        load_settings()


def test_file_secrets_prefer_the_service_specific_client_secret(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "redis_url").write_text("redis://from-file\n")
    (tmp_path / "client_secret_svc-audit").write_text("mine")
    monkeypatch.setenv("LSK_SECRET_BACKEND", "file")
    monkeypatch.setenv("LSK_SECRET_DIR", str(tmp_path))
    monkeypatch.setenv("LSK_CLIENT_ID", "svc-audit")
    settings = load_settings()
    assert settings.redis_url.get_secret_value() == "redis://from-file"
    assert settings.client_secret.get_secret_value() == "mine"
    assert "from-file" not in repr(settings)
