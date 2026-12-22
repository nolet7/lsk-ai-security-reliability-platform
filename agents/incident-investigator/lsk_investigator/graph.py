"""LangGraph workflow: investigate read-only, propose, wait for a human, act once, verify."""

from __future__ import annotations

import asyncio
import logging
from typing import Any, TypedDict

import httpx
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt
from lsk_shared.errors import PlatformError
from lsk_shared.service import Context

from .analysis import hypotheses, recommend
from .tools import ToolRefused, call_tool

logger = logging.getLogger(__name__)
METRIC_NAMES = (
    "provider_failure_ratio",
    "circuit_open",
    "inference_failure_ratio",
    "retrieval_error_ratio",
    "policy_error_rate",
    "rate_limited_ratio",
)
VERIFY_ATTEMPTS = 6
VERIFY_INTERVAL_SECONDS = 5.0


class State(TypedDict, total=False):
    run_id: str
    incident: dict[str, Any]
    evidence: dict[str, Any]
    runbooks: list[dict[str, Any]]
    hypotheses: list[dict[str, Any]]
    summary: str
    recommendation: dict[str, Any] | None
    approval: dict[str, Any]
    decision: str
    execution: dict[str, Any]
    verification: dict[str, Any]
    outcome: str


def build(context: Context, checkpointer: Any) -> Any:
    async def read(state: State, name: str, arguments: dict[str, Any]) -> dict[str, Any] | None:
        """Read-only evidence. A failure becomes None so analysis can lower its confidence."""
        try:
            return dict((await call_tool(context, state["run_id"], name, arguments))["result"])
        except (ToolRefused, PlatformError) as exc:
            logger.warning("evidence unavailable", extra={"tool": name, "cause": str(exc)})
            return None

    async def note(state: State, message: str, data: dict[str, Any] | None = None) -> None:
        try:
            response = await context.http.post(
                f"{context.settings.incident_url}/v1/incidents/{state['incident']['incident_id']}/notes",
                json={"message": message, "data": data or {}},
                headers=await context.tokens.headers(),
            )
            response.raise_for_status()
        except (httpx.HTTPError, PlatformError) as exc:
            logger.warning("timeline note failed", extra={"cause": type(exc).__name__})

    async def gather(state: State) -> State:
        service = state["incident"]["service"]
        names = [f"metric:{name}" for name in METRIC_NAMES] + [
            "logs", "traces", "deployments", "service", "past_incidents", "routes",
        ]  # fmt: skip
        calls = [read(state, "ops.query_metric", {"metric": name}) for name in METRIC_NAMES] + [
            read(state, "ops.search_logs", {"service": service}),
            read(state, "ops.find_traces", {"service": service}),
            read(state, "ops.list_deployments", {"service": service}),
            read(state, "ops.get_service", {"service": service}),
            read(state, "ops.past_incidents", {"service": service}),
            read(state, "ops.model_routes", {}),
        ]
        return {"evidence": dict(zip(names, await asyncio.gather(*calls), strict=True))}

    async def find_runbooks(state: State) -> State:
        query = f"{state['incident']['title']} {state['incident']['service']}"
        result = await read(state, "ops.search_runbooks", {"query": query[:400]})
        return {"runbooks": (result or {}).get("runbooks", [])}

    async def correlate(state: State) -> State:
        ranked = hypotheses(state["evidence"], state["incident"]["service"])
        routes = (state["evidence"].get("routes") or {}).get("routes", [])
        return {"hypotheses": ranked, "recommendation": recommend(ranked, routes)}

    async def summarize(state: State) -> State:
        """Optional prose from a model. During a provider outage this may fail, and nothing depends on it."""
        top = state["hypotheses"][0]
        fallback = f"{top['statement']} ({top['confidence']} confidence)."
        prompt = f"Summarize for responders: {fallback} Evidence: {'; '.join(top['supporting_evidence'])}"
        try:
            response = await context.http.post(
                f"{context.settings.gateway_url}/v1/chat/completions",
                json={
                    "model": "ops-summarizer",
                    "messages": [{"role": "user", "content": prompt[:2000]}],
                    "max_tokens": 200,
                    "lsk": {"classification": "internal", "agent_run_id": state["run_id"]},
                },
                headers=await context.tokens.headers(),
                timeout=30,
            )
            response.raise_for_status()
            text = str(response.json()["choices"][0]["message"]["content"])
        except (httpx.HTTPError, PlatformError, KeyError, ValueError):
            text = ""
        await note(
            state,
            f"Investigation: {fallback}",
            {"hypotheses": state["hypotheses"], "runbooks": [r["id"] for r in state["runbooks"]]},
        )
        return {"summary": text or f"{fallback} (Model summary unavailable.)"}

    async def request_approval(state: State) -> State:
        action = state["recommendation"]
        assert action is not None
        try:
            preview = await call_tool(
                context, state["run_id"], action["tool"], {**action["arguments"], "dry_run": True}
            )
            pending = await call_tool(
                context,
                state["run_id"],
                action["tool"],
                action["arguments"],
                idempotency_key=f"{state['run_id']}:remediate",
                justification=f"INC-{state['incident']['number']}: {action['rationale']}",
            )
        except (ToolRefused, PlatformError) as exc:
            return {"decision": "unavailable", "execution": {"error": str(exc)}}
        await note(
            state,
            f"Approval requested for {action['tool']} on {action['arguments']['route_id']}",
            {"approval_id": pending["approval_id"], "dry_run": preview["result"]},
        )
        return {"approval": pending, "decision": "pending"}

    async def await_decision(state: State) -> State:
        # Execution stops here and is persisted. Only the approval service's answer resumes it.
        return {"decision": interrupt({"approval_id": state["approval"]["approval_id"]})}

    async def execute(state: State) -> State:
        action = state["recommendation"]
        assert action is not None
        try:
            result = await call_tool(
                context,
                state["run_id"],
                action["tool"],
                action["arguments"],
                idempotency_key=f"{state['run_id']}:remediate",
                approval_id=state["approval"]["approval_id"],
            )
        except (ToolRefused, PlatformError) as exc:
            return {"execution": {"status": "failed", "error": str(exc)}}
        return {"execution": result}

    async def verify(state: State) -> State:
        """Check the effect independently of what the tool reported."""
        action = state["recommendation"]
        assert action is not None
        wanted = action["arguments"]
        applied, ratio = False, None
        for attempt in range(VERIFY_ATTEMPTS):
            routes = (await read(state, "ops.model_routes", {}) or {}).get("routes", [])
            applied = any(r["route_id"] == wanted["route_id"] and r["enabled"] == wanted["enabled"] for r in routes)
            samples = (await read(state, "ops.query_metric", {"metric": "inference_failure_ratio"}) or {}).get(
                "samples"
            )
            ratio = samples[0]["value"] if samples else None
            if not applied or (ratio is not None and ratio < 0.05):
                break
            if attempt < VERIFY_ATTEMPTS - 1:
                await asyncio.sleep(VERIFY_INTERVAL_SECONDS)
        return {
            "verification": {
                "change_applied": applied,
                "inference_failure_ratio": ratio,
                # Without traffic or metrics we know the change landed, not that users recovered.
                "service_recovered": ratio is not None and ratio < 0.05,
            }
        }

    async def finish(state: State) -> State:
        verification = state.get("verification")
        if state.get("decision") == "rejected":
            outcome, text = "rejected", "Proposed action was rejected; no change was made"
        elif verification and verification["change_applied"] and verification["service_recovered"]:
            outcome, text = "completed", "Approved action applied and recovery verified"
        elif verification and verification["change_applied"]:
            outcome, text = "escalated", "Action applied but recovery is not confirmed; a responder should check"
        elif state.get("execution"):
            outcome, text = "escalated", "Remediation did not succeed; escalated to a responder"
        elif state.get("decision") == "expired":
            outcome, text = "escalated", "Approval expired without a decision; no change was made"
        else:
            outcome, text = "escalated", "No predefined safe action fits this evidence; escalated to a responder"
        await note(state, text, {"verification": verification or {}, "execution": state.get("execution") or {}})
        return {"outcome": outcome}

    graph = StateGraph(State)
    for name, node in (
        ("gather", gather),
        ("find_runbooks", find_runbooks),
        ("correlate", correlate),
        ("summarize", summarize),
        ("request_approval", request_approval),
        ("await_decision", await_decision),
        ("execute", execute),
        ("verify", verify),
        ("finish", finish),
    ):
        graph.add_node(name, node)
    graph.add_edge(START, "gather")
    graph.add_edge("gather", "find_runbooks")
    graph.add_edge("find_runbooks", "correlate")
    graph.add_edge("correlate", "summarize")
    graph.add_conditional_edges(
        "summarize", lambda s: "request_approval" if s["recommendation"] else "finish", ["request_approval", "finish"]
    )
    graph.add_conditional_edges(
        "request_approval",
        lambda s: "await_decision" if s["decision"] == "pending" else "finish",
        ["await_decision", "finish"],
    )
    graph.add_conditional_edges(
        "await_decision", lambda s: "execute" if s["decision"] == "approved" else "finish", ["execute", "finish"]
    )
    graph.add_conditional_edges(
        "execute", lambda s: "verify" if s["execution"].get("status") == "ok" else "finish", ["verify", "finish"]
    )
    graph.add_edge("verify", "finish")
    graph.add_edge("finish", END)
    return graph.compile(checkpointer=checkpointer)
