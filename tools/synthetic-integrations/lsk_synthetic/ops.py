"""Operations tools: narrow read-only diagnostics and predefined remediation procedures.

Real effects (inside this platform): model routes, rate overrides, agent pause.
Simulated effects (labelled ``simulated: true``): workload restart and rollback,
which act on rows in ``synthetic.workloads`` rather than on a cluster.
There is no shell, no free-form query and no way to name an arbitrary target.
"""

from __future__ import annotations

import time
from typing import Any

import httpx
import yaml
from lsk_shared.db import rows
from lsk_shared.errors import PlatformError
from lsk_shared.pii import scrub
from lsk_shared.retrieval import DocumentStore
from lsk_shared.service import Context

from .business import DRY_RUN, TEXT
from .toolkit import ToolError, ToolServer

# Agents pick a name; they never write PromQL.
METRICS = {
    "provider_failure_ratio": (
        'sum by (provider) (rate(lsk_provider_attempts_total{outcome=~"error|timeout"}[2m]))'
        " / sum by (provider) (rate(lsk_provider_attempts_total[2m]) > 0)"
    ),
    # Limited to routes with recent attempts, because the gauge of an idle route is stale.
    "circuit_open": (
        "max by (provider, route) (lsk_circuit_open)"
        " and sum by (provider, route) (increase(lsk_provider_attempts_total[2m])) > 0"
    ),
    "inference_failure_ratio": (
        'sum(rate(lsk_inference_requests_total{outcome=~"provider_error|dependency_error"}[2m]))'
        " / sum(rate(lsk_inference_requests_total[2m]) > 0)"
    ),
    "inference_p95_seconds": "histogram_quantile(0.95, sum by (le) (rate(lsk_inference_seconds_bucket[5m])))",
    "retrieval_error_ratio": 'sum(rate(lsk_retrieval_total{outcome="error"}[2m])) / sum(rate(lsk_retrieval_total[2m]) > 0)',
    "policy_error_rate": 'sum(rate(lsk_policy_decisions_total{decision="error"}[2m]))',
    "rate_limited_ratio": (
        'sum by (application) (rate(lsk_inference_requests_total{outcome="limited"}[2m]))'
        " / sum by (application) (rate(lsk_inference_requests_total[2m]) > 0)"
    ),
    "tool_failure_ratio": (
        'sum by (tool) (rate(lsk_tool_calls_total{outcome=~"dependency_unavailable|tool_error"}[5m]))'
        " / sum by (tool) (rate(lsk_tool_calls_total[5m]) > 0)"
    ),
}


def ops(context: Context) -> ToolServer:
    server = ToolServer("ops")
    settings, store = context.settings, DocumentStore(context.database)
    services = yaml.safe_load(settings.service_catalog_file.read_text())["services"]
    service = {"type": "string", "enum": sorted(services)}
    workload = {"type": "string", "pattern": "^test-[a-z0-9-]{2,40}$"}

    async def fetch(url: str, params: dict[str, Any]) -> Any:
        """Query a telemetry backend. An outage is reported as missing evidence, not as a healthy value."""
        try:
            response = await context.http.get(url, params=params, timeout=4)
            response.raise_for_status()
            return response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise ToolError("telemetry backend is unavailable; treat this evidence as missing") from exc

    async def platform(method: str, url: str, body: dict[str, Any] | None = None) -> Any:
        try:
            response = await context.http.request(method, url, json=body, headers=await context.tokens.headers())
            response.raise_for_status()
            return response.json()
        except (httpx.HTTPError, ValueError, PlatformError) as exc:
            raise ToolError("platform API call failed") from exc

    # ------------------------------------------------------------ read-only
    @server.tool(
        "query_metric",
        "Read one predefined operational metric.",
        {"metric": {"type": "string", "enum": sorted(METRICS)}},
    )
    async def query_metric(arguments: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        data = await fetch(f"{settings.prometheus_url}/api/v1/query", {"query": METRICS[arguments["metric"]]})
        return {
            "metric": arguments["metric"],
            "samples": [
                {"labels": item["metric"], "value": round(float(item["value"][1]), 4)}
                for item in data["data"]["result"][:20]
                if item["value"][1] != "NaN"
            ],
        }

    @server.tool(
        "search_logs", "Read recent warning and error logs (already redacted) for a service.", {"service": service}
    )
    async def search_logs(arguments: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        query = f'{{service_name="{arguments["service"]}"}} |~ `"level": "(WARNING|ERROR)"`'
        now = time.time_ns()
        data = await fetch(
            f"{settings.loki_url}/loki/api/v1/query_range",
            {"query": query, "limit": 20, "start": now - 900 * 10**9, "end": now},
        )
        lines = [line for stream in data["data"]["result"] for _, line in stream["values"]]
        return {"service": arguments["service"], "lines": [scrub(line)[:600] for line in lines[:20]]}

    @server.tool("find_traces", "Find recent failed traces for a service.", {"service": service})
    async def find_traces(arguments: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        query = f'{{ resource.service.name = "{arguments["service"]}" && span.error.type != nil }}'
        now = int(time.time())
        data = await fetch(
            f"{settings.tempo_url}/api/search", {"q": query, "limit": 10, "start": now - 900, "end": now + 5}
        )
        return {
            "service": arguments["service"],
            "traces": [
                {"trace_id": t["traceID"], "root": t.get("rootTraceName", ""), "duration_ms": t.get("durationMs", 0)}
                for t in data.get("traces") or []
            ],
        }

    @server.tool("search_runbooks", "Search approved operational runbooks.", {"query": TEXT})
    async def search_runbooks(arguments: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        chunks = await store.search(claims["tenant"], arguments["query"], ["runbooks"], "internal", 3)
        return {"runbooks": [{"id": c.document_id, "title": c.title, "text": c.body} for c in chunks]}

    @server.tool("list_deployments", "List recent authorized deployments for a service.", {"service": service})
    async def list_deployments(arguments: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        found = await context.database.fetch(
            "SELECT deployment_id, version, status, deployed_at, deployed_by, change_summary FROM synthetic.deployments"
            " WHERE service = $1 ORDER BY deployed_at DESC LIMIT 5",
            arguments["service"],
        )
        return {"service": arguments["service"], "deployments": rows(found), "source": "synthetic deployment records"}

    @server.tool(
        "get_service", "Read a service catalog entry: owner, tier, dependencies, runbook.", {"service": service}
    )
    async def get_service(arguments: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        return {"service": arguments["service"], **services[arguments["service"]]}

    @server.tool("past_incidents", "List previously resolved incidents for a service.", {"service": service})
    async def past_incidents(arguments: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        found = await context.database.fetch(
            "SELECT number, title, severity, resolved_at, left(coalesce(postmortem, ''), 800) AS postmortem"
            " FROM incident.incidents WHERE service = $1 AND status IN ('resolved', 'closed')"
            " ORDER BY resolved_at DESC LIMIT 5",
            arguments["service"],
        )
        return {"service": arguments["service"], "incidents": rows(found)}

    @server.tool("model_routes", "Read model routes, their providers and whether each is enabled.", {})
    async def model_routes(arguments: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        return {"routes": await platform("GET", f"{settings.gateway_url}/v1/admin/routes")}

    # ------------------------------------------------------------ remediation
    @server.tool(
        "set_model_route",
        "Enable or disable one model route. Refuses to disable the last enabled promoted route of a model.",
        {
            "route_id": {"type": "string", "pattern": "^[a-z0-9.-]{3,80}$"},
            "enabled": {"type": "boolean"},
            "reason": TEXT,
            "dry_run": DRY_RUN,
        },
        ["route_id", "enabled", "reason"],
    )
    async def set_model_route(arguments: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        routes = await platform("GET", f"{settings.gateway_url}/v1/admin/routes")
        target = next((r for r in routes if r["route_id"] == arguments["route_id"]), None)
        if target is None:
            raise ToolError("route not found")
        others = [
            r for r in routes
            if r["model"] == target["model"] and r["route_id"] != target["route_id"] and r["enabled"] and r["stage"] == "promoted"
        ]  # fmt: skip
        if not arguments["enabled"] and target["stage"] == "promoted" and not others:
            raise ToolError("refused: this is the only enabled route for the model")
        effect = {
            "route_id": target["route_id"],
            "previous_enabled": target["enabled"],
            "enabled": arguments["enabled"],
        }
        if arguments.get("dry_run"):
            return {**effect, "dry_run": True, "remaining_routes": [r["route_id"] for r in others]}
        await platform(
            "PATCH",
            f"{settings.gateway_url}/v1/admin/routes/{target['route_id']}",
            {"enabled": arguments["enabled"], "reason": arguments["reason"]},
        )
        after = await platform("GET", f"{settings.gateway_url}/v1/admin/routes")
        applied = next(r["enabled"] for r in after if r["route_id"] == target["route_id"]) == arguments["enabled"]
        if not applied:
            raise ToolError("the change did not take effect")
        return {**effect, "validated": True}

    @server.tool(
        "adjust_rate_limit",
        "Temporarily override one application's request rate within the preapproved range.",
        {
            "application": {"type": "string", "pattern": "^[a-z0-9-]{3,60}$"},
            "requests_per_minute": {"type": "integer", "minimum": 10, "maximum": 120},
            "dry_run": DRY_RUN,
        },
        ["application", "requests_per_minute"],
    )
    async def adjust_rate_limit(arguments: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        if arguments.get("dry_run"):
            return {**arguments, "applied": False}
        return dict(
            await platform(
                "PUT",
                f"{settings.gateway_url}/v1/admin/rate-overrides/{arguments['application']}",
                {"requests_per_minute": arguments["requests_per_minute"]},
            )
        )

    @server.tool(
        "pause_agent",
        "Pause or resume an agent workflow. A paused agent cannot call any tool.",
        {
            "application": {"type": "string", "enum": ["support-agent"]},
            "paused": {"type": "boolean"},
            "reason": TEXT,
            "dry_run": DRY_RUN,
        },
        ["application", "paused", "reason"],
    )
    async def pause_agent(arguments: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        if arguments.get("dry_run"):
            return {**arguments, "applied": False}
        body = {"paused": arguments["paused"], "reason": arguments["reason"]}
        url = f"{settings.mcp_gateway_url}/v1/agents/{arguments['application']}/pause"
        return dict(await platform("PUT", url, body))

    async def change_workload(name: str, statement: str, dry_run: bool) -> dict[str, Any]:
        before = await context.database.fetchrow("SELECT * FROM synthetic.workloads WHERE name = $1", name)
        if before is None:
            raise ToolError("workload is not a designated test workload")
        if dry_run:
            return {"workload": name, "dry_run": True, "simulated": True, "version": before["version"]}
        after = await context.database.fetchrow(f"{statement} WHERE name = $1 RETURNING *", name)
        if not after["healthy"]:
            raise ToolError("workload is still unhealthy after the action; escalate")
        return {
            "workload": name,
            "version": after["version"],
            "restarts": after["restarts"],
            "validated": True,
            "simulated": True,
        }

    @server.tool(
        "restart_workload",
        "Restart a designated test workload (simulated).",
        {"workload": workload, "dry_run": DRY_RUN},
        ["workload"],
    )
    async def restart(arguments: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        # A restart fixes a transient fault but not a bad version, so remediation failure is testable.
        return await change_workload(
            arguments["workload"],
            "UPDATE synthetic.workloads SET restarts = restarts + 1, updated_at = now(),"
            " healthy = (version NOT LIKE '%-bad')",
            bool(arguments.get("dry_run")),
        )

    @server.tool(
        "rollback_deployment",
        "Roll a designated test workload back to its previous approved version (simulated).",
        {"workload": workload, "dry_run": DRY_RUN},
        ["workload"],
    )
    async def rollback(arguments: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        return await change_workload(
            arguments["workload"],
            "UPDATE synthetic.workloads SET version = previous_version, updated_at = now(),"
            " healthy = (previous_version NOT LIKE '%-bad')",
            bool(arguments.get("dry_run")),
        )

    return server
