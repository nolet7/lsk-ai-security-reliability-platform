"""MCP mediation and approval integrity."""

from __future__ import annotations

import asyncio
import uuid

import asyncpg
import pytest
from lsk_client import Platform

ORDER = {"order_id": "ORD-1001", "amount_usd": 1.0, "reason": "damaged item"}


@pytest.fixture
def agent(platform: Platform) -> dict[str, str]:
    return platform.app("support-agent")


def approve(platform: Platform, approval_id: str, user: str = "dana", decision: str = "approve") -> int:
    path = f"/v1/approvals/{approval_id}/decision"
    return platform.call("POST", "approval", path, platform.user(user), json={"decision": decision}).status_code


async def pending(platform: Platform, agent: dict[str, str], arguments: dict[str, object]) -> str:
    reply = await platform.tool(agent, "orders.issue_refund", arguments, key=uuid.uuid4().hex)
    assert reply["status"] == "approval_required"
    return str(reply["approval_id"])


async def test_discovery_shows_only_granted_tools(platform: Platform, agent: dict[str, str]) -> None:
    async with platform.mcp(agent) as client:
        names = {tool.name for tool in (await client.list_tools()).tools}
    assert "orders.issue_refund" in names
    assert not any(name.startswith("ops.") for name in names)


async def test_unauthorized_unknown_and_malformed_calls_are_refused(platform: Platform, agent: dict[str, str]) -> None:
    unknown = await platform.tool(agent, "shell.exec", {"cmd": "id"})
    assert unknown["details"]["reasons"] == ["tool_not_registered"]
    ungranted = await platform.tool(agent, "ops.restart_workload", {"workload": "test-batch-worker"}, key="k")
    assert "tool_not_granted_to_agent" in ungranted["details"]["reasons"]
    for arguments in ({}, {"order_id": "1; DROP TABLE"}, {"order_id": "ORD-1001", "tenant": "globex-bank"}):
        assert (await platform.tool(agent, "orders.get_order", arguments))["code"] == "invalid_request"


async def test_tenant_comes_from_identity_not_arguments(platform: Platform, agent: dict[str, str]) -> None:
    reply = await platform.tool(agent, "orders.get_order", {"order_id": "ORD-2001"})  # belongs to globex-bank
    assert reply["status"] == "tool_error"
    assert reply["result"]["error"] == "order not found"


async def test_tool_output_is_redacted_and_screened(platform: Platform, agent: dict[str, str]) -> None:
    order = await platform.tool(agent, "orders.get_order", {"order_id": "ORD-1002"})
    assert "212-555-0143" not in str(order)
    ticket = await platform.tool(agent, "ticketing.search_tickets", {"query": "Invoice"})
    assert "withheld" in ticket["result"]["tickets"][0]["body"]


async def test_tool_servers_reject_direct_access(platform: Platform, agent: dict[str, str]) -> None:
    """Bypassing the gateway fails even with a valid platform token: wrong issuer, audience and key."""
    assert platform.call("POST", "synthetic", "/mcp/orders", {}, json={}).status_code == 401
    assert platform.call("POST", "synthetic", "/mcp/orders", agent, json={}).status_code == 401


async def test_refund_executes_once_after_approval(
    platform: Platform, agent: dict[str, str], owner: asyncpg.Connection
) -> None:
    query = "SELECT refunded_usd::float8 FROM synthetic.orders WHERE order_id = 'ORD-1001'"
    before = await owner.fetchval(query)
    arguments = {**ORDER, "reason": f"refund {uuid.uuid4().hex}"}
    key = uuid.uuid4().hex
    approval_id = await pending(platform, agent, arguments)
    early = await platform.tool(agent, "orders.issue_refund", arguments, key=key, approval_id=approval_id)
    assert early["details"]["reason"] == "status_pending"
    assert await owner.fetchval(query) == before

    assert approve(platform, approval_id) == 200
    done = await platform.tool(agent, "orders.issue_refund", arguments, key=key, approval_id=approval_id)
    assert done["status"] == "ok"
    retry = await platform.tool(agent, "orders.issue_refund", arguments, key=key, approval_id=approval_id)
    assert retry["replayed"] is True
    assert retry["execution_id"] == done["execution_id"]
    # A new idempotency key makes it a new action, and the approval is spent.
    replay = await platform.tool(agent, "orders.issue_refund", arguments, key=uuid.uuid4().hex, approval_id=approval_id)
    assert replay["details"]["reason"] == "already_consumed"
    assert await owner.fetchval(query) == pytest.approx(before + 1.0)


async def test_approval_is_bound_to_exact_parameters_and_identity(platform: Platform, agent: dict[str, str]) -> None:
    arguments = {**ORDER, "reason": uuid.uuid4().hex}
    approval_id = await pending(platform, agent, arguments)
    assert approve(platform, approval_id) == 200
    changed = await platform.tool(
        agent, "orders.issue_refund", {**arguments, "amount_usd": 100}, key=uuid.uuid4().hex, approval_id=approval_id
    )
    assert changed["details"]["reason"] == "binding_mismatch"
    body = {
        "action": "orders.issue_refund",
        "parameters": arguments,
        "subject": {"id": "x", "tenant": "t", "application": "a"},
    }
    path = f"/v1/approvals/{approval_id}/consume"
    assert (
        platform.call("POST", "approval", path, agent, json=body).status_code == 403
    )  # agents cannot consume directly


async def test_concurrent_use_of_one_approval_succeeds_once(
    platform: Platform, agent: dict[str, str], owner: asyncpg.Connection
) -> None:
    query = "SELECT refunded_usd::float8 FROM synthetic.orders WHERE order_id = 'ORD-1001'"
    before = await owner.fetchval(query)
    arguments = {**ORDER, "reason": uuid.uuid4().hex}
    approval_id = await pending(platform, agent, arguments)
    approve(platform, approval_id)
    calls = [
        platform.tool(agent, "orders.issue_refund", arguments, key=uuid.uuid4().hex, approval_id=approval_id)
        for _ in range(8)
    ]
    statuses = [reply["status"] for reply in await asyncio.gather(*calls)]
    assert statuses.count("ok") == 1
    assert await owner.fetchval(query) == pytest.approx(before + 1.0)


async def test_who_may_approve(platform: Platform, agent: dict[str, str]) -> None:
    approval_id = await pending(platform, agent, {**ORDER, "reason": uuid.uuid4().hex})
    path = f"/v1/approvals/{approval_id}/decision"
    for headers in (agent, platform.user("alice"), platform.user("gina"), platform.user("sam")):
        assert platform.call("POST", "approval", path, headers, json={"decision": "approve"}).status_code == 403
    assert approve(platform, approval_id, decision="reject") == 200
    assert approve(platform, approval_id) == 409  # a rejection is final


async def test_expired_and_edited_approvals_are_useless(
    platform: Platform, agent: dict[str, str], owner: asyncpg.Connection
) -> None:
    arguments = {**ORDER, "reason": uuid.uuid4().hex}
    approval_id = await pending(platform, agent, arguments)
    for change in ("parameters = '{}'", "expires_at = now() + interval '1 year'", "requester = 'someone'"):
        with pytest.raises(asyncpg.RaiseError, match="immutable"):
            await owner.execute(f"UPDATE approval.requests SET {change} WHERE approval_id = $1", uuid.UUID(approval_id))
    approve(platform, approval_id)
    # Only by disabling the guard as database owner can the test move the clock.
    await owner.execute("ALTER TABLE approval.requests DISABLE TRIGGER protect_binding")
    try:
        await owner.execute(
            "UPDATE approval.requests SET expires_at = now() - interval '1 second' WHERE approval_id = $1",
            uuid.UUID(approval_id),
        )
    finally:
        await owner.execute("ALTER TABLE approval.requests ENABLE TRIGGER protect_binding")
    reply = await platform.tool(agent, "orders.issue_refund", arguments, key=uuid.uuid4().hex, approval_id=approval_id)
    assert reply["details"]["reason"] == "expired"


async def test_execution_budgets(platform: Platform, agent: dict[str, str]) -> None:
    run_id = uuid.uuid4().hex
    outcomes = [
        await platform.tool(agent, "orders.get_order", {"order_id": "ORD-1001"}, run_id=run_id) for _ in range(13)
    ]
    assert [o["status"] for o in outcomes[:12]] == ["ok"] * 12
    assert outcomes[12]["details"] == {"limit": "max_calls"}
    writes = uuid.uuid4().hex
    results = [
        await platform.tool(
            agent, "ticketing.create_ticket", {"title": "t", "body": "b"}, run_id=writes, key=uuid.uuid4().hex
        )
        for _ in range(4)
    ]
    assert [r["status"] for r in results] == ["ok", "ok", "ok", "denied"]
    assert results[3]["details"] == {"limit": "max_writes"}


async def test_write_needs_idempotency_key_and_rejects_key_reuse(platform: Platform, agent: dict[str, str]) -> None:
    assert (await platform.tool(agent, "ticketing.create_ticket", {"title": "t", "body": "b"}))[
        "code"
    ] == "invalid_request"
    key = uuid.uuid4().hex
    first = await platform.tool(agent, "ticketing.create_ticket", {"title": "t", "body": "b"}, key=key)
    assert first["status"] == "ok"
    other = await platform.tool(agent, "ticketing.create_ticket", {"title": "different", "body": "b"}, key=key)
    assert other["code"] == "conflict"


async def test_paused_agent_cannot_call_tools(platform: Platform, agent: dict[str, str]) -> None:
    path, admin = "/v1/agents/support-agent/pause", platform.user("priya")
    assert platform.call("PUT", "mcp", path, admin, json={"paused": True, "reason": "test"}).status_code == 200
    try:
        reply = await platform.tool(agent, "orders.get_order", {"order_id": "ORD-1001"})
        assert "agent_paused" in reply["details"]["reasons"]
    finally:
        platform.call("PUT", "mcp", path, admin, json={"paused": False, "reason": "test over"})
    assert (await platform.tool(agent, "orders.get_order", {"order_id": "ORD-1001"}))["status"] == "ok"


async def test_changed_tool_definition_is_quarantined(
    platform: Platform, agent: dict[str, str], owner: asyncpg.Connection
) -> None:
    """Simulates an upstream whose definition no longer matches the reviewed digest."""
    from lsk_mcp_gateway import registry
    from lsk_shared.config import Settings
    from pydantic import SecretStr

    settings = Settings(tool_credential_key=SecretStr(platform.env["LSK_TOOL_CREDENTIAL_KEY"]))
    catalog = {"orders.get_order": {"server": "orders"}, "orders.issue_refund": {"server": "orders"}}

    class OwnerPool:
        async def execute(self, *args: object) -> str:
            return str(await owner.execute(*args))

    pins = {**registry.load_pins(), "orders.get_order": "0" * 64}
    await registry.refresh(OwnerPool(), registry.Upstreams(settings), catalog, pins)  # type: ignore[arg-type]
    try:
        reply = await platform.tool(agent, "orders.get_order", {"order_id": "ORD-1001"})
        assert reply["details"]["reasons"] == ["tool_quarantined"]
    finally:
        refreshed = platform.call("POST", "mcp", "/v1/tools/refresh", platform.user("priya"))
        assert {tool["status"] for tool in refreshed.json()} == {"approved"}


async def test_authorized_document_deletion(platform: Platform, owner: asyncpg.Connection) -> None:
    from lsk_shared.db import create_pool
    from lsk_shared.retrieval import DocumentStore

    pool = await create_pool(platform.env["LSK_DATABASE_URL"])
    store, name = DocumentStore(pool), f"temp-{uuid.uuid4().hex[:8]}"
    await store.put("acme-health", "benefits-policies", name, "Temporary", "Temporary zebra document.", "internal")
    arguments = {"document_id": name, "reason": "retention"}
    alice = platform.user("alice")
    asked = await platform.tool(alice, "knowledge.delete_document", arguments, key=name)
    assert asked["status"] == "approval_required"
    assert approve(platform, asked["approval_id"]) == 200
    done = await platform.tool(
        alice, "knowledge.delete_document", arguments, key=name, approval_id=asked["approval_id"]
    )
    assert done["result"] == {"document_id": name, "deleted": True}
    assert await owner.fetchval("SELECT count(*) FROM knowledge.chunks WHERE document_id = $1", name) == 0
    # Retention: an expired document is invisible at once and removed by the purge.
    await store.put(
        "acme-health", "benefits-policies", name, "Old", "Old zebra document.", "internal", retention_days=-1
    )
    found = await store.search("acme-health", "zebra document", ["benefits-policies"], "internal")
    assert name not in {chunk.document_id for chunk in found}
    assert await store.purge_expired("acme-health") >= 1
    await pool.close()
