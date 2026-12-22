"""Synthetic ticketing, order-management and knowledge systems (demo data only)."""

from __future__ import annotations

import secrets
from typing import Any

from lsk_shared.auth import Principal
from lsk_shared.db import rows
from lsk_shared.errors import PlatformError
from lsk_shared.retrieval import DocumentStore
from lsk_shared.service import Context

from .toolkit import ToolError, ToolServer

TEXT = {"type": "string", "minLength": 1, "maxLength": 500}
DRY_RUN = {"type": "boolean", "description": "Validate and describe the effect without changing anything."}


def ticketing(context: Context) -> ToolServer:
    server = ToolServer("ticketing")

    @server.tool("search_tickets", "Search support tickets by text.", {"query": TEXT})
    async def search(arguments: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        found = await context.database.fetch(
            "SELECT ticket_id, title, status, body FROM synthetic.tickets WHERE tenant = $1"
            " AND (title || ' ' || body) ILIKE '%' || $2 || '%' ORDER BY created_at DESC LIMIT 10",
            claims["tenant"],
            arguments["query"].replace("%", "").replace("_", " "),
        )
        return {"tickets": rows(found)}

    @server.tool("create_ticket", "Create a support ticket.", {"title": TEXT, "body": TEXT})
    async def create(arguments: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        ticket_id = f"TCK-{secrets.randbelow(900000) + 100000}"
        await context.database.execute(
            "INSERT INTO synthetic.tickets (ticket_id, tenant, title, body, created_by) VALUES ($1,$2,$3,$4,$5)",
            ticket_id,
            claims["tenant"],
            arguments["title"],
            arguments["body"],
            claims["sub"],
        )
        return {"ticket_id": ticket_id, "status": "open"}

    return server


def orders(context: Context) -> ToolServer:
    server = ToolServer("orders")
    order_id = {"type": "string", "pattern": "^ORD-[0-9]{4,8}$"}

    @server.tool("get_order", "Look up an order by its order id, including status and amount.", {"order_id": order_id})
    async def get_order(arguments: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        record = await context.database.fetchrow(
            "SELECT order_id, customer, item, amount_usd::float8, refunded_usd::float8, status FROM synthetic.orders"
            " WHERE tenant = $1 AND order_id = $2",
            claims["tenant"],
            arguments["order_id"],
        )
        if record is None:
            # Identical for "absent" and "belongs to someone else", so existence does not leak.
            raise ToolError("order not found")
        return dict(record)

    @server.tool(
        "issue_refund",
        "Refund part or all of an order. Consequential: requires human approval.",
        {
            "order_id": order_id,
            "amount_usd": {"type": "number", "exclusiveMinimum": 0, "maximum": 1000},
            "reason": TEXT,
            "dry_run": DRY_RUN,
        },
        ["order_id", "amount_usd", "reason"],
    )
    async def refund(arguments: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        async with context.database.acquire() as connection, connection.transaction():
            order = await connection.fetchrow(
                "SELECT amount_usd::float8 AS amount, refunded_usd::float8 AS refunded FROM synthetic.orders"
                " WHERE tenant = $1 AND order_id = $2 FOR UPDATE",
                claims["tenant"],
                arguments["order_id"],
            )
            if order is None:
                raise ToolError("order not found")
            total = round(order["refunded"] + arguments["amount_usd"], 2)
            if total > order["amount"]:
                raise ToolError("refund exceeds the remaining order amount")
            if not arguments.get("dry_run"):
                await connection.execute(
                    "UPDATE synthetic.orders SET refunded_usd = $3::float8::numeric, status = 'refunded'"
                    " WHERE tenant = $1 AND order_id = $2",
                    claims["tenant"],
                    arguments["order_id"],
                    total,
                )
        return {
            "order_id": arguments["order_id"],
            "refunded_total_usd": total,
            "dry_run": bool(arguments.get("dry_run")),
            "simulated": True,
        }

    return server


def knowledge(context: Context) -> ToolServer:
    server = ToolServer("knowledge")
    store = DocumentStore(context.database)

    @server.tool(
        "search_documents",
        "Search approved policy and procedure documents.",
        {"query": TEXT, "collections": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 5}},
    )
    async def search(arguments: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        # The document policy applies here too: a tool must not be a way around retrieval authorization.
        caller = Principal(
            claims["sub"], claims["tenant"], claims["application"], frozenset(claims["roles"]), "service"
        )
        try:
            decision = await context.policy.decide(
                "document", {"subject": caller.as_policy_input(), "collections": arguments["collections"]}
            )
        except PlatformError as exc:
            raise ToolError("document authorization is unavailable") from exc
        if not decision.allow:
            raise ToolError("collection not permitted")
        chunks = await store.search(
            claims["tenant"], arguments["query"], decision.obligations["collections"], "internal", 4
        )
        return {"documents": [{"id": c.document_id, "title": c.title, "text": c.body} for c in chunks]}

    @server.tool(
        "delete_document",
        "Permanently delete a document and its search index entries. Requires human approval.",
        {"document_id": {"type": "string", "pattern": "^[a-z0-9-]{3,60}$"}, "reason": TEXT, "dry_run": DRY_RUN},
        ["document_id", "reason"],
    )
    async def delete(arguments: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        known = {d["document_id"] for d in await store.list_documents(claims["tenant"])}
        if arguments["document_id"] not in known:
            raise ToolError("document not found")
        if arguments.get("dry_run"):
            return {"document_id": arguments["document_id"], "deleted": False, "dry_run": True}
        return {
            "document_id": arguments["document_id"],
            "deleted": await store.delete(claims["tenant"], arguments["document_id"]),
        }

    return server
