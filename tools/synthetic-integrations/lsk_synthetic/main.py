"""Synthetic integrations: mock model providers and business/ops MCP tool servers.

Never deploy this with real credentials or data. The production Helm profile
leaves it out.
"""

from __future__ import annotations

import hmac
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header
from lsk_shared.errors import NotFound, Unauthenticated
from lsk_shared.service import Context, Ctx, create_app
from pydantic import BaseModel, ConfigDict

from . import provider
from .business import knowledge, orders, ticketing
from .ops import ops
from .toolkit import ToolEndpoint


async def lifespan(app: FastAPI, context: Context) -> AsyncIterator[None]:
    async with AsyncExitStack() as stack:
        for build in (ticketing, orders, knowledge, ops):
            server = build(context)
            endpoint: Any = ToolEndpoint(server, context.settings)
            await stack.enter_async_context(endpoint.manager.run())
            app.router.add_route(
                f"/mcp/{server.name}", endpoint, methods=["GET", "POST", "DELETE"], include_in_schema=False
            )
        yield


app = create_app("synthetic-integrations", lifespan=lifespan)
app.include_router(provider.router)


async def admin(context: Ctx, authorization: Annotated[str, Header()] = "") -> None:
    expected = f"Bearer {context.settings.synthetic_admin_token.get_secret_value()}"
    if len(expected) < 20 or not hmac.compare_digest(authorization.encode(), expected.encode()):
        raise Unauthenticated("fault injection requires the test administrator token")


@app.put("/admin/faults/{name}", dependencies=[Depends(admin)])
async def set_fault(name: str, fault: provider.Fault) -> dict[str, Any]:
    if name not in ("synthetic-primary", "synthetic-secondary"):
        raise NotFound("unknown synthetic provider")
    provider.FAULTS[name] = fault
    return {"provider": name, **fault.model_dump()}


class WorkloadState(BaseModel):
    model_config = ConfigDict(extra="forbid")
    healthy: bool
    version: str | None = None


@app.put("/admin/workloads/{name}", dependencies=[Depends(admin)])
async def set_workload(name: str, state: WorkloadState, context: Ctx) -> dict[str, Any]:
    record = await context.database.fetchrow(
        "UPDATE synthetic.workloads SET healthy = $2, version = coalesce($3, version) WHERE name = $1 RETURNING *",
        name,
        state.healthy,
        state.version,
    )
    if record is None:
        raise NotFound("unknown workload")
    return dict(record)
