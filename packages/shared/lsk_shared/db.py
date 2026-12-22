"""PostgreSQL helpers."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import asyncpg


async def _init(connection: asyncpg.Connection) -> None:
    await connection.set_type_codec("jsonb", encoder=json.dumps, decoder=json.loads, schema="pg_catalog")


async def create_pool(dsn: str) -> asyncpg.Pool:
    return await asyncpg.create_pool(
        dsn,
        min_size=1,
        max_size=10,
        command_timeout=10,
        timeout=5,
        init=_init,
        server_settings={"application_name": "lsk", "statement_timeout": "10000"},
    )


@asynccontextmanager
async def tenant_transaction(pool: asyncpg.Pool, tenant: str) -> AsyncIterator[asyncpg.Connection]:
    """Transaction in which row-level security exposes only ``tenant``'s rows."""
    async with pool.acquire() as connection, connection.transaction():
        await connection.execute("SELECT set_config('lsk.tenant', $1, true)", tenant)
        yield connection


def rows(records: list[asyncpg.Record]) -> list[dict[str, Any]]:
    return [dict(record) for record in records]
