"""Apply data-retention periods. Runs daily as a CronJob with the owner role.

Audit events are not touched: they are append-only here, and their retention is
set on the evidence bucket (see docs/security/data-protection.md).
"""

from __future__ import annotations

import asyncio
import os
import sys

import asyncpg

RULES = {
    "expired documents": "DELETE FROM knowledge.documents WHERE expires_at < now()",
    "tool results": "UPDATE mcp.executions SET result = NULL WHERE finished_at < now() - interval '30 days' AND result IS NOT NULL",
    "evaluation answers": "UPDATE evaluation.samples s SET answer = '[expired]' FROM evaluation.runs r WHERE r.run_id = s.run_id"
    " AND r.started_at < now() - interval '180 days' AND answer <> '[expired]'",
    "usage events": "DELETE FROM gateway.usage_events WHERE occurred_at < now() - interval '400 days'",
}


async def apply(dsn: str) -> dict[str, int]:
    connection = await asyncpg.connect(dsn, timeout=10)
    try:
        return {name: int((await connection.execute(statement)).split()[-1]) for name, statement in RULES.items()}
    finally:
        await connection.close()


if __name__ == "__main__":
    dsn = os.environ.get("LSK_ADMIN_DATABASE_URL", "")
    if not dsn:
        sys.exit("LSK_ADMIN_DATABASE_URL is required")
    for name, count in asyncio.run(apply(dsn)).items():
        print(f"{name}: {count}")
