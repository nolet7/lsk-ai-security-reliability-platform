"""Apply ordered SQL migrations exactly once, refusing to run if an applied file was edited."""

from __future__ import annotations

import asyncio
import hashlib
import os
import sys
from pathlib import Path

import asyncpg

MIGRATIONS = Path(__file__).resolve().parent.parent / "migrations"
LOCK_ID = 7_315_001


async def migrate(dsn: str) -> list[str]:
    connection = await asyncpg.connect(dsn, timeout=10)
    applied_now: list[str] = []
    try:
        await connection.execute("SELECT pg_advisory_lock($1)", LOCK_ID)
        await connection.execute(
            "CREATE TABLE IF NOT EXISTS public.lsk_migrations "
            "(name text PRIMARY KEY, sha256 text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())"
        )
        applied = {r["name"]: r["sha256"] for r in await connection.fetch("SELECT * FROM public.lsk_migrations")}
        for path in sorted(MIGRATIONS.glob("*.sql")):
            text = path.read_text()
            digest = hashlib.sha256(text.encode()).hexdigest()
            if path.name in applied:
                if applied[path.name] != digest:
                    raise SystemExit(f"{path.name} changed after it was applied; add a new migration instead")
                continue
            async with connection.transaction():
                await connection.execute(text)
                await connection.execute("INSERT INTO public.lsk_migrations VALUES ($1, $2)", path.name, digest)
            applied_now.append(path.name)
        for role, variable in (("lsk_app", "LSK_APP_DB_PASSWORD"), ("lsk_audit", "LSK_AUDIT_DB_PASSWORD")):
            if password := os.environ.get(variable):
                # ALTER ROLE takes no bind parameters, so let Postgres do the quoting.
                quoted = await connection.fetchval("SELECT quote_literal($1::text)", password)
                await connection.execute(f"ALTER ROLE {role} PASSWORD {quoted}")
    finally:
        await connection.close()
    return applied_now


if __name__ == "__main__":
    dsn = os.environ.get("LSK_ADMIN_DATABASE_URL", "")
    if not dsn:
        sys.exit("LSK_ADMIN_DATABASE_URL is required")
    print("applied:", asyncio.run(migrate(dsn)) or "nothing to do")
