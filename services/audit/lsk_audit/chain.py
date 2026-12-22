"""Hash chain and signed checkpoints for the append-only audit log.

What this provides: any edit, reordering or removal inside the log breaks the
chain, and removal of the newest events is caught by the last signed checkpoint.
What it does not provide: protection from someone holding *both* database owner
rights and the signing key. Exports to a locked bucket cover that case.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
from typing import Any

import asyncpg
from lsk_shared.audit import SPOOL_KEY, AuditEvent
from redis.asyncio import Redis
from redis.exceptions import RedisError

logger = logging.getLogger(__name__)
GENESIS = "0" * 64
_LOCK = 7_315_002
CHECKPOINT_EVERY = 50


def event_hash(prev_hash: str, seq: int, reported_by: str, event: AuditEvent) -> str:
    canonical = json.dumps(
        {"seq": seq, "reported_by": reported_by, "event": event.model_dump(mode="json")},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(f"{prev_hash}\n{canonical}".encode()).hexdigest()


class AuditLog:
    def __init__(self, pool: asyncpg.Pool, signing_key: str) -> None:
        if len(signing_key) < 32:
            raise ValueError("audit signing key must be at least 32 characters")
        self._pool, self._key = pool, signing_key.encode()

    def sign(self, seq: int, digest: str) -> str:
        return hmac.new(self._key, f"{seq}:{digest}".encode(), hashlib.sha256).hexdigest()

    async def append(self, event: AuditEvent, reported_by: str) -> int:
        """Append once per event_id. Writers are serialised so the chain never forks."""
        async with self._pool.acquire() as connection, connection.transaction():
            await connection.execute("SELECT pg_advisory_xact_lock($1)", _LOCK)
            existing = await connection.fetchval("SELECT seq FROM audit.events WHERE event_id = $1", event.event_id)
            if existing:
                return int(existing)
            tail = await connection.fetchrow("SELECT seq, event_hash FROM audit.events ORDER BY seq DESC LIMIT 1")
            seq, prev = (tail["seq"] + 1, tail["event_hash"]) if tail else (1, GENESIS)
            digest = event_hash(prev, seq, reported_by, event)
            await connection.execute(
                "INSERT INTO audit.events (seq, event_id, occurred_at, category, action, resource, decision, severity,"
                " actor, application, tenant, correlation_id, trace_id, reported_by, detail, prev_hash, event_hash)"
                " VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)",
                seq,
                event.event_id,
                event.occurred_at,
                event.category,
                event.action,
                event.resource,
                event.decision,
                event.severity,
                event.actor,
                event.application,
                event.tenant,
                event.correlation_id,
                event.trace_id,
                reported_by,
                event.detail,
                prev,
                digest,
            )
            if seq % CHECKPOINT_EVERY == 0:
                await self._checkpoint(connection, seq, digest)
        return seq

    async def _checkpoint(self, connection: Any, seq: int, digest: str) -> None:
        await connection.execute(
            "INSERT INTO audit.checkpoints (seq, event_hash, signature) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
            seq,
            digest,
            self.sign(seq, digest),
        )

    async def checkpoint_now(self) -> dict[str, Any]:
        async with self._pool.acquire() as connection, connection.transaction():
            await connection.execute("SELECT pg_advisory_xact_lock($1)", _LOCK)
            tail = await connection.fetchrow("SELECT seq, event_hash FROM audit.events ORDER BY seq DESC LIMIT 1")
            if tail is None:
                return {"seq": 0, "event_hash": GENESIS, "signature": self.sign(0, GENESIS)}
            await self._checkpoint(connection, tail["seq"], tail["event_hash"])
            return {**dict(tail), "signature": self.sign(tail["seq"], tail["event_hash"])}

    async def verify(self) -> dict[str, Any]:
        """Recompute every hash from genesis and check every checkpoint signature."""
        expected_seq, prev = 1, GENESIS
        seen: dict[int, str] = {}
        async with self._pool.acquire() as connection:
            checkpoints = await connection.fetch("SELECT * FROM audit.checkpoints ORDER BY seq")
            wanted = {record["seq"] for record in checkpoints}
            async with connection.transaction(readonly=True):
                async for row in connection.cursor("SELECT * FROM audit.events ORDER BY seq", prefetch=500):
                    event = AuditEvent(**{name: row[name] for name in AuditEvent.model_fields})
                    digest = event_hash(prev, row["seq"], row["reported_by"], event)
                    if row["seq"] != expected_seq or row["prev_hash"] != prev or row["event_hash"] != digest:
                        return {"valid": False, "failed_at_seq": expected_seq, "problem": "hash chain broken"}
                    if row["seq"] in wanted:
                        seen[row["seq"]] = digest
                    expected_seq, prev = expected_seq + 1, digest
        for record in checkpoints:
            genuine = hmac.compare_digest(record["signature"], self.sign(record["seq"], record["event_hash"]))
            if not genuine or seen.get(record["seq"]) != record["event_hash"]:
                return {"valid": False, "failed_at_seq": record["seq"], "problem": "checkpoint does not match log"}
        return {"valid": True, "events": expected_seq - 1, "checkpoints": len(checkpoints), "head": prev}


async def drain_spool(redis: Redis, log: AuditLog) -> None:
    """Move events spooled during an audit outage into the log, oldest first, at least once."""
    while True:
        try:
            body = await redis.lindex(SPOOL_KEY, 0)
            if body is None:
                await asyncio.sleep(1)
                continue
            try:
                event = AuditEvent.model_validate_json(body)
            except ValueError:
                logger.error("discarding malformed spooled audit event")
            else:
                await log.append(event, "spool")
            await redis.lpop(SPOOL_KEY)  # only after the append committed; event_id makes a repeat harmless
        except (RedisError, OSError, asyncpg.PostgresError, asyncpg.InterfaceError) as exc:
            logger.warning("audit spool drain paused", extra={"cause": type(exc).__name__})
            await asyncio.sleep(2)
