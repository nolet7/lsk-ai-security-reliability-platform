"""Incident persistence: grouping, deduplication, timeline and escalation."""

from __future__ import annotations

from typing import Any
from uuid import UUID

import asyncpg
from lsk_shared import metrics
from lsk_shared.errors import Conflict, NotFound

from . import lifecycle


class IncidentStore:
    def __init__(self, pool: asyncpg.Pool, catalog: dict[str, Any], escalation_seconds: int) -> None:
        self._pool, self._catalog, self._escalation = pool, catalog, escalation_seconds

    async def ingest(self, alert: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
        """Apply one alert. Returns the incident and what happened to it."""
        labels = alert["labels"]
        service = labels.get("service", "unknown")
        entry = self._catalog.get(service, {"owner": "platform-sre", "tier": 3})
        async with self._pool.acquire() as connection, connection.transaction():
            # Serialise per service so simultaneous alerts join one incident.
            await connection.execute("SELECT pg_advisory_xact_lock(hashtextextended('incident:' || $1, 0))", service)
            known = await connection.fetchrow(
                "SELECT a.incident_id, a.status, i.status IN ('resolved', 'closed') AS incident_over"
                " FROM incident.alerts a JOIN incident.incidents i USING (incident_id)"
                " WHERE fingerprint = $1 AND starts_at = $2",
                alert["fingerprint"],
                alert["starts_at"],
            )
            if alert["status"] == "resolved":
                return await self._resolve_alert(connection, alert, known)
            if known and not known["incident_over"]:
                await connection.execute(
                    "UPDATE incident.alerts SET deliveries = deliveries + 1 WHERE fingerprint = $1 AND starts_at = $2",
                    alert["fingerprint"],
                    alert["starts_at"],
                )
                return await self._row(connection, known["incident_id"]), "duplicate"
            level = lifecycle.severity(labels, entry["tier"])
            title = alert["annotations"].get("summary", labels.get("alertname", "alert"))[:200]
            current = await connection.fetchrow(
                "SELECT * FROM incident.incidents WHERE group_key = $1 AND status NOT IN ('resolved', 'closed')",
                service,
            )
            action = "grouped"
            if current is None:
                current = await connection.fetchrow(
                    "INSERT INTO incident.incidents (group_key, title, severity, service, owner_team, next_escalation_at)"
                    " VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6)) RETURNING *",
                    service,
                    title,
                    level,
                    service,
                    entry["owner"],
                    self._escalation,
                )
                await self.add_entry(connection, current["incident_id"], "created", "alertmanager", title)
                metrics.INCIDENTS.labels(service if service in self._catalog else "unknown", level).inc()
                action = "created"
            incident_id = current["incident_id"]
            await connection.execute(
                "INSERT INTO incident.alerts (fingerprint, starts_at, incident_id, name, status, labels, annotations)"
                " VALUES ($1,$2,$3,$4,'firing',$5,$6)"
                # Still firing after its incident was resolved: the problem is not over, so it moves to a new incident.
                " ON CONFLICT (fingerprint, starts_at) DO UPDATE SET incident_id = $3, status = 'firing',"
                " deliveries = incident.alerts.deliveries + 1",
                alert["fingerprint"],
                alert["starts_at"],
                incident_id,
                labels.get("alertname", "unknown"),
                labels,
                alert["annotations"],
            )
            await self.add_entry(
                connection, incident_id, "alert", "alertmanager", f"{labels.get('alertname')} firing: {title}", labels
            )
            merged = lifecycle.more_severe(current["severity"], level)
            if merged != current["severity"]:
                await self.add_entry(
                    connection,
                    incident_id,
                    "severity",
                    "system",
                    f"severity raised from {current['severity']} to {merged}",
                )
            await connection.execute(
                "UPDATE incident.incidents SET alert_count = alert_count + 1, severity = $2,"
                " status = CASE WHEN status = 'mitigated' THEN 'investigating' ELSE status END WHERE incident_id = $1",
                incident_id,
                merged,
            )
            return await self._row(connection, incident_id), action

    async def _resolve_alert(self, connection: Any, alert: dict[str, Any], known: Any) -> tuple[Any, str]:
        if known is None or known["status"] == "resolved":
            return None, "ignored"
        incident_id = known["incident_id"]
        await connection.execute(
            "UPDATE incident.alerts SET status = 'resolved', ended_at = $3 WHERE fingerprint = $1 AND starts_at = $2",
            alert["fingerprint"],
            alert["starts_at"],
            alert["ends_at"],
        )
        await self.add_entry(
            connection, incident_id, "alert", "alertmanager", f"{alert['labels'].get('alertname')} resolved"
        )
        firing = await connection.fetchval(
            "SELECT count(*) FROM incident.alerts WHERE incident_id = $1 AND status = 'firing'", incident_id
        )
        if not firing:
            # Quiet alerts show mitigation, not resolution. A person confirms resolution.
            changed = await connection.fetchval(
                "UPDATE incident.incidents SET status = 'mitigated', mitigated_at = coalesce(mitigated_at, now()),"
                " next_escalation_at = NULL WHERE incident_id = $1"
                " AND status IN ('open', 'acknowledged', 'investigating') RETURNING true",
                incident_id,
            )
            if changed:
                await self.add_entry(
                    connection, incident_id, "status", "system", "all alerts resolved; marked mitigated"
                )
        return await self._row(connection, incident_id), "alert_resolved"

    @staticmethod
    async def _row(connection: Any, incident_id: UUID) -> dict[str, Any]:
        return dict(await connection.fetchrow("SELECT * FROM incident.incidents WHERE incident_id = $1", incident_id))

    @staticmethod
    async def add_entry(
        connection: Any, incident_id: UUID, kind: str, actor: str, message: str, data: dict[str, Any] | None = None
    ) -> None:
        await connection.execute(
            "INSERT INTO incident.timeline (incident_id, kind, actor, message, data) VALUES ($1,$2,$3,$4,$5)",
            incident_id,
            kind,
            actor,
            message[:2000],
            data or {},
        )

    async def get(self, incident_id: UUID) -> dict[str, Any]:
        record = await self._pool.fetchrow("SELECT * FROM incident.incidents WHERE incident_id = $1", incident_id)
        if record is None:
            raise NotFound("incident not found")
        return dict(record)

    async def details(self, incident_id: UUID) -> dict[str, Any]:
        incident = await self.get(incident_id)
        queries = {
            "timeline": "SELECT occurred_at, kind, actor, message, data FROM incident.timeline WHERE incident_id = $1"
            " ORDER BY entry_id",
            "alerts": "SELECT name, status, labels, annotations, starts_at, ended_at, deliveries, received_at"
            " FROM incident.alerts WHERE incident_id = $1 ORDER BY starts_at",
            "investigations": "SELECT investigation_id, status, approval_id, report, created_at, updated_at"
            " FROM incident.investigations WHERE incident_id = $1 ORDER BY created_at DESC",
        }
        for name, query in queries.items():
            incident[name] = [dict(record) for record in await self._pool.fetch(query, incident_id)]
        return incident

    async def transition(self, incident_id: UUID, target: str, actor: str, note: str) -> dict[str, Any]:
        async with self._pool.acquire() as connection, connection.transaction():
            current = await connection.fetchrow(
                "SELECT * FROM incident.incidents WHERE incident_id = $1 FOR UPDATE", incident_id
            )
            if current is None:
                raise NotFound("incident not found")
            if not lifecycle.can_transition(current["status"], target):
                raise Conflict(f"cannot move from {current['status']} to {target}")
            if target == "closed" and current["severity"] in ("sev1", "sev2") and not current["postmortem"]:
                raise Conflict("a sev1 or sev2 incident needs a postmortem before it is closed")
            await connection.execute(
                "UPDATE incident.incidents SET status = $2,"
                " acknowledged_at = CASE WHEN $2 <> 'open' THEN coalesce(acknowledged_at, now()) END,"
                " mitigated_at = CASE WHEN $2 IN ('mitigated', 'resolved') THEN coalesce(mitigated_at, now())"
                "   ELSE mitigated_at END,"
                " resolved_at = CASE WHEN $2 = 'resolved' THEN now() ELSE resolved_at END,"
                " next_escalation_at = NULL WHERE incident_id = $1",
                incident_id,
                target,
            )
            message = f"{current['status']} to {target}" + (f": {note}" if note else "")
            await self.add_entry(connection, incident_id, "status", actor, message)
            return await self._row(connection, incident_id)

    async def due_escalations(self) -> list[dict[str, Any]]:
        """Claim unacknowledged incidents that are overdue. Safe with several replicas."""
        async with self._pool.acquire() as connection, connection.transaction():
            due = await connection.fetch(
                "SELECT incident_id FROM incident.incidents WHERE status = 'open' AND next_escalation_at < now()"
                " AND escalation_level < 3 FOR UPDATE SKIP LOCKED LIMIT 20"
            )
            claimed = []
            for record in due:
                row = await connection.fetchrow(
                    "UPDATE incident.incidents SET escalation_level = escalation_level + 1,"
                    " next_escalation_at = now() + make_interval(secs => $2) WHERE incident_id = $1 RETURNING *",
                    record["incident_id"],
                    self._escalation,
                )
                message = f"not acknowledged; escalated to level {row['escalation_level']}"
                await self.add_entry(connection, row["incident_id"], "escalation", "system", message)
                claimed.append(dict(row))
            return claimed
