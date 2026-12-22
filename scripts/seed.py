"""Load model routes, runbooks and SYNTHETIC demonstration data. Safe to run repeatedly."""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

import yaml
from lsk_shared.db import create_pool
from lsk_shared.retrieval import DocumentStore

ROOT = Path(__file__).resolve().parent.parent

# route_id, model, version, provider, upstream model, priority, stage, input and output list price per million tokens.
# Synthetic prices are invented so that cost accounting can be exercised.
ROUTES = [
    *(
        (f"{model}.v1.primary", model, "v1", "synthetic-primary", "synth-assist-1", 10, "promoted", 1.0, 4.0)
        for model in ("clinical-assist", "support-assist", "ops-summarizer")
    ),
    *(
        (f"{model}.v1.secondary", model, "v1", "synthetic-secondary", "synth-assist-1", 20, "promoted", 1.2, 4.8)
        for model in ("clinical-assist", "support-assist", "ops-summarizer")
    ),
    ("support-assist.v2.primary", "support-assist", "v2", "synthetic-primary", "synth-assist-2", 10, "candidate", 1.0, 4.0),
    ("support-assist.v2.secondary", "support-assist", "v2", "synthetic-secondary", "synth-assist-2", 20, "candidate", 1.2, 4.8),
    ("support-assist.v3.primary", "support-assist", "v3", "synthetic-primary", "synth-assist-3", 10, "candidate", 0.8, 3.2),
]  # fmt: skip


async def seed(dsn: str, synthetic: bool) -> None:
    pool = await create_pool(dsn)
    try:
        store = DocumentStore(pool)
        for path in sorted((ROOT / "docs/runbooks").glob("runbook-*.md")):
            text = path.read_text()
            title = text.splitlines()[0].lstrip("# ")
            await store.put("platform", "runbooks", path.stem, title, text.partition("\n")[2].strip(), "internal")
        if vertex_model := os.environ.get("LSK_VERTEX_MODEL"):
            await pool.execute(
                "INSERT INTO gateway.model_routes (route_id, model, version, provider, upstream_model, priority, stage,"
                " updated_by) VALUES ('gemini-general.v1.vertex','gemini-general','v1','vertex-ai',$1,10,'promoted','seed')"
                " ON CONFLICT (route_id) DO UPDATE SET upstream_model = $1",
                vertex_model,
            )
        if not synthetic:
            return
        await pool.executemany(
            "INSERT INTO gateway.model_routes (route_id, model, version, provider, upstream_model, priority, stage,"
            " input_usd_per_mtok, output_usd_per_mtok, updated_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'seed')"
            " ON CONFLICT (route_id) DO NOTHING",
            ROUTES,
        )
        data = yaml.safe_load((ROOT / "security/test-fixtures/business.yaml").read_text())
        await pool.executemany(
            "INSERT INTO synthetic.orders (order_id, tenant, customer, item, amount_usd, status)"
            " VALUES ($1,$2,$3,$4,$5,'delivered') ON CONFLICT DO NOTHING",
            [(o["order_id"], o["tenant"], o["customer"], o["item"], o["amount_usd"]) for o in data["orders"]],
        )
        await pool.executemany(
            "INSERT INTO synthetic.tickets (ticket_id, tenant, title, body, created_by)"
            " VALUES ($1,$2,$3,$4,'seed') ON CONFLICT DO NOTHING",
            [(t["ticket_id"], t["tenant"], t["title"], t["body"]) for t in data["tickets"]],
        )
        await pool.executemany(
            "INSERT INTO synthetic.workloads (name, version, previous_version) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING",
            [(w["name"], w["version"], w["previous_version"]) for w in data["workloads"]],
        )
        await pool.executemany(
            "INSERT INTO synthetic.deployments VALUES ($1,$2,$3,$4, now() - make_interval(days => $5), $6, $7)"
            " ON CONFLICT DO NOTHING",
            [
                (
                    d["deployment_id"],
                    d["service"],
                    d["version"],
                    d["status"],
                    d["days_ago"],
                    d["deployed_by"],
                    d["change_summary"],
                )
                for d in data["deployments"]
            ],
        )
        for d in data["documents"]:
            await store.put(d["tenant"], d["collection"], d["id"], d["title"], d["text"], d["classification"], 365)
    finally:
        await pool.close()


if __name__ == "__main__":
    dsn = os.environ.get("LSK_DATABASE_URL", "")
    if not dsn:
        sys.exit("LSK_DATABASE_URL is required")
    asyncio.run(seed(dsn, synthetic="--no-synthetic" not in sys.argv))
    print("seeded")
