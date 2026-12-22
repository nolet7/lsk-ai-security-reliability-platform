"""Measure latency on the local stack with mock providers. Results describe this machine, not production."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform as host
import statistics
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from lsk_client import Platform
from lsk_shared.db import create_pool
from lsk_shared.retrieval import DocumentStore

QUESTIONS = ("specialist visit copay", "prior authorization decision time", "preventive screenings in network")


def summary(samples: list[float]) -> dict[str, float]:
    ordered = sorted(samples)
    at = lambda fraction: round(ordered[min(len(ordered) - 1, int(fraction * len(ordered)))] * 1000, 1)  # noqa: E731
    return {"samples": len(ordered), "p50_ms": at(0.5), "p95_ms": at(0.95), "p99_ms": at(0.99),
            "mean_ms": round(statistics.fmean(ordered) * 1000, 1)}  # fmt: skip


async def retrieval(platform: Platform, documents: int, queries: int) -> dict[str, Any]:
    """Exact vector search over a synthetic tenant with ``documents`` chunks."""
    pool = await create_pool(platform.env["LSK_DATABASE_URL"])
    store, tenant = DocumentStore(pool), f"bench-{uuid.uuid4().hex[:8]}"
    words = [
        "claim",
        "policy",
        "wire",
        "copay",
        "audit",
        "refund",
        "ledger",
        "patient",
        "formulary",
        "transfer",
        "dispute",
        "network",
        "deductible",
    ]
    limit = asyncio.Semaphore(8)

    async def put(number: int) -> None:
        async with limit:
            text = " ".join(words[(number * step) % len(words)] for step in range(1, 40)) + f" record {number}"
            await store.put(tenant, "bench", f"doc-{number}", f"Synthetic {number}", text, "internal")

    await asyncio.gather(*(put(number) for number in range(documents)))
    samples = []
    for number in range(queries):
        started = time.perf_counter()
        await store.search(tenant, f"{words[number % len(words)]} record {number}", ["bench"], "internal")
        samples.append(time.perf_counter() - started)
    async with pool.acquire() as connection, connection.transaction():
        await connection.execute("SELECT set_config('lsk.tenant', $1, true)", tenant)
        await connection.execute("DELETE FROM knowledge.documents WHERE tenant = $1", tenant)
    await pool.close()
    return {"chunks_in_tenant": documents, **summary(samples)}


async def gateway(platform: Platform, requests: int, concurrency: int, retrieve: bool) -> dict[str, Any]:
    headers = platform.app("evaluation-service")  # the application with the highest rate limit
    lsk = {"retrieval": {"collections": ["benefits-policies"]}} if retrieve else {}
    codes: list[int] = []
    samples: list[float] = []
    limit = asyncio.Semaphore(concurrency)
    async with httpx.AsyncClient(timeout=30, trust_env=False) as client:

        async def one(number: int) -> None:
            async with limit:
                content = QUESTIONS[number % len(QUESTIONS)]
                body = {"model": "support-assist@v1", "messages": [{"role": "user", "content": content}], "lsk": lsk}
                started = time.perf_counter()
                response = await client.post(
                    f"{platform.url('gateway')}/v1/chat/completions", json=body, headers=headers
                )
                samples.append(time.perf_counter() - started)
                codes.append(response.status_code)

        started = time.perf_counter()
        await asyncio.gather(*(one(number) for number in range(requests)))
        elapsed = time.perf_counter() - started
    return {"concurrency": concurrency, "with_retrieval": retrieve, **summary(samples),
            "requests_per_second": round(requests / elapsed, 1), "not_ok": sum(code != 200 for code in codes)}  # fmt: skip


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path)
    arguments = parser.parse_args()
    platform = Platform()
    report = {
        "generated_at": datetime.now(UTC).isoformat(),
        "machine": f"{os.cpu_count()} CPU {host.machine()}, whole stack and load generator on one host",
        "note": "Mock providers answer immediately, so gateway figures are platform overhead, not model latency.",
        "retrieval": [await retrieval(platform, size, 200) for size in (500, 5000)],
        "gateway": [
            await gateway(platform, 120, 1, False),
            await gateway(platform, 120, 1, True),
            await gateway(platform, 200, 8, True),
        ],
    }
    text = json.dumps(report, indent=2)
    print(text)
    if arguments.report:
        arguments.report.write_text(text + "\n")


if __name__ == "__main__":
    asyncio.run(main())
