"""Tenant-isolated document storage and vector retrieval (pgvector).

The default embedder is feature hashing over stemmed tokens. It is a real, local,
deterministic vectoriser, but it is *lexical*: it does not understand synonyms.
It keeps development free of paid APIs. ``Embedder`` is the seam for a semantic
model; replacing it requires re-embedding, because vectors are not comparable.
"""

from __future__ import annotations

import hashlib
import itertools
import math
import re
from dataclasses import dataclass
from typing import Any, Protocol

import asyncpg

from . import metrics
from .db import tenant_transaction
from .errors import DependencyUnavailable
from .pii import CLASSIFICATION_ORDER
from .telemetry import Stopwatch, tracer

DIMENSIONS = 384
_TOKEN = re.compile(r"[a-z0-9]+")
STOPWORDS = frozenset(
    [
        "a",
        "an",
        "the",
        "is",
        "are",
        "was",
        "were",
        "be",
        "been",
        "of",
        "to",
        "in",
        "on",
        "for",
        "and",
        "or",
        "with",
        "by",
        "at",
        "from",
        "as",
        "it",
        "its",
        "this",
        "that",
        "these",
        "those",
        "what",
        "which",
        "who",
        "how",
        "when",
        "where",
        "why",
        "do",
        "does",
        "did",
        "can",
        "could",
        "should",
        "would",
        "will",
        "may",
        "must",
        "i",
        "you",
        "we",
        "they",
        "my",
        "your",
        "our",
        "their",
        "me",
        "us",
        "if",
        "not",
        "no",
        "any",
        "all",
        "per",
        "than",
        "then",
        "there",
        "have",
        "has",
        "had",
        "about",
        "into",
    ]
)


def tokens(text: str) -> list[str]:
    """Lower-case content words with light suffix stripping."""
    result = []
    for word in _TOKEN.findall(text.lower()):
        if word in STOPWORDS:
            continue
        for suffix in ("ing", "ies", "ed", "es", "s"):
            if word.endswith(suffix) and len(word) - len(suffix) >= 3:
                word = word[: -len(suffix)] + ("y" if suffix == "ies" else "")
                break
        result.append(word)
    return result


class Embedder(Protocol):
    def embed(self, text: str) -> list[float]: ...


class HashingEmbedder:
    def embed(self, text: str) -> list[float]:
        vector = [0.0] * DIMENSIONS
        words = tokens(text)
        for feature in [*words, *(f"{a}_{b}" for a, b in itertools.pairwise(words))]:
            digest = hashlib.blake2b(feature.encode(), digest_size=8).digest()
            sign = 1.0 if digest[0] & 1 else -1.0
            vector[int.from_bytes(digest[1:5], "big") % DIMENSIONS] += sign * (0.5 if "_" in feature else 1.0)
        norm = math.sqrt(sum(value * value for value in vector)) or 1.0
        return [value / norm for value in vector]


def _literal(vector: list[float]) -> str:
    return "[" + ",".join(f"{value:.6f}" for value in vector) + "]"


@dataclass(frozen=True)
class Chunk:
    document_id: str
    title: str
    collection: str
    classification: str
    body: str
    score: float
    tenant: str


def split(text: str, limit: int = 700) -> list[str]:
    """Pack paragraphs into chunks so a citation points at a readable passage."""
    chunks: list[str] = []
    for paragraph in (part.strip() for part in re.split(r"\n\s*\n", text) if part.strip()):
        if chunks and len(chunks[-1]) + len(paragraph) < limit:
            chunks[-1] += "\n" + paragraph
        else:
            chunks.append(paragraph)
    return chunks


class DocumentStore:
    def __init__(self, pool: asyncpg.Pool, embedder: Embedder | None = None) -> None:
        self._pool = pool
        self._embedder = embedder or HashingEmbedder()

    async def put(
        self,
        tenant: str,
        collection: str,
        document_id: str,
        title: str,
        body: str,
        classification: str,
        retention_days: int | None = None,
    ) -> None:
        digest = hashlib.sha256(body.encode()).hexdigest()
        async with tenant_transaction(self._pool, tenant) as connection:
            await connection.execute(
                "DELETE FROM knowledge.documents WHERE tenant = $1 AND document_id = $2", tenant, document_id
            )
            await connection.execute(
                "INSERT INTO knowledge.documents (document_id, tenant, collection, title, classification, content_sha256,"
                " expires_at) VALUES ($1,$2,$3,$4,$5,$6, now() + make_interval(days => $7))",
                document_id,
                tenant,
                collection,
                title,
                classification,
                digest,
                retention_days,
            )
            await connection.executemany(
                "INSERT INTO knowledge.chunks VALUES ($1,$2,$3,$4,$5,$6::vector)",
                [
                    (tenant, document_id, number, collection, part, _literal(self._embedder.embed(f"{title} {part}")))
                    for number, part in enumerate(split(body))
                ],
            )

    async def delete(self, tenant: str, document_id: str) -> bool:
        async with tenant_transaction(self._pool, tenant) as connection:
            status = await connection.execute(
                "DELETE FROM knowledge.documents WHERE tenant = $1 AND document_id = $2", tenant, document_id
            )
        return bool(status.endswith("1"))

    async def purge_expired(self, tenant: str) -> int:
        async with tenant_transaction(self._pool, tenant) as connection:
            status = await connection.execute(
                "DELETE FROM knowledge.documents WHERE tenant = $1 AND expires_at < now()", tenant
            )
        return int(status.split()[-1])

    async def search(
        self,
        tenant: str,
        query: str,
        collections: list[str],
        max_classification: str,
        top_k: int = 4,
        min_score: float = 0.12,
    ) -> list[Chunk]:
        """Search only policy-approved collections, inside a transaction bound to the tenant."""
        levels = list(CLASSIFICATION_ORDER[: CLASSIFICATION_ORDER.index(max_classification) + 1])
        watch = Stopwatch()
        with tracer.start_as_current_span("rag.retrieve") as span:
            span.set_attribute("lsk.top_k", top_k)
            try:
                async with tenant_transaction(self._pool, tenant) as connection:
                    # Right after a bulk load the planner has no statistics, expects one row and picks a nested loop
                    # that compares every chunk with every document (measured: 3.6 s against 10 ms at 3,000 chunks).
                    await connection.execute("SET LOCAL enable_nestloop = off")
                    records = await connection.fetch(
                        "SELECT c.document_id, d.title, c.collection, d.classification, c.body, c.tenant,"
                        " 1 - (c.embedding <=> $1::vector) AS score"
                        " FROM knowledge.chunks c JOIN knowledge.documents d USING (tenant, document_id)"
                        " WHERE c.tenant = $2 AND c.collection = ANY($3) AND d.classification = ANY($4)"
                        " AND (d.expires_at IS NULL OR d.expires_at > now())"
                        " ORDER BY c.embedding <=> $1::vector LIMIT $5",
                        _literal(self._embedder.embed(query)),
                        tenant,
                        collections,
                        levels,
                        top_k,
                        timeout=2.0,
                    )
            except (asyncpg.PostgresError, asyncpg.InterfaceError, OSError, TimeoutError) as exc:
                metrics.RETRIEVAL.labels("error").inc()
                raise DependencyUnavailable("document retrieval is unavailable") from exc
            chunks = [Chunk(**{**dict(r), "score": float(r["score"])}) for r in records if r["score"] >= min_score]
            span.set_attribute("lsk.chunks", len(chunks))
        metrics.RETRIEVAL.labels("success" if chunks else "empty").inc()
        metrics.RETRIEVAL_SECONDS.observe(watch.seconds)
        return chunks

    async def list_documents(self, tenant: str) -> list[dict[str, Any]]:
        async with tenant_transaction(self._pool, tenant) as connection:
            records = await connection.fetch(
                "SELECT document_id, collection, title, classification, created_at, expires_at"
                " FROM knowledge.documents ORDER BY document_id"
            )
        return [dict(record) for record in records]
