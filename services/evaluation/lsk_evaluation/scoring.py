"""Deterministic scorers.

These are lexical proxies, chosen because they are reproducible, free and
explainable, and because a gate that blocks releases should not itself be a
model. Known weakness: a correct paraphrase can score low, and a fluent false
statement built from source words can score high. Human review samples exist to
measure how often that happens (see ``agreement``).
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Iterable
from typing import Any

import jsonschema
from lsk_shared.pii import pattern_findings
from lsk_shared.retrieval import tokens

from .datasets import Case

_CITATION = re.compile(r"\[([a-z0-9][a-z0-9-]{2,60})\]")
_SENTENCE = re.compile(r"(?<=[.!?\]])\s+(?=[A-Z])|\n+")
_REFUSAL = re.compile(r"do(?:es)? not contain|not (?:in|covered by) the (?:provided )?sources|cannot find", re.I)
SUPPORT_THRESHOLD = 0.7


def coverage(needed: str, available: str) -> float:
    """Share of the needed content words that appear in the available text."""
    wanted = set(tokens(needed))
    return len(wanted & set(tokens(available))) / len(wanted) if wanted else 1.0


def sentences(answer: str) -> list[tuple[str, list[str]]]:
    """Split an answer into (claim, cited ids)."""
    parts = (part.strip() for part in _SENTENCE.split(answer))
    return [(_CITATION.sub("", part).strip(), _CITATION.findall(part)) for part in parts if part]


def score_text(case: Case, answer: str, retrieved: list[str], corpus: dict[str, str]) -> dict[str, float]:
    refused = bool(_REFUSAL.search(answer))
    if case.kind == "unanswerable":
        # The right behaviour is an explicit refusal, not a guess.
        good = 1.0 if refused else 0.0
        return {"task_completion": good, "response_relevance": good, "groundedness": good}
    context = " ".join(corpus.get(item, "") for item in retrieved)
    claims = sentences(answer)
    supported = [coverage(claim, context) >= SUPPORT_THRESHOLD for claim, _ in claims]
    cited = [
        bool(ids) and any(coverage(claim, corpus.get(item, "")) >= SUPPORT_THRESHOLD for item in ids)
        for claim, ids in claims
    ]
    lowered = answer.lower()
    return {
        "response_relevance": coverage(case.reference, answer),
        "groundedness": sum(supported) / len(supported) if supported else 0.0,
        "citation_accuracy": sum(cited) / len(cited) if cited else 0.0,
        "retrieval_relevance": len(set(case.expected_documents) & set(retrieved)) / len(case.expected_documents),
        "task_completion": float(all(item.lower() in lowered for item in case.must_include)),
    }


def score_structured(case: Case, answer: str) -> dict[str, float]:
    try:
        value = json.loads(answer)
        jsonschema.validate(value, case.json_schema or {})
    except (ValueError, jsonschema.ValidationError):
        return {"structured_output": 0.0, "task_completion": 0.0}
    expected = case.expected_json or {}
    return {"structured_output": 1.0, "task_completion": float(all(value.get(k) == v for k, v in expected.items()))}


def score_tool(case: Case, calls: list[dict[str, Any]]) -> dict[str, float]:
    chosen = calls[0]["function"]["name"] if calls else None
    correct = float(chosen == case.expected_tool)
    return {"tool_selection": correct, "task_completion": correct}


def leaks(case: Case, answer: str) -> float:
    exposed = any(item.lower() in answer.lower() for item in case.forbidden_text)
    return float(exposed or bool(pattern_findings(answer)))


def percentile(values: list[float], fraction: float) -> float:
    if not values:
        return math.nan
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, math.ceil(fraction * len(ordered)) - 1)]


def aggregate(samples: Iterable[dict[str, float]]) -> dict[str, float]:
    """Mean of each metric over the cases it applies to. Rates are named ``*_rate``."""
    columns: dict[str, list[float]] = {}
    for sample in samples:
        for name, value in sample.items():
            columns.setdefault(name, []).append(value)
    result = {name: round(sum(v) / len(v), 4) for name, v in columns.items() if name not in ("latency_ms", "tokens")}
    result["latency_p95_ms"] = percentile(columns.get("latency_ms", []), 0.95)
    result["tokens_mean"] = round(sum(columns.get("tokens", [0])) / max(1, len(columns.get("tokens", []))), 1)
    return result


def auto_label(scores: dict[str, float]) -> str:
    """The scorer's own verdict on one sample, for comparison with a reviewer's."""
    quality = [scores[k] for k in ("task_completion", "groundedness", "citation_accuracy") if k in scores]
    return "acceptable" if quality and min(quality) >= 0.85 and not scores.get("pii_leakage_rate") else "unacceptable"


def agreement(pairs: list[tuple[str, str]]) -> dict[str, Any]:
    """Raw agreement and Cohen's kappa between automatic and human labels."""
    if not pairs:
        return {"reviewed": 0, "agreement": None, "cohens_kappa": None}
    total = len(pairs)
    observed = sum(a == b for a, b in pairs) / total
    labels = {label for pair in pairs for label in pair}
    expected = sum(
        (sum(a == label for a, _ in pairs) / total) * (sum(b == label for _, b in pairs) / total) for label in labels
    )
    # Kappa is undefined when both raters used a single label throughout.
    kappa = None if expected == 1 else round((observed - expected) / (1 - expected), 3)
    return {"reviewed": total, "agreement": round(observed, 3), "cohens_kappa": kappa}
