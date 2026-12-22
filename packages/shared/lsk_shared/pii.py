"""PII and secret detection with redaction.

Two engines implement one interface. ``PresidioEngine`` adds NER (person names)
to the pattern recognisers and is used on model and tool traffic.
``PatternEngine`` is dependency-free and fast enough for every log line.

Automated detection has false negatives. Detection is one layer; access
control, provider boundary policy and data minimisation do not depend on it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Protocol


@dataclass(frozen=True)
class Finding:
    entity: str
    start: int
    end: int
    score: float


PATTERNS: dict[str, re.Pattern[str]] = {
    "EMAIL_ADDRESS": re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}\b"),
    "US_SSN": re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    "PHONE_NUMBER": re.compile(r"(?<![\w-])(?:\+1[ .-]?)?\(?[2-9]\d{2}\)?[ .-]\d{3}[ .-]\d{4}(?![\w-])"),
    "CREDIT_CARD": re.compile(r"\b(?:\d[ -]?){13,16}\b"),
    "ACCOUNT_NUMBER": re.compile(r"\bACCT-\d{6,12}\b", re.IGNORECASE),
    "MEDICAL_RECORD": re.compile(r"\bMRN[-: ]?\d{6,10}\b", re.IGNORECASE),
    "DATE_OF_BIRTH": re.compile(r"\b(?:DOB|date of birth)[: ]+\d{4}-\d{2}-\d{2}\b", re.IGNORECASE),
    "STREET_ADDRESS": re.compile(
        r"\b\d{1,5} [A-Z][a-z]+(?: [A-Z][a-z]+)? (?:Street|St|Avenue|Ave|Road|Rd|Lane|Ln|Drive|Dr)\b"
    ),
    # Credentials. Classified above PII: these are blocked, not just redacted.
    "SECRET": re.compile(
        r"(?:\bsk-[A-Za-z0-9_-]{16,}|\bAKIA[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_-]{35}\b|\bgh[pousr]_[A-Za-z0-9]{20,}"
        r"|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
        r"|-----BEGIN [A-Z ]*PRIVATE KEY-----|(?i:\bpassword\s*[=:]\s*)\S{6,}|(?i:\bbearer\s+)[A-Za-z0-9._-]{20,})"
    ),
}


def _luhn_valid(text: str) -> bool:
    digits = [int(char) for char in text if char.isdigit()]
    if not 13 <= len(digits) <= 16:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        doubled = digit * 2 if index % 2 else digit
        total += doubled - 9 if doubled > 9 else doubled
    return total % 10 == 0


def _merge(findings: list[Finding]) -> list[Finding]:
    """Drop findings that overlap a stronger or longer one so spans can be replaced safely."""
    kept: list[Finding] = []
    for finding in sorted(findings, key=lambda f: (-f.score, -(f.end - f.start), f.start)):
        if all(finding.end <= other.start or finding.start >= other.end for other in kept):
            kept.append(finding)
    return sorted(kept, key=lambda f: f.start)


def pattern_findings(text: str) -> list[Finding]:
    found = []
    for entity, pattern in PATTERNS.items():
        for match in pattern.finditer(text):
            if entity == "CREDIT_CARD" and not _luhn_valid(match.group()):
                continue
            found.append(Finding(entity, match.start(), match.end(), 0.95))
    return _merge(found)


class PiiEngine(Protocol):
    def analyze(self, text: str) -> list[Finding]: ...


class PatternEngine:
    def analyze(self, text: str) -> list[Finding]:
        return pattern_findings(text)


class PresidioEngine:
    """Microsoft Presidio with a local spaCy model; nothing leaves the process."""

    # Words the small English model mislabels as people in this domain.
    _NOT_NAMES = re.compile(
        r"^(?:acct|mrn|dob|ssn|copay|prior|claim|refund|order|ticket|policy|formulary|step|wire|teller)\b",
        re.I,
    )

    def __init__(self) -> None:
        from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
        from presidio_analyzer.nlp_engine import NlpEngineProvider
        from presidio_analyzer.predefined_recognizers import SpacyRecognizer

        provider = NlpEngineProvider(
            nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
            }
        )
        registry = RecognizerRegistry(recognizers=[SpacyRecognizer(supported_entities=["PERSON"])])
        self._analyzer = AnalyzerEngine(
            nlp_engine=provider.create_engine(), registry=registry, supported_languages=["en"]
        )

    def analyze(self, text: str) -> list[Finding]:
        names = [
            Finding("PERSON", item.start, item.end, min(item.score, 0.85))
            for item in self._analyzer.analyze(text=text, entities=["PERSON"], language="en", score_threshold=0.5)
            # A single lower-case or acronym token is far more often jargon than a name.
            if " " in text[item.start : item.end].strip() and not self._NOT_NAMES.match(text[item.start : item.end])
        ]
        return _merge([*pattern_findings(text), *names])


@lru_cache(maxsize=2)
def get_engine(name: str) -> PiiEngine:
    return PresidioEngine() if name == "presidio" else PatternEngine()


def redact(text: str, findings: list[Finding]) -> str:
    pieces, cursor = [], 0
    for finding in findings:
        pieces += [text[cursor : finding.start], f"[{finding.entity}]"]
        cursor = finding.end
    return "".join([*pieces, text[cursor:]])


def scrub(value: Any, engine: PiiEngine | None = None) -> Any:
    """Recursively redact strings in a JSON-like structure (used for logs and audit detail)."""
    if isinstance(value, str):
        findings = engine.analyze(value) if engine else pattern_findings(value)
        return redact(value, findings) if findings else value
    if isinstance(value, dict):
        return {str(key): scrub(item, engine) for key, item in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [scrub(item, engine) for item in value]
    return value


CLASSIFICATION_ORDER = ("public", "internal", "confidential", "restricted")


def classify(declared: str, findings: list[Finding]) -> str:
    """Raise (never lower) the declared classification based on what was detected."""
    entities = {finding.entity for finding in findings}
    detected = "public"
    if entities:
        detected = "confidential"
    if entities & {"US_SSN", "MEDICAL_RECORD", "CREDIT_CARD", "SECRET"}:
        detected = "restricted"
    return max(declared, detected, key=CLASSIFICATION_ORDER.index)
