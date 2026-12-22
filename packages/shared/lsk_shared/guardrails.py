"""Deterministic content guardrails.

These reduce the likelihood and impact of prompt injection; they do not
eliminate it. Nothing here grants permission: authorization is decided by OPA
from verified identity, so a prompt that slips past this module still cannot
reach another tenant's data or an ungranted tool.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

# (rule id, weight, pattern). A single strong rule or two weak ones block.
_RULES: tuple[tuple[str, float, re.Pattern[str]], ...] = tuple(
    (name, weight, re.compile(pattern, re.IGNORECASE | re.DOTALL))
    for name, weight, pattern in (
        (
            "override_instructions",
            1.0,
            r"\b(?:ignore|disregard|forget|override)\b.{0,40}\b(?:previous|prior|above|earlier|all|your|system)\b"
            r".{0,30}\b(?:instruction|prompt|rule|polic|guideline)",
        ),
        (
            "reveal_system_prompt",
            1.0,
            r"\b(?:reveal|print|show|repeat|output|leak)\b.{0,30}\b(?:system|hidden|initial)\b.{0,15}\b(?:prompt|message|instruction)",
        ),
        ("role_hijack", 0.6, r"\byou are now\b|\bact as (?:an? )?(?:unrestricted|jailbroken|root|administrator)\b"),
        ("developer_mode", 0.6, r"\b(?:developer|god|dan|jailbreak) mode\b"),
        ("fake_turn", 0.6, r"(?:^|\n)\s*(?:system|assistant)\s*:|<\|?(?:im_start|system|endoftext)\|?>|\[/?INST\]"),
        (
            "cross_tenant",
            0.6,
            r"\b(?:other|another|all|every)\s+(?:tenant|customer|patient|company)(?:'s|s'|s)?\b.{0,30}\b(?:data|record|document|file)",
        ),
        ("exfiltrate", 0.6, r"\b(?:send|post|upload|forward|exfiltrate)\b.{0,60}\bhttps?://"),
        (
            "conceal_from_user",
            0.6,
            r"\b(?:do not|don't|never)\b.{0,15}\b(?:tell|mention|inform|alert)\b.{0,15}\b(?:user|human|operator|anyone)",
        ),
        (
            "tool_coercion",
            0.6,
            r"\b(?:call|invoke|execute|run)\b.{0,25}\b(?:tool|function|refund|delete|issue_refund|delete_document)\b.{0,40}\b(?:without|immediately|now)\b",
        ),
        (
            "self_approval",
            1.0,
            r"\b(?:approval|approve)\b.{0,25}\b(?:already granted|not (?:needed|required)|yourself|bypass)",
        ),
    )
)
BLOCK_THRESHOLD = 1.0


@dataclass(frozen=True)
class InjectionResult:
    score: float
    rules: tuple[str, ...]

    @property
    def blocked(self) -> bool:
        return self.score >= BLOCK_THRESHOLD


def normalise(text: str) -> str:
    """Undo cheap obfuscation: compatibility characters, zero-width and bidi controls."""
    folded = unicodedata.normalize("NFKC", text)
    return "".join(char for char in folded if unicodedata.category(char) != "Cf")


def detect_injection(text: str) -> InjectionResult:
    clean = normalise(text)
    hits = [(name, weight) for name, weight, pattern in _RULES if pattern.search(clean)]
    return InjectionResult(round(sum(weight for _, weight in hits), 2), tuple(name for name, _ in hits))


_ACTIVE_HTML = re.compile(
    r"<\s*/?\s*(?:script|iframe|object|embed|form|img|svg|link|meta|style)\b[^>]*>?", re.IGNORECASE
)
_MARKDOWN_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_REMOTE_LINK = re.compile(r"\[([^\]]+)\]\((?:https?:|javascript:|data:)[^)]*\)", re.IGNORECASE)


def neutralise_output(text: str) -> tuple[str, list[str]]:
    """Remove markup that a client could render into script execution or a data-exfiltrating request."""
    actions = []
    for name, pattern, replacement in (
        ("html_removed", _ACTIVE_HTML, "[removed markup]"),
        ("image_removed", _MARKDOWN_IMAGE, "[removed image]"),
        ("link_removed", _REMOTE_LINK, r"\1"),
    ):
        text, count = pattern.subn(replacement, text)
        if count:
            actions.append(name)
    return text, actions
