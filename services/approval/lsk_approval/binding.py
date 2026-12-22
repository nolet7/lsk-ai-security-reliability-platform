"""The value a human approves, reduced to one digest."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def binding_digest(*, action: str, parameters: dict[str, Any], tenant: str, requester: str, application: str) -> str:
    """Canonical digest over the exact action, parameters and identity.

    Any difference (a changed amount, another tenant, an added field) yields a
    different digest, so an approval cannot be reused for something else.
    """
    canonical = json.dumps(
        {
            "action": action,
            "parameters": parameters,
            "tenant": tenant,
            "requester": requester,
            "application": application,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode()).hexdigest()
