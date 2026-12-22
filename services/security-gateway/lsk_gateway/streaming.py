"""Incremental output checking.

``buffered``    - nothing is released until the entire answer has been checked.
``incremental`` - text is released sentence by sentence, holding back a tail so
                  that a value split across two provider chunks is still caught.

Incremental checking is weaker by construction: checks that need the whole
answer (citation verification) are reported at the end, after release. Policy
therefore forces buffering for confidential and restricted content.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

HOLD_BACK = 96  # longer than any single pattern we redact except private keys and tokens
_BOUNDARY = re.compile(r"[.!?]\s|\n")


@dataclass
class IncrementalFilter:
    check: Callable[[str], str]
    pending: str = ""
    released: str = field(default="")

    def feed(self, delta: str) -> str:
        """Return text that is now safe to release, or an empty string."""
        self.pending += delta
        limit = len(self.pending) - HOLD_BACK
        cut = max((match.end() for match in _BOUNDARY.finditer(self.pending) if match.end() <= limit), default=0)
        return self._release(cut)

    def finish(self) -> str:
        return self._release(len(self.pending))

    def _release(self, cut: int) -> str:
        if cut <= 0:
            return ""
        # Check the whole pending buffer first: if a finding straddles the cut, keep waiting.
        safe = self.check(self.pending[:cut])
        if cut < len(self.pending):
            whole = self.check(self.pending)
            if not whole.startswith(safe):
                return ""
        self.pending = self.pending[cut:]
        self.released += safe
        return safe
