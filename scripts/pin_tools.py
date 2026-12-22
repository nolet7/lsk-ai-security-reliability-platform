"""Record the reviewed digest of every tool definition. ``--check`` fails if a definition changed.

Run after an intended tool change, and review the diff: agents read tool
descriptions as guidance, so a changed description is a security change.
"""

from __future__ import annotations

import json
import sys
from types import SimpleNamespace
from typing import Any

from lsk_mcp_gateway.registry import PINS, definition_digest
from lsk_shared.config import Settings
from lsk_synthetic.business import knowledge, orders, ticketing
from lsk_synthetic.ops import ops


def digests() -> dict[str, str]:
    # Definitions are static; handlers are registered but never called here.
    context: Any = SimpleNamespace(settings=Settings(), database=None, http=None, policy=None, tokens=None)
    return {
        f"{server.name}.{name}": definition_digest(name, tool.description or "", tool.input_schema)
        for server in (build(context) for build in (ticketing, orders, knowledge, ops))
        for name, (tool, _) in sorted(server.tools.items())
    }


if __name__ == "__main__":
    text = json.dumps(digests(), indent=2, sort_keys=True) + "\n"
    if "--check" in sys.argv:
        sys.exit(0 if PINS.exists() and PINS.read_text() == text else "tool definitions changed; run make tool-pins")
    PINS.write_text(text)
