"""Validate security/exceptions.yaml and write .trivyignore from the entries still in force."""

from __future__ import annotations

import sys
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = ("id", "scope", "reason", "compensating_control", "approved_by", "approved_on", "expires_on")
MAXIMUM = timedelta(days=90)


def problems(entries: list[dict[str, Any]], today: date) -> list[str]:
    found = []
    for entry in entries:
        name = entry.get("id", "<no id>")
        if missing := [field for field in REQUIRED if not entry.get(field)]:
            found.append(f"{name}: missing {', '.join(missing)}")
            continue
        if entry["expires_on"] < today:
            found.append(f"{name}: expired on {entry['expires_on']}")
        if entry["expires_on"] - entry["approved_on"] > MAXIMUM:
            found.append(f"{name}: valid for more than {MAXIMUM.days} days")
    return found


if __name__ == "__main__":
    entries = yaml.safe_load((ROOT / "security/exceptions.yaml").read_text())["exceptions"]
    if errors := problems(entries, date.today()):
        sys.exit("\n".join(errors))
    (ROOT / ".trivyignore").write_text("".join(f"{entry['id']}\n" for entry in entries))
    print(f"{len(entries)} exceptions in force")
