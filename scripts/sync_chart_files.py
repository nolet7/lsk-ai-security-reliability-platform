"""Copy generated configuration into the Helm chart (Helm cannot read outside it). ``--check`` detects drift."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHART = ROOT / "deploy/helm/lsk-platform/files"
FILES = {
    "lsk-realm.json": "deploy/keycloak/lsk-realm.json",
    "alerts.yaml": "observability/prometheus/alerts.yaml",
    "slo-rules.yaml": "observability/prometheus/slo-rules.yaml",
}


def is_stale(name: str, source: str) -> bool:
    target = CHART / name
    return not target.exists() or target.read_text() != (ROOT / source).read_text()


if __name__ == "__main__":
    if "--check" in sys.argv:
        stale = [name for name, source in FILES.items() if is_stale(name, source)]
        sys.exit(f"chart files are stale: {stale}; run make generate" if stale else 0)
    CHART.mkdir(exist_ok=True)
    for name, source in FILES.items():
        (CHART / name).write_text((ROOT / source).read_text())
