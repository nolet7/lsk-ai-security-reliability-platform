"""Definition-of-done scenarios A to G, run exactly as ``make demo`` runs them."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from lsk_client import Platform

ROOT = Path(__file__).resolve().parents[2]


def test_all_scenarios(platform: Platform) -> None:
    result = subprocess.run([sys.executable, "scripts/demo.py"], cwd=ROOT, capture_output=True, text=True, timeout=600)
    assert result.returncode == 0, result.stdout[-3000:] + result.stderr[-3000:]
    assert "all scenarios passed" in result.stdout
