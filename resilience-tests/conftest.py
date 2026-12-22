"""Fixtures for disruptive experiments. They refuse to run anywhere but the local stack."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tests")]
from lsk_client import Platform  # noqa: E402

RESULTS: list[dict[str, Any]] = []


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    if os.environ.get("LSK_ALLOW_DISRUPTION") != "local":
        raise pytest.UsageError("disruptive tests need LSK_ALLOW_DISRUPTION=local (use `make test-resilience`)")
    for item in items:
        item.add_marker(pytest.mark.disruptive)


def pytest_sessionfinish(session: pytest.Session) -> None:
    target = os.environ.get("LSK_RESILIENCE_REPORT")
    if target and RESULTS:
        report = {
            "generated_at": datetime.now(UTC).isoformat(),
            "environment": "local process stack; faults are injected; each timing is one observation",
            "experiments": RESULTS,
        }
        Path(target).write_text(json.dumps(report, indent=2) + "\n")


class Lab:
    def __init__(self, platform: Platform) -> None:
        self.p = platform
        assert platform.env["LSK_ENVIRONMENT"] in ("local", "ci"), "experiments run only on an isolated stack"

    def stack(self, command: str, name: str) -> None:
        subprocess.run([sys.executable, "scripts/stack.py", command, name], cwd=ROOT, check=True, timeout=200)

    @contextmanager
    def stopped(self, name: str) -> Iterator[None]:
        self.stack("stop", name)
        try:
            yield
        finally:
            self.stack("start", name)

    def ask(self, prompt: str = "hello", **extra: Any) -> tuple[int, float, dict[str, Any]]:
        started = time.monotonic()
        response = self.p.chat(self.p.app("claims-assistant"), prompt, **extra)
        return response.status_code, time.monotonic() - started, response.json()

    def healthy(self) -> bool:
        try:
            return self.ask()[0] == 200
        except OSError:
            return False
        except Exception:
            return False

    def seconds_until(self, check: Callable[[], Any], limit: float, what: str) -> float:
        started = time.monotonic()
        self.p.until(check, limit, what, every=0.5)
        return round(time.monotonic() - started, 1)

    def incident_for(self, service: str, since: datetime) -> Callable[[], Any]:
        """Return a check that yields when the first alert after ``since`` reached an incident."""

        def find() -> Any:
            headers = self.p.user("sam")
            found = self.p.call("GET", "incidents", f"/v1/incidents?service={service}&status=active", headers).json()
            # Alerts may join an incident that an earlier experiment opened, so look at the alerts themselves.
            for incident in found:
                details = self.p.call("GET", "incidents", f"/v1/incidents/{incident['incident_id']}", headers).json()
                received = [datetime.fromisoformat(alert["received_at"]) for alert in details["alerts"]]
                if recent := [moment for moment in received if moment >= since]:
                    return min(recent)
            return None

        return find

    @staticmethod
    def record(experiment: str, expected: str, **observed: Any) -> None:
        RESULTS.append({"experiment": experiment, "expected_safe_behaviour": expected, "observed": observed})


@pytest.fixture(scope="session")
def lab() -> Iterator[Lab]:
    platform = Platform()
    lab = Lab(platform)
    platform.until(lab.healthy, 60, "a healthy platform")
    yield lab
    for provider in ("synthetic-primary", "synthetic-secondary"):
        platform.fault(provider, "none")


@pytest.fixture
def run_id() -> str:
    return uuid.uuid4().hex
