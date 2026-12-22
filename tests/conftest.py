"""Fixtures for tests that need a running platform (``make dev``)."""

from __future__ import annotations

import json
import sys
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import asyncpg
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from lsk_client import Platform


@pytest.fixture(scope="session")
def platform() -> Iterator[Platform]:
    client = Platform()
    client.until(lambda: client.http.get(f"{client.url('gateway')}/readyz").status_code == 200, 60, "gateway readiness")
    yield client
    for provider in ("synthetic-primary", "synthetic-secondary"):
        client.fault(provider, "none")


@pytest.fixture(scope="session")
async def owner(platform: Platform) -> AsyncIterator[asyncpg.Connection]:
    """Database owner connection, to inspect state that no API exposes."""
    connection = await asyncpg.connect(platform.env["LSK_ADMIN_DATABASE_URL"])
    await connection.set_type_codec("jsonb", encoder=json.dumps, decoder=json.loads, schema="pg_catalog")
    yield connection
    await connection.close()
