"""Vault KV v2 secret backend, against OpenBao (the API-compatible open-source fork of HashiCorp Vault)."""

from __future__ import annotations

import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from lsk_shared.config import SecretResolutionError, load_settings

BAO = Path(__file__).resolve().parents[2] / ".stack/bin/bao"
ADDRESS = "http://127.0.0.1:8209"


@pytest.fixture(scope="module")
def vault() -> Iterator[str]:
    token = "test-only-root-token"
    command = [
        str(BAO),
        "server",
        "-dev",
        f"-dev-root-token-id={token}",
        "-dev-listen-address=127.0.0.1:8209",
        "-dev-no-store-token",
    ]
    process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    client = httpx.Client(base_url=ADDRESS, headers={"X-Vault-Token": token}, trust_env=False)
    for _ in range(50):
        try:
            if client.get("/v1/sys/health").status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    data = {
        "redis_url": "redis://from-vault",
        "client_secret_svc-audit": "audit-only",
        "client_secret_svc-gateway": "other",
    }
    client.post("/v1/secret/data/lsk", json={"data": data}).raise_for_status()
    yield token
    process.terminate()
    process.wait(timeout=10)


def test_secrets_come_from_vault(vault: str, monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in {
        "SECRET_BACKEND": "vault",
        "VAULT_ADDR": ADDRESS,
        "VAULT_TOKEN": vault,
        "CLIENT_ID": "svc-audit",
    }.items():
        monkeypatch.setenv(f"LSK_{name}", value)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    settings = load_settings()
    assert settings.redis_url.get_secret_value() == "redis://from-vault"
    assert settings.client_secret.get_secret_value() == "audit-only"
    monkeypatch.setenv("LSK_VAULT_TOKEN", "wrong")
    with pytest.raises(SecretResolutionError) as error:
        load_settings()
    assert "wrong" not in str(error.value)
