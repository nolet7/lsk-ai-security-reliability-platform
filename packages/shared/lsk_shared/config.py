"""Typed settings and pluggable secret resolution.

Non-secret configuration comes from environment variables. Secrets are resolved
through a backend chosen by ``LSK_SECRET_BACKEND``:

* ``env``   - local development only
* ``file``  - one file per secret (Kubernetes / GCP Secret Manager CSI mounts)
* ``vault`` - HashiCorp Vault KV v2, using a token or Kubernetes auth
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

import httpx
from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

SECRET_FIELDS = (
    "database_url",
    "audit_database_url",
    "redis_url",
    "client_secret",
    "evaluation_app_secret",
    "tool_credential_key",
    "alert_webhook_token",
    "synthetic_admin_token",
    "audit_signing_key",
    "openai_api_key",
    "slack_webhook_url",
    "pagerduty_routing_key",
    "jira_api_token",
)


class SecretResolutionError(RuntimeError):
    """Raised at startup when the configured secret backend cannot be read."""


class Settings(BaseSettings):
    """All services share one schema so configuration drift is visible in review."""

    model_config = SettingsConfigDict(env_prefix="LSK_", extra="ignore")

    environment: Literal["local", "ci", "dev", "staging", "production"] = "local"
    secret_backend: Literal["env", "file", "vault"] = "env"
    secret_dir: Path = Path("/var/run/secrets/lsk")
    vault_addr: str = "http://127.0.0.1:8200"
    vault_path: str = "secret/data/lsk"
    vault_role: str = ""
    vault_token: SecretStr = SecretStr("")

    # Identity
    oidc_issuer: str = "http://127.0.0.1:8180/realms/lsk"
    oidc_jwks_url: str = ""
    oidc_token_url: str = ""
    oidc_audience: str = "lsk-platform"
    client_id: str = ""

    # Service discovery
    opa_url: str = "http://127.0.0.1:8181"
    gateway_url: str = "http://127.0.0.1:8001"
    mcp_gateway_url: str = "http://127.0.0.1:8002"
    approval_url: str = "http://127.0.0.1:8003"
    audit_url: str = "http://127.0.0.1:8004"
    evaluation_url: str = "http://127.0.0.1:8005"
    incident_url: str = "http://127.0.0.1:8006"
    investigator_url: str = "http://127.0.0.1:8007"
    synthetic_url: str = "http://127.0.0.1:8008"
    prometheus_url: str = "http://127.0.0.1:9090"
    loki_url: str = "http://127.0.0.1:3100"
    tempo_url: str = "http://127.0.0.1:3200"
    otlp_endpoint: str = ""

    # Behaviour
    http_timeout_seconds: float = 5.0
    provider_timeout_seconds: float = 20.0
    max_body_bytes: int = 262_144
    approval_ttl_seconds: int = 900
    escalation_seconds: int = 300
    auto_investigate: bool = True
    evaluation_app_id: str = "evaluation-service"
    pii_engine: Literal["presidio", "pattern"] = "presidio"
    slo_file: Path = Path("observability/slo/slos.yaml")
    service_catalog_file: Path = Path("observability/service-catalog.yaml")
    dataset_dir: Path = Path("evaluation/datasets")
    controls_file: Path = Path("security/controls.yaml")
    providers_file: Path = Path("services/security-gateway/providers.yaml")
    jira_base_url: str = ""
    jira_project: str = ""
    jira_user: str = ""

    # Secrets (see SECRET_FIELDS)
    database_url: SecretStr = SecretStr("")
    audit_database_url: SecretStr = SecretStr("")
    redis_url: SecretStr = SecretStr("")
    client_secret: SecretStr = SecretStr("")
    evaluation_app_secret: SecretStr = SecretStr("")
    tool_credential_key: SecretStr = SecretStr("")
    alert_webhook_token: SecretStr = SecretStr("")
    synthetic_admin_token: SecretStr = SecretStr("")
    audit_signing_key: SecretStr = SecretStr("")
    openai_api_key: SecretStr = SecretStr("")
    slack_webhook_url: SecretStr = SecretStr("")
    pagerduty_routing_key: SecretStr = SecretStr("")
    jira_api_token: SecretStr = SecretStr("")

    @property
    def jwks_url(self) -> str:
        return self.oidc_jwks_url or f"{self.oidc_issuer}/protocol/openid-connect/certs"

    @property
    def token_url(self) -> str:
        return self.oidc_token_url or f"{self.oidc_issuer}/protocol/openid-connect/token"


def _read_vault(settings: Settings) -> dict[str, str]:
    """Read every secret from one KV v2 path; authenticate as the pod if a role is set."""
    try:
        with httpx.Client(base_url=settings.vault_addr, timeout=settings.http_timeout_seconds) as client:
            token = settings.vault_token.get_secret_value()
            if settings.vault_role:
                jwt = Path("/var/run/secrets/kubernetes.io/serviceaccount/token").read_text()
                login = client.post("/v1/auth/kubernetes/login", json={"role": settings.vault_role, "jwt": jwt})
                login.raise_for_status()
                token = login.json()["auth"]["client_token"]
            response = client.get(f"/v1/{settings.vault_path}", headers={"X-Vault-Token": token})
            response.raise_for_status()
            return dict(response.json()["data"]["data"])
    except (httpx.HTTPError, OSError, KeyError) as exc:
        # The exception type is enough to diagnose; the body could echo a token.
        raise SecretResolutionError(f"vault read failed: {type(exc).__name__}") from exc


def _read_files(directory: Path) -> dict[str, str]:
    if not directory.is_dir():
        raise SecretResolutionError(f"secret directory {directory} does not exist")
    return {name: path.read_text().strip() for name in SECRET_FIELDS if (path := directory / name).is_file()}


def load_settings() -> Settings:
    settings = Settings()
    if settings.secret_backend == "env":
        if settings.environment in ("staging", "production"):
            raise SecretResolutionError("the env secret backend is not permitted outside development")
        return settings
    values = _read_vault(settings) if settings.secret_backend == "vault" else _read_files(settings.secret_dir)
    # A per-service client secret is stored as client_secret_<client-id>.
    if settings.secret_backend == "vault":
        values["client_secret"] = values.get(f"client_secret_{settings.client_id}", values.get("client_secret", ""))
    else:
        own = settings.secret_dir / f"client_secret_{settings.client_id}"
        if own.is_file():
            values["client_secret"] = own.read_text().strip()
    known = {name: SecretStr(values[name]) for name in SECRET_FIELDS if values.get(name)}
    return settings.model_copy(update=known)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")
    return load_settings()
