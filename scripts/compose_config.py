"""Render .stack/compose: random local secrets and container-network configuration for Docker Compose."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from string import Template

sys.path.insert(0, str(Path(__file__).parent))
import stack
from generate_realm import SERVICES, env_name

OUT = stack.STACK / "compose"
HOSTS = {name: f"{name}:8000" for name in stack.SERVICES}


def write(name: str, text: str, mode: int = 0o644) -> None:
    path = OUT / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)


def env(values: dict[str, str]) -> str:
    return "".join(f"{key}={value}\n" for key, value in values.items())


def main() -> None:
    stack.STACK.mkdir(exist_ok=True)
    values = stack.load_secrets()

    def dsn(role: str, password: str) -> str:
        return f"postgresql://{role}:{password}@postgres:5432/lsk"

    platform = {
        **stack.platform_env(values),
        "LSK_OIDC_JWKS_URL": "http://keycloak:8180/realms/lsk/protocol/openid-connect/certs",
        "LSK_OIDC_TOKEN_URL": "http://keycloak:8180/realms/lsk/protocol/openid-connect/token",
        "LSK_DATABASE_URL": dsn("lsk_app", values["PG_APP"]),
        "LSK_AUDIT_DATABASE_URL": dsn("lsk_audit", values["PG_AUDIT"]),
        "LSK_REDIS_URL": f"redis://:{values['REDIS']}@redis:6379/0",
        "LSK_OTLP_ENDPOINT": "http://otelcol:4318",
        "LSK_OPA_URL": "http://policy-engine:8181",
        "LSK_PROMETHEUS_URL": "http://prometheus:9090",
        "LSK_LOKI_URL": "http://loki:3100",
        "LSK_TEMPO_URL": "http://tempo:3200",
    }
    for field, name in {
        "GATEWAY": "security-gateway", "MCP_GATEWAY": "mcp-gateway", "APPROVAL": "approval", "AUDIT": "audit",
        "EVALUATION": "evaluation", "INCIDENT": "incident-manager", "INVESTIGATOR": "incident-investigator",
        "SYNTHETIC": "synthetic-integrations",
    }.items():  # fmt: skip
        platform[f"LSK_{field}_URL"] = f"http://{name}:8000"
    write("platform.env", env(platform), 0o600)
    # Development only: every service reads its secret by client id from one directory-like namespace.
    for client in SERVICES:
        write(f"client-{client}.env", env({"LSK_CLIENT_SECRET": values[env_name(client)]}), 0o600)
    write("admin.env", env({
        "LSK_ADMIN_DATABASE_URL": dsn("lsk_owner", values["PG_ADMIN"]),
        "LSK_APP_DB_PASSWORD": values["PG_APP"], "LSK_AUDIT_DB_PASSWORD": values["PG_AUDIT"],
    }), 0o600)  # fmt: skip
    keycloak = {key: value for key, value in values.items() if key.startswith("KC_") and key != "KC_ADMIN"}
    write("keycloak.env", env({
        **keycloak, "KC_BOOTSTRAP_ADMIN_USERNAME": "admin", "KC_BOOTSTRAP_ADMIN_PASSWORD": values["KC_ADMIN"],
    }), 0o600)  # fmt: skip
    write("grafana.env", env({
        "GF_SECURITY_ADMIN_PASSWORD": values["KC_ADMIN"], "GF_USERS_ALLOW_SIGN_UP": "false",
        "GF_ANALYTICS_REPORTING_ENABLED": "false", "GF_ANALYTICS_CHECK_FOR_UPDATES": "false",
    }), 0o600)  # fmt: skip
    write("pg-admin", values["PG_ADMIN"])
    write(
        "redis.conf",
        f'requirepass {values["REDIS"]}\nsave ""\nappendonly no\nmaxmemory 128mb\nmaxmemory-policy noeviction\n',
    )

    targets = {name.upper().replace("-", "_"): host for name, host in HOSTS.items()}
    targets |= {"OPA": "policy-engine:8181", "ALERTMANAGER": "alertmanager:9093"}
    source = stack.ROOT / "observability"
    write(
        "prometheus/prometheus.yaml",
        Template((source / "prometheus/prometheus.yaml").read_text()).safe_substitute(targets),
    )
    for name in ("alerts.yaml", "slo-rules.yaml"):
        shutil.copy(source / "prometheus" / name, OUT / "prometheus" / name)
    write(
        "alertmanager/alertmanager.yaml",
        Template((source / "alertmanager/alertmanager.yaml").read_text()).substitute(
            INCIDENT_URL="http://incident-manager:8000", ALERT_TOKEN_FILE="/etc/alertmanager/token"
        ),
    )
    write("alertmanager/token", values["ALERT_WEBHOOK_TOKEN"])
    for name, data in (("loki", "/loki"), ("tempo", "/var/tempo")):
        text = Template((source / name / f"{name}.yaml").read_text()).substitute(LISTEN="", DATA_DIR=data)
        write(f"{name}.yaml", text)

    # Host-side view for the demo and tests.
    host = {**platform, "LSK_OIDC_ISSUER": stack.platform_env(values)["LSK_OIDC_ISSUER"], **keycloak,
            "LSK_ADMIN_DATABASE_URL": dsn("lsk_owner", values["PG_ADMIN"])}  # fmt: skip
    write("host-env.json", json.dumps(host, indent=2), 0o600)
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
