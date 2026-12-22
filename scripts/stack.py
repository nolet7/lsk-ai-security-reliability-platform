"""Run the whole platform as local processes, without Docker.

Uses the real components (Keycloak, OPA, PostgreSQL with pgvector, Redis,
Prometheus, Alertmanager, Loki, Tempo, OpenTelemetry Collector) from pinned,
checksum-verified releases. PostgreSQL 16, Redis and Java 21 come from the OS.

    python scripts/stack.py up | down | reset | status | restart NAME | stop NAME | start NAME
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tarfile
import time
import urllib.request
import zipfile
from pathlib import Path
from string import Template

sys.path.insert(0, str(Path(__file__).parent))
from generate_realm import SERVICES as KEYCLOAK_CLIENTS
from generate_realm import env_name

ROOT = Path(__file__).resolve().parent.parent
STACK = ROOT / ".stack"
BIN, LOGS, PIDS, CONF, DATA = (STACK / name for name in ("bin", "logs", "pids", "conf", "data"))
PG_BIN = Path("/usr/lib/postgresql/16/bin")  # Debian and Ubuntu packages
HOST = "127.0.0.1"
PORTS = {
    "postgres": 5433, "redis": 6380, "opa": 8181, "keycloak": 8180, "prometheus": 9090, "alertmanager": 9093,
    "loki": 3100, "tempo": 3200, "otelcol": 4318,
    "security-gateway": 8001, "mcp-gateway": 8002, "approval": 8003, "audit": 8004, "evaluation": 8005,
    "incident-manager": 8006, "incident-investigator": 8007, "synthetic-integrations": 8008,
}  # fmt: skip
SERVICES = {
    "synthetic-integrations": ("lsk_synthetic", "svc-synthetic"),
    "audit": ("lsk_audit", "svc-audit"),
    "approval": ("lsk_approval", "svc-approval"),
    "security-gateway": ("lsk_gateway", "svc-gateway"),
    "mcp-gateway": ("lsk_mcp_gateway", "svc-mcp-gateway"),
    "evaluation": ("lsk_evaluation", "svc-evaluation"),
    "incident-manager": ("lsk_incidents", "svc-incidents"),
    "incident-investigator": ("lsk_investigator", "incident-investigator"),
}
INFRASTRUCTURE = ("postgres", "redis", "opa", "keycloak", "loki", "tempo", "otelcol", "alertmanager", "prometheus")
SECRET_NAMES = (
    "PG_ADMIN", "PG_APP", "PG_AUDIT", "REDIS", "TOOL_CREDENTIAL_KEY", "ALERT_WEBHOOK_TOKEN", "SYNTHETIC_ADMIN_TOKEN",
    "AUDIT_SIGNING_KEY", "KC_ADMIN", "KC_DEMO_USER_PASSWORD", "KC_SECRET_LSK_CLI",
    *(env_name(client) for client in KEYCLOAK_CLIENTS),
)  # fmt: skip


def url(name: str) -> str:
    return f"http://{HOST}:{PORTS[name]}"


# ---------------------------------------------------------------- toolchain
def fetch(names: list[str] | None = None) -> None:
    """Download pinned tools and refuse anything whose digest does not match."""
    BIN.mkdir(parents=True, exist_ok=True)
    cache: dict[str, bytes] = {}
    for name, tool in json.loads((ROOT / "scripts/toolchain.json").read_text()).items():
        target = STACK / "keycloak" if tool["member"] == "*" else BIN / name
        if (names and name not in names) or target.exists():
            continue
        if tool["url"] not in cache:
            print(f"fetching {name} {tool['version']}")
            with urllib.request.urlopen(tool["url"], timeout=300) as response:
                body = response.read()
            if hashlib.sha256(body).hexdigest() != tool["sha256"]:
                raise SystemExit(f"checksum mismatch for {name}")
            cache[tool["url"]] = body
        body, member = cache[tool["url"]], tool["member"]
        if member == "*":
            with tarfile.open(fileobj=io.BytesIO(body)) as archive:
                archive.extractall(STACK, filter="data")
            next(STACK.glob("keycloak-*")).rename(target)
        elif member is None:
            target.write_bytes(body)
        elif tool["url"].endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(body)) as archive:
                target.write_bytes(archive.read(member))
        else:
            with tarfile.open(fileobj=io.BytesIO(body)) as archive:
                extracted = archive.extractfile(member)
                assert extracted is not None
                target.write_bytes(extracted.read())
        if target.is_file():
            target.chmod(0o755)


# ---------------------------------------------------------------- configuration
def load_secrets() -> dict[str, str]:
    """Random per-checkout secrets, created once and never committed (.stack is ignored)."""
    path = STACK / "secrets.json"
    if not path.exists():
        path.write_text(json.dumps({name: secrets.token_hex(24) for name in SECRET_NAMES}))
        path.chmod(0o600)
    return dict(json.loads(path.read_text()))


def dsn(role: str, password: str) -> str:
    return f"postgresql://{role}:{password}@{HOST}:{PORTS['postgres']}/lsk"


def platform_env(values: dict[str, str]) -> dict[str, str]:
    return {
        "LSK_ENVIRONMENT": os.environ.get("LSK_ENVIRONMENT", "local"),
        "LSK_OIDC_ISSUER": f"{url('keycloak')}/realms/lsk",
        "LSK_OTLP_ENDPOINT": url("otelcol"),
        "LSK_DATABASE_URL": dsn("lsk_app", values["PG_APP"]),
        "LSK_AUDIT_DATABASE_URL": dsn("lsk_audit", values["PG_AUDIT"]),
        "LSK_REDIS_URL": f"redis://:{values['REDIS']}@{HOST}:{PORTS['redis']}/0",
        "LSK_TOOL_CREDENTIAL_KEY": values["TOOL_CREDENTIAL_KEY"],
        "LSK_ALERT_WEBHOOK_TOKEN": values["ALERT_WEBHOOK_TOKEN"],
        "LSK_SYNTHETIC_ADMIN_TOKEN": values["SYNTHETIC_ADMIN_TOKEN"],
        "LSK_AUDIT_SIGNING_KEY": values["AUDIT_SIGNING_KEY"],
        "LSK_EVALUATION_APP_SECRET": values[env_name("evaluation-service")],
        "LSK_PROVIDER_TIMEOUT_SECONDS": "3",
        "LITELLM_LOCAL_MODEL_COST_MAP": "True",
        # Loopback only: these processes must not inherit a proxy.
        "NO_PROXY": "127.0.0.1,localhost",
    }


def render(source: str, target: str, **values: str) -> Path:
    path = CONF / target
    path.write_text(Template((ROOT / source).read_text()).safe_substitute(values))
    return path


def write_configs(values: dict[str, str]) -> None:
    CONF.mkdir(parents=True, exist_ok=True)
    token = CONF / "alert-token"
    token.write_text(values["ALERT_WEBHOOK_TOKEN"])
    token.chmod(0o600)
    targets = {name.upper().replace("-", "_"): f"{HOST}:{port}" for name, port in PORTS.items()}
    render("observability/prometheus/prometheus.yaml", "prometheus.yaml", **targets)
    for name in ("alerts.yaml", "slo-rules.yaml"):
        shutil.copy(ROOT / "observability/prometheus" / name, CONF / name)
    render(
        "observability/alertmanager/alertmanager.yaml",
        "alertmanager.yaml",
        INCIDENT_URL=url("incident-manager"),
        ALERT_TOKEN_FILE=str(token),
    )
    for name in ("loki", "tempo"):
        (DATA / name).mkdir(parents=True, exist_ok=True)
        render(f"observability/{name}/{name}.yaml", f"{name}.yaml", LISTEN=HOST, DATA_DIR=str(DATA / name))
    redis_conf = CONF / "redis.conf"
    redis_conf.write_text(
        f"bind {HOST}\nport {PORTS['redis']}\nrequirepass {values['REDIS']}\nsave ''\nappendonly no\n"
        f"maxmemory 128mb\nmaxmemory-policy noeviction\ndir {DATA}\n"
    )
    redis_conf.chmod(0o600)


# ---------------------------------------------------------------- processes
def pid_of(name: str) -> int | None:
    path = PIDS / name
    if not path.exists():
        return None
    pid = int(path.read_text())
    try:
        os.kill(pid, 0)
        # A zombie still answers signal 0.
        if Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0] == "Z":
            return None
    except (OSError, ProcessLookupError):
        return None
    return pid


def spawn(name: str, command: list[str], env: dict[str, str] | None = None) -> None:
    if pid_of(name):
        return
    for directory in (PIDS, LOGS):
        directory.mkdir(parents=True, exist_ok=True)
    base = {key: value for key, value in os.environ.items() if key.lower() not in ("https_proxy", "http_proxy", "all_proxy", "java_tool_options")}  # fmt: skip
    with (LOGS / f"{name}.log").open("ab") as log:
        process = subprocess.Popen(
            command, cwd=ROOT, env={**base, **(env or {})}, stdout=log, stderr=log, start_new_session=True
        )
    (PIDS / name).write_text(str(process.pid))


def stop(name: str) -> None:
    if name == "postgres":
        if (DATA / "postgres/postmaster.pid").exists():
            run_pg(["pg_ctl", "-D", str(DATA / "postgres"), "-m", "fast", "-w", "stop"])
        return
    pid = pid_of(name)
    if pid is None:
        return
    os.killpg(pid, signal.SIGTERM)
    for _ in range(100):
        if pid_of(name) is None:
            break
        time.sleep(0.1)
    else:
        os.killpg(pid, signal.SIGKILL)
    (PIDS / name).unlink(missing_ok=True)


def wait_http(name: str, path: str, seconds: float = 90) -> None:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            with opener.open(f"{url(name)}{path}", timeout=2) as response:
                if response.status < 400:
                    return
        except OSError:
            time.sleep(0.4)
    raise SystemExit(f"{name} did not become ready; see {LOGS / (name + '.log')}")


def run_pg(arguments: list[str], **kwargs: object) -> None:
    """PostgreSQL refuses to run as root, so drop to the postgres user when we are root."""
    command = [str(PG_BIN / arguments[0]), *arguments[1:]]
    if os.geteuid() == 0:
        command = ["runuser", "-u", "postgres", "--", *command]
    subprocess.run(command, check=True, stdout=subprocess.DEVNULL, cwd="/", **kwargs)  # type: ignore[call-overload]


def start_postgres(values: dict[str, str]) -> None:
    data = DATA / "postgres"
    log = LOGS / "postgres.log"
    fresh = not (data / "PG_VERSION").exists()
    if fresh:
        data.mkdir(parents=True, exist_ok=True)
        password = CONF / "pg-admin"
        password.write_text(values["PG_ADMIN"])
        password.chmod(0o600)
        log.touch()
        if os.geteuid() == 0:
            for path in (data, password, log):
                shutil.chown(path, "postgres", "postgres")
            for parent in [*data.parents]:
                if parent == ROOT.parent.parent:
                    break
                parent.chmod(parent.stat().st_mode | 0o011)
        run_pg(
            ["initdb", "-D", str(data), "-U", "lsk_owner", "--auth=scram-sha-256", f"--pwfile={password}", "-E", "UTF8"]
        )
        with (data / "postgresql.conf").open("a") as conf:
            conf.write(
                f"\nlisten_addresses='{HOST}'\nport={PORTS['postgres']}\nunix_socket_directories=''\nmax_connections=150\n"
            )
    if not (data / "postmaster.pid").exists():
        run_pg(["pg_ctl", "-D", str(data), "-l", str(log), "-w", "start"])


def start(name: str) -> None:
    values = load_secrets()
    if name == "postgres":
        start_postgres(values)
    elif name == "redis":
        spawn(name, ["redis-server", str(CONF / "redis.conf")])
    elif name == "opa":
        spawn(name, [str(BIN / "opa"), "run", "--server", f"--addr={HOST}:{PORTS['opa']}", "--log-level=error",
                     "--disable-telemetry", "-b", "security/policies"])  # fmt: skip
        wait_http(name, "/health?bundles")
    elif name == "keycloak":
        target = STACK / "keycloak/data/import"
        target.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / "deploy/keycloak/lsk-realm.json", target)
        env = {key: values[key] for key in SECRET_NAMES if key.startswith("KC_") and key != "KC_ADMIN"}
        env |= {
            "KC_BOOTSTRAP_ADMIN_USERNAME": "admin",
            "KC_BOOTSTRAP_ADMIN_PASSWORD": values["KC_ADMIN"],
            "JAVA_OPTS_KC_HEAP": "-Xms128m -Xmx512m",
        }
        spawn(name, [str(STACK / "keycloak/bin/kc.sh"), "start-dev", f"--http-host={HOST}",
                     f"--http-port={PORTS['keycloak']}", "--import-realm", "--cache=local"], env)  # fmt: skip
        wait_http(name, "/realms/lsk/.well-known/openid-configuration", 180)
    elif name in ("loki", "tempo"):
        spawn(name, [str(BIN / name), f"-config.file={CONF / name}.yaml"])
    elif name == "otelcol":
        env = {"OTEL_LISTEN": f"{HOST}:4318", "TEMPO_OTLP": f"http://{HOST}:4328", "LOKI_OTLP": f"{url('loki')}/otlp"}
        spawn(name, [str(BIN / "otelcol-contrib"), "--config=observability/otel/collector.yaml"], env)
    elif name == "alertmanager":
        spawn(name, [str(BIN / name), f"--config.file={CONF / name}.yaml", f"--storage.path={DATA / name}",
                     f"--web.listen-address={HOST}:{PORTS[name]}", "--cluster.listen-address=", "--log.level=warn"])  # fmt: skip
    elif name == "prometheus":
        spawn(name, [str(BIN / name), f"--config.file={CONF / name}.yaml", f"--storage.tsdb.path={DATA / name}",
                     f"--web.listen-address={HOST}:{PORTS[name]}", "--log.level=warn"])  # fmt: skip
    elif name in SERVICES:
        module, client = SERVICES[name]
        env = platform_env(values) | {"LSK_CLIENT_ID": client, "LSK_CLIENT_SECRET": values[env_name(client)]}
        spawn(name, [sys.executable, "-m", "uvicorn", f"{module}.main:app", "--host", HOST, "--port", str(PORTS[name]),
                     "--no-access-log", "--no-server-header"], env)  # fmt: skip
    else:
        raise SystemExit(f"unknown component {name}")


def up() -> None:
    STACK.mkdir(exist_ok=True)
    fetch(
        [
            name
            for name in json.loads((ROOT / "scripts/toolchain.json").read_text())
            if name not in ("gitleaks", "actionlint")
        ]
    )
    values = load_secrets()
    for directory in (LOGS, PIDS, DATA):
        directory.mkdir(parents=True, exist_ok=True)
    write_configs(values)
    for name in INFRASTRUCTURE:
        start(name)
    prepare_database(values)
    for name in SERVICES:
        start(name)
    for name in SERVICES:
        wait_http(name, "/readyz")
    write_env_file(values)
    print("stack is ready; environment for tests and demo is in .stack/env.json")


def prepare_database(values: dict[str, str]) -> None:
    admin = f"postgresql://lsk_owner:{values['PG_ADMIN']}@{HOST}:{PORTS['postgres']}"
    code = (
        "import asyncio, asyncpg, sys\n"
        "async def main():\n"
        "    c = await asyncpg.connect(sys.stdin.read())\n"
        "    if not await c.fetchval(\"SELECT 1 FROM pg_database WHERE datname='lsk'\"):\n"
        "        await c.execute('CREATE DATABASE lsk')\n"
        "asyncio.run(main())\n"
    )
    subprocess.run([sys.executable, "-c", code], input=f"{admin}/postgres", text=True, check=True)
    env = {
        **os.environ,
        **platform_env(values),
        "LSK_ADMIN_DATABASE_URL": f"{admin}/lsk",
        "LSK_APP_DB_PASSWORD": values["PG_APP"],
        "LSK_AUDIT_DB_PASSWORD": values["PG_AUDIT"],
    }
    subprocess.run([sys.executable, "scripts/migrate.py"], cwd=ROOT, env=env, check=True)
    subprocess.run([sys.executable, "scripts/seed.py"], cwd=ROOT, env=env, check=True)


def write_env_file(values: dict[str, str]) -> None:
    path = STACK / "env.json"
    admin = f"postgresql://lsk_owner:{values['PG_ADMIN']}@{HOST}:{PORTS['postgres']}/lsk"
    extra = {key: values[key] for key in values if key.startswith("KC_")}
    path.write_text(json.dumps({**platform_env(values), **extra, "LSK_ADMIN_DATABASE_URL": admin}, indent=2))
    path.chmod(0o600)


def main() -> None:
    command, *names = sys.argv[1:] or ["status"]
    if command == "up":
        up()
    elif command == "down":
        for name in [*reversed(SERVICES), *reversed(INFRASTRUCTURE)]:
            stop(name)
        print("stopped")
    elif command == "reset":
        for name in [*reversed(SERVICES), *reversed(INFRASTRUCTURE)]:
            stop(name)
        for path in (DATA, STACK / "keycloak/data"):
            shutil.rmtree(path, ignore_errors=True)
        print("stopped, and all local data deleted")
    elif command == "fetch":
        STACK.mkdir(exist_ok=True)
        fetch(names or None)
    elif command in ("start", "stop", "restart"):
        for name in names:
            if command != "start":
                stop(name)
            if command != "stop":
                start(name)
    elif command == "status":
        for name in [*INFRASTRUCTURE, *SERVICES]:
            running = (DATA / "postgres/postmaster.pid").exists() if name == "postgres" else pid_of(name) is not None
            print(f"{name:26}{'running' if running else 'stopped':10}{PORTS.get(name, '')}")
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
