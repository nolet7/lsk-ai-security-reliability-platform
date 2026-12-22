# One image for all Python services; the command selects which one runs (ADR-002).
FROM ghcr.io/astral-sh/uv:0.14.0 AS uv

FROM python:3.13-slim-trixie AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1 UV_PYTHON_DOWNLOADS=never
WORKDIR /build
RUN uv venv /opt/venv
ENV VIRTUAL_ENV=/opt/venv
COPY requirements/base.txt .
RUN uv pip install --no-cache --require-hashes -r base.txt
COPY pyproject.toml ./
COPY packages packages
COPY services services
COPY agents agents
COPY tools tools
RUN uv pip install --no-cache --no-deps .

FROM python:3.13-slim-trixie
# pip is not needed at run time, and its vendored libraries lag behind the ones we pin.
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* \
    && python -m pip uninstall --yes --root-user-action=ignore pip \
    && groupadd --gid 10001 lsk && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin lsk
COPY --from=build /opt/venv /opt/venv
WORKDIR /app
# Reviewed configuration the services read at runtime.
COPY observability/slo observability/slo
COPY observability/service-catalog.yaml observability/service-catalog.yaml
COPY evaluation/datasets evaluation/datasets
COPY security/controls.yaml security/controls.yaml
COPY security/test-fixtures security/test-fixtures
COPY services/security-gateway/providers.yaml services/security-gateway/providers.yaml
COPY docs/runbooks docs/runbooks
COPY migrations migrations
COPY scripts/migrate.py scripts/seed.py scripts/retention.py scripts/
ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HOME=/tmp LITELLM_LOCAL_MODEL_COST_MAP=True
USER 10001:10001
EXPOSE 8000
ENTRYPOINT ["python", "-m"]
CMD ["uvicorn", "--help"]
