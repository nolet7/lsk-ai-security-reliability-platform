"""Structured logging, tracing and request correlation."""

from __future__ import annotations

import contextvars
import json
import logging
import re
import sys
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import FastAPI
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http._log_exporter import OTLPLogExporter
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.asyncpg import AsyncPGInstrumentor
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
from opentelemetry.logs import LogRecord as OtelLogRecord
from opentelemetry.logs import SeverityNumber
from opentelemetry.sdk.logs import LoggerProvider
from opentelemetry.sdk.logs.export import BatchLogRecordProcessor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

from .config import Settings
from .pii import scrub

request_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="")
_REQUEST_ID = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_STANDARD = frozenset(vars(logging.LogRecord("", 0, "", 0, "", (), None))) | {"message", "asctime", "taskName"}

tracer = trace.get_tracer("lsk")


def new_request_id(candidate: str | None = None) -> str:
    """Accept a caller-supplied ID only if it is well formed; it ends up in logs."""
    return candidate if candidate and _REQUEST_ID.match(candidate) else uuid.uuid4().hex


def current_trace_id() -> str:
    context = trace.get_current_span().get_span_context()
    return f"{context.trace_id:032x}" if context.is_valid else ""


def set_span(**attributes: Any) -> None:
    span = trace.get_current_span()
    for key, value in attributes.items():
        if value is not None:
            span.set_attribute(key.replace("__", "."), value)


class JsonFormatter(logging.Formatter):
    """One redacted JSON object per line."""

    def __init__(self, service: str) -> None:
        super().__init__()
        self._service = service

    def format(self, record: logging.LogRecord) -> str:
        extra = {key: value for key, value in vars(record).items() if key not in _STANDARD}
        entry: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "service": self._service,
            "logger": record.name,
            "message": record.getMessage(),
            "request_id": request_id_var.get(),
            "trace_id": current_trace_id(),
            **extra,
        }
        if record.exc_info and record.exc_info[0]:
            # Exception text can contain payloads, so it is scrubbed with everything else.
            entry["exception"] = self.formatException(record.exc_info)[-4000:]
        return json.dumps(scrub(entry), default=str)


class OtlpLogHandler(logging.Handler):
    """Ships the already-redacted JSON line to the collector (and on to Loki)."""

    def __init__(self, provider: LoggerProvider) -> None:
        super().__init__()
        self._logger = provider.get_logger("lsk")

    def emit(self, record: logging.LogRecord) -> None:
        severity = {"DEBUG": 5, "INFO": 9, "WARNING": 13, "ERROR": 17, "CRITICAL": 21}.get(record.levelname, 9)
        self._logger.emit(
            OtelLogRecord(
                timestamp=int(record.created * 1e9),
                body=self.format(record),
                severity_text=record.levelname,
                severity_number=SeverityNumber(severity),
            )
        )


def configure(settings: Settings, service: str) -> None:
    formatter = JsonFormatter(service)
    stream = logging.StreamHandler(sys.stdout)
    stream.setFormatter(formatter)
    root = logging.getLogger()
    root.handlers = [stream]
    root.setLevel(logging.INFO)
    # Library loggers print URLs and payloads we do not want at INFO.
    for noisy in ("httpx", "httpx2", "httpcore", "LiteLLM", "litellm", "presidio-analyzer", "mcp", "uvicorn.access"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    resource = Resource.create({"service.name": service, "deployment.environment": settings.environment})
    provider = TracerProvider(resource=resource)
    if settings.otlp_endpoint:
        base = settings.otlp_endpoint.rstrip("/")
        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=f"{base}/v1/traces")))
        logs = LoggerProvider(resource=resource)
        logs.add_log_record_processor(BatchLogRecordProcessor(OTLPLogExporter(endpoint=f"{base}/v1/logs")))
        handler = OtlpLogHandler(logs)
        handler.setFormatter(formatter)
        root.addHandler(handler)
        # The exporter's own failures must not be re-exported in a loop.
        logging.getLogger("opentelemetry").propagate = False
    trace.set_tracer_provider(provider)
    HTTPXClientInstrumentor().instrument()
    AsyncPGInstrumentor().instrument()  # type: ignore[no-untyped-call]


def instrument_app(app: FastAPI) -> None:
    FastAPIInstrumentor.instrument_app(app, excluded_urls="healthz,readyz,metrics")


class Stopwatch:
    def __init__(self) -> None:
        self._start = time.perf_counter()

    @property
    def seconds(self) -> float:
        return time.perf_counter() - self._start
