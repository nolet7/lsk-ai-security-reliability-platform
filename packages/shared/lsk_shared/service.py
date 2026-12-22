"""FastAPI application factory: identical middleware, errors, probes and clients everywhere."""

from __future__ import annotations

import logging
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager, suppress
from dataclasses import dataclass
from typing import Annotated, Any

import asyncpg
import httpx
from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from redis.asyncio import Redis
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from . import db, metrics, telemetry
from .audit import ANONYMOUS, AuditClient
from .auth import Principal, ServiceTokenProvider, TokenVerifier
from .config import Settings, get_settings
from .errors import INFRASTRUCTURE_ERRORS, DependencyUnavailable, PayloadTooLarge, PlatformError, Unauthenticated
from .policy import PolicyClient

logger = logging.getLogger(__name__)
_PROBES = {"/healthz", "/readyz", "/metrics"}


@dataclass
class Context:
    """Live dependencies of one service instance."""

    settings: Settings
    http: httpx.AsyncClient
    verifier: TokenVerifier
    tokens: ServiceTokenProvider
    policy: PolicyClient
    audit: AuditClient
    redis: Redis | None = None
    pool: asyncpg.Pool | None = None

    @property
    def database(self) -> asyncpg.Pool:
        assert self.pool is not None, "service was created without a database"
        return self.pool

    @property
    def cache(self) -> Redis:
        assert self.redis is not None, "service was created without redis"
        return self.redis


class BoundaryMiddleware:
    """Pure ASGI (so streaming is not buffered): body cap, correlation ID, metrics, headers."""

    def __init__(self, app: ASGIApp, service: str, max_body: int) -> None:
        self.app, self.service, self.max_body = app, service, max_body

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"] in _PROBES:
            await self.app(scope, receive, send)
            return
        headers = {key.decode("latin-1").lower(): value.decode("latin-1") for key, value in scope["headers"]}
        request_id = telemetry.new_request_id(headers.get("x-request-id"))
        telemetry.request_id_var.set(request_id)
        watch, status, received, oversized = telemetry.Stopwatch(), 500, 0, False

        async def limited_receive() -> Message:
            nonlocal received, oversized
            message = await receive()
            received += len(message.get("body", b""))
            # Enforced on bytes read, because Content-Length may be absent or false.
            if received > self.max_body:
                oversized = True
                raise PayloadTooLarge("request body exceeds the configured limit")
            return message

        async def tagged_send(message: Message) -> None:
            nonlocal status
            if oversized and message["type"] != "lsk.oversized":
                # The framework turns any body-read error into a generic 400; ours replaces it below.
                return
            if message["type"] == "lsk.oversized":
                message = message["message"]
            if message["type"] == "http.response.start":
                status = message["status"]
                message["headers"] = [
                    *message.get("headers", []),
                    (b"x-request-id", request_id.encode()),
                    (b"x-content-type-options", b"nosniff"),
                    (b"cache-control", b"no-store"),
                ]
            await send(message)

        try:
            declared = headers.get("content-length", "0")
            if declared.isdigit() and int(declared) > self.max_body:
                status = 413
                response = _error_response(PayloadTooLarge("request body exceeds the configured limit"), request_id)
                await response(scope, receive, tagged_send)
                return
            with suppress(PayloadTooLarge):
                await self.app(scope, limited_receive, tagged_send)
            if oversized:
                response = _error_response(PayloadTooLarge("request body exceeds the configured limit"), request_id)

                async def send_oversized(message: Message) -> None:
                    await tagged_send({"type": "lsk.oversized", "message": message})

                await response(scope, receive, send_oversized)
        finally:
            route = scope.get("route")
            # Only templated paths become labels; raw paths would be unbounded.
            path = getattr(route, "path", "unmatched") if route else "unmatched"
            metrics.HTTP_REQUESTS.labels(self.service, path, scope["method"], str(status)).inc()
            metrics.HTTP_SECONDS.labels(self.service, path).observe(watch.seconds)


def _error_response(exc: PlatformError, request_id: str) -> JSONResponse:
    body = {"error": {"code": exc.code, "message": exc.message, "details": exc.details, "request_id": request_id}}
    headers = {"Retry-After": str(exc.details.get("retry_after", 1))} if exc.status_code in (429, 503) else None
    return JSONResponse(body, status_code=exc.status_code, headers=headers)


def get_context(request: Request) -> Context:
    context: Context = request.app.state.context
    return context


Ctx = Annotated[Context, Depends(get_context)]
_BEARER = re.compile(r"^[Bb]earer ([A-Za-z0-9._~+/=-]{16,8192})$")


async def get_principal(request: Request, context: Ctx) -> Principal:
    match = _BEARER.match(request.headers.get("authorization", ""))
    try:
        if not match:
            raise Unauthenticated("a bearer access token is required")
        principal = await context.verifier.verify(match.group(1))
    except Unauthenticated as exc:
        metrics.SECURITY_EVENTS.labels(request.app.title, "authentication_failed", "medium").inc()
        await context.audit.emit(
            "authentication",
            "authenticate",
            request.url.path,
            "deny",
            ANONYMOUS,
            severity="medium",
            reason=exc.message,
        )
        raise
    telemetry.set_span(
        lsk__tenant=principal.tenant,
        lsk__application=principal.application,
        lsk__request_id=telemetry.request_id_var.get(),
    )
    return principal


Caller = Annotated[Principal, Depends(get_principal)]
Lifespan = Callable[[FastAPI, Context], AsyncIterator[None]]


@asynccontextmanager
async def open_context(
    service: str, settings: Settings, *, redis: bool, database: str | None
) -> AsyncIterator[Context]:
    async with AsyncExitStack() as stack:
        http = await stack.enter_async_context(
            httpx.AsyncClient(
                timeout=httpx.Timeout(settings.http_timeout_seconds),
                limits=httpx.Limits(max_connections=200),
                follow_redirects=False,  # a redirect must not carry credentials elsewhere
                trust_env=False,
            )
        )
        cache: Redis | None = None
        if redis:
            cache = Redis.from_url(
                settings.redis_url.get_secret_value(),
                decode_responses=True,
                socket_timeout=2,
                socket_connect_timeout=2,
            )
            stack.push_async_callback(cache.aclose)
        pool: asyncpg.Pool | None = None
        if database:
            pool = await db.create_pool(database)
            stack.push_async_callback(pool.close)
        tokens = ServiceTokenProvider(settings, http)
        yield Context(
            settings=settings,
            http=http,
            verifier=TokenVerifier(settings, http),
            tokens=tokens,
            policy=PolicyClient(settings.opa_url, http),
            audit=AuditClient(service, settings.audit_url, http, tokens, cache),
            redis=cache,
            pool=pool,
        )


def create_app(
    service: str,
    *,
    redis: bool = True,
    database: Callable[[Settings], str] | None = lambda s: s.database_url.get_secret_value(),
    lifespan: Lifespan | None = None,
    readiness: Callable[[Context], Awaitable[None]] | None = None,
    max_body: int | None = None,
) -> FastAPI:
    settings = get_settings()
    telemetry.configure(settings, service)

    @asynccontextmanager
    async def run(app: FastAPI) -> AsyncIterator[None]:
        async with open_context(
            service, settings, redis=redis, database=database(settings) if database else None
        ) as context:
            app.state.context = context
            if lifespan is None:
                yield
            else:
                async with asynccontextmanager(lifespan)(app, context):
                    yield

    docs = "/docs" if settings.environment in ("local", "ci", "dev") else None
    app = FastAPI(
        title=service, lifespan=run, docs_url=docs, redoc_url=None, openapi_url="/openapi.json" if docs else None
    )

    @app.exception_handler(PlatformError)
    async def _platform_error(_: Request, exc: PlatformError) -> JSONResponse:
        if exc.status_code >= 500:
            logger.warning(exc.message, extra={"error_code": exc.code})
        return _error_response(exc, telemetry.request_id_var.get())

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Report where the problem is, never echo the submitted value.
        problems = [{"field": ".".join(map(str, item["loc"])), "problem": item["msg"]} for item in exc.errors()[:10]]
        error = PlatformError("request validation failed", details={"problems": problems})
        error.status_code, error.code = 422, "invalid_request"
        return _error_response(error, telemetry.request_id_var.get())

    async def _infrastructure_error(_: Request, exc: Exception) -> JSONResponse:
        logger.warning("infrastructure dependency failed", extra={"cause": type(exc).__name__})
        return _error_response(
            DependencyUnavailable("a required dependency is unavailable"), telemetry.request_id_var.get()
        )

    for kind in INFRASTRUCTURE_ERRORS:
        app.add_exception_handler(kind, _infrastructure_error)

    @app.exception_handler(Exception)
    async def _unexpected(_: Request, exc: Exception) -> JSONResponse:
        logger.exception("unhandled error")
        return _error_response(PlatformError("internal error"), telemetry.request_id_var.get())

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> dict[str, str]:
        return {"status": "alive"}

    @app.get("/readyz", include_in_schema=False)
    async def readyz(context: Ctx) -> Any:
        try:
            if context.pool:
                await context.pool.fetchval("SELECT 1", timeout=2)
            if context.redis:
                await context.redis.ping()
            if readiness:
                await readiness(context)
        except Exception as exc:
            return JSONResponse({"status": "not_ready", "cause": type(exc).__name__}, status_code=503)
        return {"status": "ready"}

    @app.get("/metrics", include_in_schema=False)
    async def metrics_endpoint() -> PlainTextResponse:
        return PlainTextResponse(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    app.add_middleware(BoundaryMiddleware, service=service, max_body=max_body or settings.max_body_bytes)
    telemetry.instrument_app(app)
    return app
