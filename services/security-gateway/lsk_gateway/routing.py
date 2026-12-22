"""Model routes, circuit breakers and upstream calls through LiteLLM."""

from __future__ import annotations

import asyncio
import logging
import os
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from string import Template
from typing import Any

import asyncpg
import yaml
from lsk_shared import metrics
from lsk_shared.config import Settings
from lsk_shared.errors import DependencyUnavailable, ProviderFailure
from lsk_shared.telemetry import Stopwatch, tracer

os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")  # no network call at import
import litellm

litellm.telemetry = False
litellm.suppress_debug_info = True
litellm.drop_params = False
logger = logging.getLogger(__name__)

# Caller mistakes must not trip a breaker or trigger failover to another provider.
_CLIENT_ERRORS = (litellm.BadRequestError, litellm.UnprocessableEntityError)


@dataclass(frozen=True)
class Route:
    route_id: str
    model: str
    version: str
    provider: str
    upstream_model: str
    stage: str
    input_usd_per_mtok: float
    output_usd_per_mtok: float

    def cost(self, input_tokens: int, output_tokens: int) -> float:
        return (input_tokens * self.input_usd_per_mtok + output_tokens * self.output_usd_per_mtok) / 1_000_000


@dataclass
class Breaker:
    """Opens after consecutive failures, then lets one probe through after a cool-down.

    State is per replica: each instance learns of an outage within ``threshold``
    requests, and no shared store is needed on the request path.
    """

    threshold: int = 3
    cooldown_seconds: float = 15.0
    failures: int = 0
    opened_at: float | None = None
    probing: bool = field(default=False)

    def allow(self, now: float | None = None) -> bool:
        if self.opened_at is None:
            return True
        if (now or time.monotonic()) - self.opened_at >= self.cooldown_seconds and not self.probing:
            self.probing = True
            return True
        return False

    def record(self, success: bool, now: float | None = None) -> None:
        self.probing = False
        if success:
            self.failures, self.opened_at = 0, None
            return
        self.failures += 1
        if self.failures >= self.threshold:
            self.opened_at = now or time.monotonic()

    @property
    def is_open(self) -> bool:
        return self.opened_at is not None


@dataclass
class Completion:
    route: Route
    text: str
    tool_calls: list[dict[str, Any]]
    finish_reason: str
    input_tokens: int
    output_tokens: int


class Router:
    def __init__(self, settings: Settings, pool: asyncpg.Pool) -> None:
        self._settings = settings
        self._pool = pool
        self._breakers: dict[str, Breaker] = {}
        self._providers = self._load(settings.providers_file)

    def _load(self, path: Path) -> dict[str, dict[str, Any]]:
        environment = {
            "LSK_SYNTHETIC_URL": self._settings.synthetic_url,
            "LSK_VERTEX_PROJECT": os.environ.get("LSK_VERTEX_PROJECT", ""),
            "LSK_VERTEX_LOCATION": os.environ.get("LSK_VERTEX_LOCATION", "us-central1"),
        }
        raw = Template(path.read_text()).substitute(environment)
        return dict(yaml.safe_load(raw)["providers"])

    def is_synthetic(self, provider: str) -> bool:
        return bool(self._providers[provider]["synthetic"])

    def circuit_open(self, route_id: str) -> bool:
        """Open now. After the cool-down the next request is a probe, so an idle route is not reported as open."""
        breaker = self._breakers.get(route_id)
        return bool(
            breaker
            and breaker.opened_at is not None
            and time.monotonic() - breaker.opened_at < breaker.cooldown_seconds
        )

    def breaker(self, route: Route) -> Breaker:
        return self._breakers.setdefault(route.route_id, Breaker())

    async def resolve(self, model: str) -> tuple[str, str]:
        """Split ``alias@version`` into the alias and its stage. No version means the promoted one."""
        alias, _, version = model.partition("@")
        if not version:
            return alias, "promoted"
        stage = await self._pool.fetchval(
            "SELECT stage FROM gateway.model_routes WHERE model = $1 AND version = $2 LIMIT 1", alias, version
        )
        return alias, stage or "unknown"

    async def routes(self, model: str, providers: list[str]) -> list[Route]:
        """Enabled routes for the model, limited to providers the policy found eligible."""
        alias, _, version = model.partition("@")
        try:
            records = await self._pool.fetch(
                "SELECT route_id, model, version, provider, upstream_model, stage, input_usd_per_mtok::float8,"
                " output_usd_per_mtok::float8 FROM gateway.model_routes WHERE model = $1 AND enabled"
                " AND provider = ANY($2) AND (($3 <> '' AND version = $3 AND stage <> 'retired')"
                " OR ($3 = '' AND stage = 'promoted')) ORDER BY priority, route_id",
                alias,
                providers,
                version,
            )
        except (asyncpg.PostgresError, asyncpg.InterfaceError, OSError) as exc:
            raise DependencyUnavailable("model route catalog is unavailable") from exc
        return [Route(**dict(record)) for record in records]

    def _arguments(self, route: Route, request: dict[str, Any]) -> dict[str, Any]:
        config = self._providers[route.provider]
        arguments = {
            **request,
            "model": f"{config['litellm_prefix']}/{route.upstream_model}",
            "timeout": self._settings.provider_timeout_seconds,
            "num_retries": 0,  # retries are this module's job, across routes
        }
        if "api_base" in config:
            # The mock provider ignores the key; the client library insists on one.
            arguments |= {"api_base": config["api_base"], "api_key": "synthetic-not-a-secret"}
        if secret := config.get("api_key_secret"):
            arguments["api_key"] = getattr(self._settings, secret).get_secret_value()
        for key in ("vertex_project", "vertex_location"):
            if config.get(key):
                arguments[key] = config[key]
        return arguments

    def _observe(self, route: Route, outcome: str) -> None:
        breaker = self.breaker(route)
        if outcome == "client_error":
            breaker.probing = False  # says nothing about provider health; free the probe slot
        else:
            breaker.record(outcome == "success")
        metrics.PROVIDER_ATTEMPTS.labels(route.provider, route.route_id, outcome).inc()
        metrics.CIRCUIT_OPEN.labels(route.provider, route.route_id).set(int(breaker.is_open))

    async def _attempt(self, route: Route, request: dict[str, Any]) -> Any:
        with tracer.start_as_current_span("provider.call") as span:
            span.set_attributes(
                {
                    "gen_ai.system": route.provider,
                    "gen_ai.request.model": route.upstream_model,
                    "lsk.route": route.route_id,
                    "lsk.model_version": route.version,
                }
            )
            try:
                async with asyncio.timeout(self._settings.provider_timeout_seconds):
                    response = await litellm.acompletion(**self._arguments(route, request))
            except _CLIENT_ERRORS as exc:
                self._observe(route, "client_error")
                raise ProviderFailure("the model provider rejected the request") from exc
            except (TimeoutError, litellm.Timeout) as exc:
                self._observe(route, "timeout")
                span.set_attribute("error.type", "timeout")
                raise ProviderFailure("model provider timed out") from exc
            except Exception as exc:
                # LiteLLM maps provider faults onto many exception types; all mean "try elsewhere".
                self._observe(route, "error")
                span.set_attribute("error.type", type(exc).__name__)
                raise ProviderFailure("model provider is unavailable") from exc
        return response

    async def open(self, routes: list[Route], request: dict[str, Any]) -> tuple[Route, Any]:
        """Return the first route that answers. Failover happens only before any output is released."""
        failure: ProviderFailure | None = None
        for route in routes:
            if not self.breaker(route).allow():
                metrics.PROVIDER_ATTEMPTS.labels(route.provider, route.route_id, "short_circuited").inc()
                continue
            try:
                response = await self._attempt(route, request)
            except ProviderFailure as exc:
                logger.warning("provider attempt failed", extra={"route": route.route_id, "cause": exc.message})
                failure = exc
                continue
            if not request.get("stream"):
                self._observe(route, "success")
            return route, response
        raise failure or DependencyUnavailable("no healthy model route is available")

    async def complete(self, routes: list[Route], request: dict[str, Any]) -> Completion:
        route, response = await self.open(routes, request)
        choice, usage = response.choices[0], response.usage
        calls = [
            {
                "id": call.id,
                "type": "function",
                "function": {"name": call.function.name, "arguments": call.function.arguments},
            }
            for call in (choice.message.tool_calls or [])
        ]
        return Completion(
            route=route,
            text=choice.message.content or "",
            tool_calls=calls,
            finish_reason=choice.finish_reason or "stop",
            input_tokens=usage.prompt_tokens,
            output_tokens=usage.completion_tokens,
        )

    async def stream(self, route: Route, response: Any, usage: dict[str, int]) -> AsyncIterator[str]:
        """Yield text deltas; record the provider's own usage figures when it sends them."""
        watch = Stopwatch()
        try:
            async with asyncio.timeout(self._settings.provider_timeout_seconds * 3):
                async for chunk in response:
                    if getattr(chunk, "usage", None):
                        usage["input"], usage["output"] = chunk.usage.prompt_tokens, chunk.usage.completion_tokens
                    if chunk.choices and chunk.choices[0].delta.content:
                        yield chunk.choices[0].delta.content
        except Exception as exc:
            self._observe(route, "timeout" if isinstance(exc, TimeoutError) else "error")
            logger.warning("provider stream failed", extra={"route": route.route_id, "seconds": watch.seconds})
            raise ProviderFailure("model provider stream was interrupted") from exc
        self._observe(route, "success")
