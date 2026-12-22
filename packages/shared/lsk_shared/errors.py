"""Platform exceptions, mapped to safe HTTP responses in one place."""

from __future__ import annotations

from typing import Any

import asyncpg
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError

# What a stopped or unreachable PostgreSQL or Redis looks like to a client.
INFRASTRUCTURE_ERRORS: tuple[type[Exception], ...] = (
    asyncpg.PostgresConnectionError,
    asyncpg.OperatorInterventionError,
    asyncpg.TooManyConnectionsError,
    asyncpg.InterfaceError,
    RedisConnectionError,
    RedisTimeoutError,
    ConnectionError,
    TimeoutError,
)


class PlatformError(Exception):
    """An expected failure whose message is safe to return to the caller."""

    status_code = 500
    code = "internal_error"

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}


class Unauthenticated(PlatformError):
    status_code, code = 401, "unauthenticated"


class Forbidden(PlatformError):
    status_code, code = 403, "forbidden"


class NotFound(PlatformError):
    status_code, code = 404, "not_found"


class Conflict(PlatformError):
    status_code, code = 409, "conflict"


class PayloadTooLarge(PlatformError):
    status_code, code = 413, "payload_too_large"


class Unprocessable(PlatformError):
    status_code, code = 422, "invalid_request"


class ContentBlocked(PlatformError):
    status_code, code = 400, "content_blocked"


class LimitExceeded(PlatformError):
    status_code, code = 429, "limit_exceeded"


class DependencyUnavailable(PlatformError):
    """A required dependency is down. Callers must treat this as a denial."""

    status_code, code = 503, "dependency_unavailable"


class InvalidModelOutput(PlatformError):
    """The provider answered, but the answer broke the requested schema and was withheld.

    422 rather than 5xx: the gateway did its job, so this must not count against its availability.
    """

    status_code, code = 422, "invalid_model_output"


class ProviderFailure(PlatformError):
    status_code, code = 502, "provider_failure"
