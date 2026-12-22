"""Rate limits and token budgets in Redis.

Both are atomic Lua scripts, so concurrent requests on different replicas cannot
overshoot. If Redis cannot answer, the request is refused: spending without a
working limit is the failure this module exists to prevent.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import UTC, datetime

import asyncpg
from lsk_shared.errors import DependencyUnavailable, LimitExceeded
from redis.asyncio import Redis
from redis.exceptions import RedisError

# Token bucket. Returns {allowed, seconds until one token is available}.
_BUCKET = """
local capacity, rate, now = tonumber(ARGV[1]), tonumber(ARGV[1]) / 60, tonumber(ARGV[2])
local state = redis.call('HMGET', KEYS[1], 'tokens', 'at')
local tokens = math.min(capacity, (tonumber(state[1]) or capacity) + math.max(0, now - (tonumber(state[2]) or now)) * rate)
local allowed = tokens >= 1
if allowed then tokens = tokens - 1 end
redis.call('HSET', KEYS[1], 'tokens', tostring(tokens), 'at', tostring(now))
redis.call('EXPIRE', KEYS[1], 120)
return {allowed and 1 or 0, allowed and 0 or math.ceil((1 - tokens) / rate)}
"""

# Reserve the worst case before calling the provider; settle to actual use afterwards.
_RESERVE = """
local used = tonumber(redis.call('GET', KEYS[1]) or '0')
if used + tonumber(ARGV[1]) > tonumber(ARGV[2]) then return -1 end
redis.call('INCRBY', KEYS[1], ARGV[1])
redis.call('EXPIRE', KEYS[1], 172800)
return used + tonumber(ARGV[1])
"""


@dataclass(frozen=True)
class Usage:
    daily_tokens: int
    monthly_usd: float


class Limiter:
    def __init__(self, redis: Redis, pool: asyncpg.Pool) -> None:
        self._redis = redis
        self._pool = pool

    @staticmethod
    def _keys(tenant: str) -> tuple[str, str]:
        now = datetime.now(UTC)
        return f"lsk:tokens:{tenant}:{now:%Y%m%d}", f"lsk:spend:{tenant}:{now:%Y%m}"

    async def usage(self, tenant: str) -> Usage:
        """Current use. A missing key is rebuilt from Postgres, so a Redis restart cannot reset a budget."""
        day_key, month_key = self._keys(tenant)
        try:
            day, month = await self._redis.mget(day_key, month_key)
            if day is None or month is None:
                record = await self._pool.fetchrow(
                    "SELECT coalesce(sum(input_tokens + output_tokens)"
                    " FILTER (WHERE occurred_at >= date_trunc('day', now() AT TIME ZONE 'utc') AT TIME ZONE 'utc'), 0)"
                    " AS day, coalesce(sum(cost_usd), 0) AS month FROM gateway.usage_events WHERE tenant = $1"
                    " AND occurred_at >= date_trunc('month', now() AT TIME ZONE 'utc') AT TIME ZONE 'utc'",
                    tenant,
                )
                await self._redis.set(day_key, int(record["day"]), nx=True, ex=172_800)
                await self._redis.set(month_key, float(record["month"]), nx=True, ex=3_456_000)
                day, month = await self._redis.mget(day_key, month_key)
            return Usage(int(day or 0), float(month or 0))
        except (RedisError, OSError, asyncpg.PostgresError) as exc:
            raise DependencyUnavailable("usage limits cannot be verified; request refused") from exc

    async def take(self, application: str, tenant: str, per_minute: int) -> None:
        try:
            allowed, retry_after = await self._redis.eval(
                _BUCKET, 1, f"lsk:rate:{application}:{tenant}", per_minute, time.time()
            )
        except (RedisError, OSError) as exc:
            raise DependencyUnavailable("rate limit cannot be verified; request refused") from exc
        if not allowed:
            raise LimitExceeded("request rate limit exceeded", details={"retry_after": int(retry_after)})

    async def reserve(self, tenant: str, tokens: int, limit: int) -> None:
        try:
            result = await self._redis.eval(_RESERVE, 1, self._keys(tenant)[0], tokens, limit)
        except (RedisError, OSError) as exc:
            raise DependencyUnavailable("token budget cannot be verified; request refused") from exc
        if int(result) < 0:
            raise LimitExceeded("daily token budget exhausted for this tenant", details={"retry_after": 3600})

    async def settle(self, tenant: str, reserved: int, used: int, cost: float) -> None:
        day_key, month_key = self._keys(tenant)
        try:
            async with self._redis.pipeline(transaction=True) as pipe:
                pipe.incrby(day_key, used - reserved)
                pipe.incrbyfloat(month_key, cost)
                pipe.expire(month_key, 3_456_000)
                await pipe.execute()
        except (RedisError, OSError):
            # The reservation (an over-estimate) stays in place, which is the safe direction.
            return
