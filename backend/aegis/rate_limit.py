"""Rate limiting with an in-memory implementation and optional Redis backend."""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict, deque
from dataclasses import dataclass

from .config import get_settings


@dataclass
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    retry_after: int

    def headers(self) -> dict[str, str]:
        headers = {
            "X-RateLimit-Limit": str(self.limit),
            "X-RateLimit-Remaining": str(max(self.remaining, 0)),
        }
        if not self.allowed:
            headers["Retry-After"] = str(self.retry_after)
        return headers


class InMemoryRateLimiter:
    def __init__(self, window_seconds: int = 60) -> None:
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = asyncio.Lock()

    async def check(self, key: str, limit: int, window_seconds: int | None = None) -> RateLimitResult:
        window = window_seconds or self.window_seconds
        now = time.monotonic()
        async with self._lock:
            bucket = self._buckets[key]
            cutoff = now - window
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = int(max(1, window - (now - bucket[0])))
                return RateLimitResult(False, limit, 0, retry_after)
            bucket.append(now)
            return RateLimitResult(True, limit, limit - len(bucket), 0)

    def reset(self) -> None:
        self._buckets.clear()


class RedisRateLimiter:
    """Sliding-window limiter stored in Redis.

    Keys are scoped by tenant/key. Falls back to in-memory on Redis failure
    (degraded rate limiting is logged by the gateway).
    """

    def __init__(self, redis_url: str) -> None:
        import redis.asyncio as aioredis  # local import: optional dependency at runtime

        self._redis = aioredis.from_url(redis_url, decode_responses=True)
        self._fallback = InMemoryRateLimiter()

    async def check(self, key: str, limit: int, window_seconds: int | None = None) -> RateLimitResult:
        window = window_seconds or 60
        now = time.time()
        redis_key = f"aegis:rl:{key}"
        try:
            async with self._redis.pipeline(transaction=True) as pipe:
                pipe.zremrangebyscore(redis_key, 0, now - window)
                pipe.zcard(redis_key)
                pipe.zadd(redis_key, {f"{now}:{id(object())}": now})
                pipe.expire(redis_key, window + 5)
                _, count, _, _ = await pipe.execute()
            if int(count) >= limit:
                retry = int(max(1, window - (now - (now - window))))
                return RateLimitResult(False, limit, 0, retry)
            return RateLimitResult(True, limit, max(0, limit - int(count) - 1), 0)
        except Exception:
            return await self._fallback.check(key, limit, window)


_limiter: InMemoryRateLimiter | RedisRateLimiter | None = None


def get_rate_limiter() -> InMemoryRateLimiter | RedisRateLimiter:
    global _limiter
    if _limiter is None:
        settings = get_settings()
        _limiter = RedisRateLimiter(settings.redis_url) if settings.redis_url else InMemoryRateLimiter()
    return _limiter


def reset_rate_limiter() -> None:
    global _limiter
    _limiter = None
