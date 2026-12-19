"""Decision cache with Redis backend and in-memory TTL/LRU fallback."""

from __future__ import annotations

import hashlib
import json
import time
from collections import OrderedDict
from typing import Any

from .config import get_settings


def _memory_store() -> tuple[OrderedDict[str, tuple[float, str]], int]:
    return _MEMORY, get_settings().cache_max_entries


_MEMORY: OrderedDict[str, tuple[float, str]] = OrderedDict()


def build_decision_cache_key(
    *,
    tenant_id: str,
    app_id: str,
    rail: str,
    text: str,
    policy_sha256: str,
    detector_signature: str,
    mode: str,
    schema: dict[str, Any] | None = None,
    system_prompt: str | None = None,
    context_text: str | None = None,
    trust: str = "user",
    source: str = "user",
) -> str:
    payload = {
        "tenant": tenant_id,
        "app": app_id,
        "rail": rail,
        "text": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "policy": policy_sha256,
        "detectors": detector_signature,
        "mode": mode,
        "schema": hashlib.sha256(json.dumps(schema, sort_keys=True, default=str).encode()).hexdigest() if schema else "",
        "system": hashlib.sha256((system_prompt or "").encode()).hexdigest(),
        "context": hashlib.sha256((context_text or "").encode()).hexdigest(),
        "trust": trust,
        "source": source,
    }
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    return f"aegis:cache:{tenant_id}:{digest}"


class DecisionCache:
    def __init__(self) -> None:
        self._redis_client: Any | None = None
        self._redis_checked = False
        self.hits = 0
        self.misses = 0
        self.errors = 0

    def _redis(self) -> Any | None:
        if self._redis_checked:
            return self._redis_client
        self._redis_checked = True
        url = get_settings().redis_url
        if not url:
            return None
        try:
            import redis.asyncio as aioredis

            self._redis_client = aioredis.from_url(url, decode_responses=True)
        except Exception:  # noqa: BLE001
            self._redis_client = None
        return self._redis_client

    async def get(self, key: str) -> str | None:
        redis_client = self._redis()
        if redis_client is not None:
            try:
                value = await redis_client.get(key)
                if value is not None:
                    self.hits += 1
                    return value
                self.misses += 1
                return None
            except Exception:  # noqa: BLE001
                self.errors += 1
        now = time.monotonic()
        entry = _MEMORY.get(key)
        if entry is None:
            self.misses += 1
            return None
        expires, value = entry
        if expires <= now:
            _MEMORY.pop(key, None)
            self.misses += 1
            return None
        _MEMORY.move_to_end(key)
        self.hits += 1
        return value

    async def set(self, key: str, value: str, ttl_seconds: int | None = None) -> None:
        ttl = ttl_seconds or get_settings().cache_ttl_seconds
        redis_client = self._redis()
        if redis_client is not None:
            try:
                await redis_client.setex(key, ttl, value)
                return
            except Exception:  # noqa: BLE001
                self.errors += 1
        memory, max_entries = _memory_store()
        memory[key] = (time.monotonic() + ttl, value)
        memory.move_to_end(key)
        while len(memory) > max_entries:
            memory.popitem(last=False)

    async def clear(self, tenant_id: str | None = None) -> None:
        memory, _ = _memory_store()
        prefix = f"aegis:cache:{tenant_id}:" if tenant_id else "aegis:cache:"
        for key in [k for k in list(memory) if k.startswith(prefix)]:
            memory.pop(key, None)
        redis_client = self._redis()
        if redis_client is not None:
            try:
                keys = [k async for k in redis_client.scan_iter(match=f"{prefix}*")]
                if keys:
                    await redis_client.delete(*keys)
            except Exception:  # noqa: BLE001
                self.errors += 1

    def stats(self) -> dict[str, Any]:
        memory, _ = _memory_store()
        return {
            "backend": "redis" if self._redis() is not None else "memory",
            "hits": self.hits,
            "misses": self.misses,
            "errors": self.errors,
            "entries": len(memory),
        }


_cache: DecisionCache | None = None


def get_decision_cache() -> DecisionCache:
    global _cache
    if _cache is None:
        _cache = DecisionCache()
    return _cache


def reset_decision_cache() -> None:
    global _cache
    _cache = None
    _MEMORY.clear()
