"""Block-rate circuit breaker to protect availability against false-positive spikes."""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any

from .config import get_settings


@dataclass
class BreakerDecision:
    tripped: bool
    downgrade: bool
    reason: str = ""
    block_ratio: float = 0.0
    requests_in_window: int = 0


@dataclass
class _TenantState:
    events: deque[tuple[float, bool]] = field(default_factory=deque)
    tripped_until: float = 0.0


class BlockRateBreaker:
    def __init__(self) -> None:
        self._states: dict[str, _TenantState] = defaultdict(_TenantState)
        self._lock = asyncio.Lock()

    async def record_and_check(self, tenant_id: str, would_block: bool) -> BreakerDecision:
        settings = get_settings()
        if not settings.breaker_enabled:
            return BreakerDecision(False, False)
        now = time.monotonic()
        window = max(5, settings.breaker_window_seconds)
        min_requests = max(2, settings.breaker_min_requests)
        threshold = min(max(settings.breaker_block_ratio, 0.05), 1.0)
        cooldown = max(1, settings.breaker_cooldown_seconds)
        async with self._lock:
            state = self._states[tenant_id]
            if state.tripped_until and now >= state.tripped_until:
                # Cooldown elapsed: reset the window and resume normal blocking.
                state.tripped_until = 0.0
                state.events.clear()
            cutoff = now - window
            while state.events and state.events[0][0] < cutoff:
                state.events.popleft()
            state.events.append((now, would_block))
            total = len(state.events)
            blocked = sum(1 for _, is_block in state.events if is_block)
            ratio = blocked / total if total else 0.0
            if state.tripped_until > now:
                return BreakerDecision(True, True, "breaker_open_cooldown", round(ratio, 3), total)
            if total >= min_requests and ratio >= threshold:
                state.tripped_until = now + cooldown
                return BreakerDecision(
                    True,
                    True,
                    f"block ratio {ratio:.0%} over {total} requests exceeded {threshold:.0%}",
                    round(ratio, 3),
                    total,
                )
            return BreakerDecision(False, False, block_ratio=round(ratio, 3), requests_in_window=total)

    async def status(self, tenant_id: str) -> dict[str, Any]:
        now = time.monotonic()
        async with self._lock:
            state = self._states.get(tenant_id)
            if state is None:
                return {"tripped": False, "cooldown_remaining_seconds": 0, "requests_in_window": 0, "block_ratio": 0.0}
            window = max(5, get_settings().breaker_window_seconds)
            cutoff = now - window
            while state.events and state.events[0][0] < cutoff:
                state.events.popleft()
            total = len(state.events)
            blocked = sum(1 for _, is_block in state.events if is_block)
            tripped = state.tripped_until > now
            return {
                "tripped": tripped,
                "cooldown_remaining_seconds": int(max(0, state.tripped_until - now)) if tripped else 0,
                "requests_in_window": total,
                "block_ratio": round(blocked / total, 3) if total else 0.0,
            }

    async def reset(self, tenant_id: str) -> None:
        async with self._lock:
            self._states.pop(tenant_id, None)

    async def force_trip(self, tenant_id: str, seconds: int = 60) -> None:
        async with self._lock:
            self._states[tenant_id].tripped_until = time.monotonic() + max(1, seconds)


_breaker: BlockRateBreaker | None = None


def get_breaker() -> BlockRateBreaker:
    global _breaker
    if _breaker is None:
        _breaker = BlockRateBreaker()
    return _breaker


def reset_breaker() -> None:
    global _breaker
    _breaker = None
