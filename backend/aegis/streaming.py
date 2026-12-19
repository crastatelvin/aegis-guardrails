"""Streaming holdback buffer used for incremental output moderation."""

from __future__ import annotations


class HoldbackBuffer:
    """Holds back a configurable tail of streamed text until it can be scanned.

    The caller feeds deltas and receives only text that is at least
    ``holdback_chars`` behind the stream head. Before forwarding any released
    text, the caller must scan the confirmed window using the output rails.
    """

    def __init__(self, holdback_chars: int = 256) -> None:
        self.holdback_chars = max(0, holdback_chars)
        self._pending = ""
        self.total_fed = 0
        self.total_released = 0

    @property
    def pending(self) -> str:
        return self._pending

    def feed(self, delta: str) -> str:
        if not delta:
            return ""
        self.total_fed += len(delta)
        self._pending += delta
        if len(self._pending) > self.holdback_chars:
            release_len = len(self._pending) - self.holdback_chars
            released = self._pending[:release_len]
            self._pending = self._pending[release_len:]
            self.total_released += len(released)
            return released
        return ""

    def flush(self) -> str:
        released = self._pending
        self._pending = ""
        self.total_released += len(released)
        return released

    def reset(self) -> None:
        self._pending = ""
        self.total_fed = 0
        self.total_released = 0
