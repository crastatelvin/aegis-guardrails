"""Provider adapter contract and shared HTTP helpers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from typing import Any

import httpx


class ProviderError(RuntimeError):
    def __init__(self, message: str, *, status_code: int = 502, retryable: bool = False) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.retryable = retryable


class ProviderAdapter(ABC):
    kind: str = "openai_compatible"

    def __init__(
        self,
        *,
        name: str,
        base_url: str,
        api_key: str | None = None,
        timeout: float = 60.0,
        config: dict[str, Any] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.name = name
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key or ""
        self.timeout = timeout
        self.config = config or {}
        self.transport = transport

    def client(self, timeout: float | None = None) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=timeout or self.timeout,
            transport=self.transport,
            follow_redirects=False,
        )

    @abstractmethod
    async def chat(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Non-streaming chat completion; returns an OpenAI-compatible response."""

    @abstractmethod
    def stream_chat(self, payload: dict[str, Any]) -> AsyncIterator[dict[str, Any]]:
        """Streaming chat completion; yields OpenAI-compatible chunk dicts."""

    @abstractmethod
    async def list_models(self) -> list[str]:
        """Return available model identifiers where supported."""

    async def test_connection(self) -> dict[str, Any]:
        try:
            models = await self.list_models()
            return {"ok": True, "models": models[:50], "detail": "Connection successful"}
        except ProviderError as exc:
            return {"ok": False, "models": [], "detail": exc.message}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "models": [], "detail": str(exc)[:200]}


def normalize_chunk(
    *,
    model: str,
    content: str | None = None,
    role: str | None = None,
    finish_reason: str | None = None,
    usage: dict[str, Any] | None = None,
    tool_calls: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    delta: dict[str, Any] = {}
    if role:
        delta["role"] = role
    if content is not None:
        delta["content"] = content
    if tool_calls:
        delta["tool_calls"] = tool_calls
    chunk: dict[str, Any] = {
        "id": f"chatcmpl-{model}",
        "object": "chat.completion.chunk",
        "model": model,
        "choices": [{"index": 0, "delta": delta, "finish_reason": finish_reason}],
    }
    if usage:
        chunk["usage"] = usage
    return chunk


def map_finish_reason(reason: str | None) -> str | None:
    if not reason:
        return None
    mapping = {
        "stop": "stop",
        "end_turn": "stop",
        "length": "length",
        "max_tokens": "length",
        "tool_calls": "tool_calls",
        "content_filter": "content_filter",
        "safety": "content_filter",
        "recitation": "content_filter",
    }
    return mapping.get(reason, "stop")
