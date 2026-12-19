"""OpenAI-compatible adapter: OpenAI, Groq, Mistral, DeepSeek, OpenRouter, Together,
xAI, Fireworks, Perplexity, Azure OpenAI, Ollama, vLLM, llama.cpp, LM Studio.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any

import httpx

from .base import ProviderAdapter, ProviderError


class OpenAICompatibleAdapter(ProviderAdapter):
    kind = "openai_compatible"

    def _headers(self) -> dict[str, str]:
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.kind == "azure_openai":
            if self.api_key:
                headers["api-key"] = self.api_key
        elif self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        extra = self.config.get("headers")
        if isinstance(extra, dict):
            headers.update({str(k): str(v) for k, v in extra.items()})
        return headers

    def _chat_url(self) -> str:
        url = f"{self.base_url}/chat/completions"
        if self.kind == "azure_openai":
            api_version = self.config.get("api_version", "2024-06-01")
            separator = "&" if "?" in url else "?"
            url = f"{url}{separator}api-version={api_version}"
        return url

    def _models_url(self) -> str:
        url = f"{self.base_url}/models"
        if self.kind == "azure_openai":
            api_version = self.config.get("api_version", "2024-06-01")
            url = f"{url}?api-version={api_version}"
        return url

    def _prepare_payload(self, payload: dict[str, Any]) -> dict[str, Any]:
        allowed = {
            "model",
            "messages",
            "temperature",
            "top_p",
            "max_tokens",
            "max_completion_tokens",
            "stop",
            "tools",
            "tool_choice",
            "response_format",
            "user",
            "frequency_penalty",
            "presence_penalty",
            "seed",
            "n",
            "logprobs",
        }
        body = {key: value for key, value in payload.items() if key in allowed and value is not None}
        extra = self.config.get("extra_body")
        if isinstance(extra, dict):
            body.update(extra)
        return body

    async def chat(self, payload: dict[str, Any]) -> dict[str, Any]:
        body = self._prepare_payload(payload)
        body["stream"] = False
        try:
            async with self.client() as client:
                response = await client.post(self._chat_url(), headers=self._headers(), json=body)
        except httpx.TimeoutException as exc:
            raise ProviderError(f"{self.name}: request timed out", status_code=504, retryable=True) from exc
        except httpx.HTTPError as exc:
            raise ProviderError(f"{self.name}: connection error: {exc}", status_code=502, retryable=True) from exc
        if response.status_code >= 400:
            detail = _safe_error_detail(response)
            raise ProviderError(
                f"{self.name} returned {response.status_code}: {detail}",
                status_code=response.status_code if response.status_code in {429, 400, 401, 403, 404} else 502,
                retryable=response.status_code in {429, 500, 502, 503, 504},
            )
        data = response.json()
        if "error" in data and not data.get("choices"):
            raise ProviderError(f"{self.name}: {data['error']}", status_code=502)
        return _normalize_response(data, payload.get("model", "unknown"))

    async def stream_chat(self, payload: dict[str, Any]) -> AsyncIterator[dict[str, Any]]:
        body = self._prepare_payload(payload)
        body["stream"] = True
        body.setdefault("stream_options", {"include_usage": True})
        model = payload.get("model", "unknown")
        try:
            async with self.client(timeout=self.timeout) as client:
                async with client.stream("POST", self._chat_url(), headers=self._headers(), json=body) as response:
                    if response.status_code >= 400:
                        raw = await response.aread()
                        raise ProviderError(
                            f"{self.name} returned {response.status_code}: {_safe_error_bytes(raw)}",
                            status_code=response.status_code if response.status_code in {429, 400, 401, 403, 404} else 502,
                            retryable=response.status_code in {429, 500, 502, 503, 504},
                        )
                    async for line in response.aiter_lines():
                        if not line or not line.startswith("data:"):
                            continue
                        raw = line[5:].strip()
                        if raw == "[DONE]":
                            break
                        try:
                            chunk = json.loads(raw)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(chunk, dict):
                            chunk.setdefault("model", model)
                            yield chunk
        except httpx.TimeoutException as exc:
            raise ProviderError(f"{self.name}: stream timed out", status_code=504, retryable=True) from exc
        except httpx.HTTPError as exc:
            raise ProviderError(f"{self.name}: stream connection error: {exc}", status_code=502, retryable=True) from exc

    async def list_models(self) -> list[str]:
        try:
            async with self.client(timeout=min(self.timeout, 15.0)) as client:
                response = await client.get(self._models_url(), headers=self._headers())
        except httpx.HTTPError as exc:
            raise ProviderError(f"{self.name}: connection error: {exc}", status_code=502) from exc
        if response.status_code >= 400:
            raise ProviderError(f"{self.name} returned {response.status_code}: {_safe_error_detail(response)}", status_code=502)
        data = response.json()
        models = data.get("data") if isinstance(data, dict) else None
        if isinstance(models, list):
            ids = [str(item.get("id")) for item in models if isinstance(item, dict) and item.get("id")]
            return sorted(set(ids))
        return []


def _normalize_response(data: dict[str, Any], model: str) -> dict[str, Any]:
    if "choices" in data:
        data.setdefault("model", model)
        data.setdefault("object", "chat.completion")
        return data
    # Some OpenAI-compatible servers return a bare message object in edge cases.
    if "message" in data:
        return {
            "id": data.get("id", "chatcmpl"),
            "object": "chat.completion",
            "model": model,
            "choices": [{"index": 0, "message": data["message"], "finish_reason": data.get("finish_reason", "stop")}],
            "usage": data.get("usage"),
        }
    return data


def _safe_error_detail(response: httpx.Response) -> str:
    try:
        data = response.json()
        if isinstance(data, dict):
            error = data.get("error")
            if isinstance(error, dict):
                return str(error.get("message", error))[:300]
            if error:
                return str(error)[:300]
            return str(data.get("message") or data)[:300]
    except Exception:  # noqa: BLE001
        pass
    return _safe_error_bytes(response.content)


def _safe_error_bytes(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")[:300]
    return text or "empty error body"
