"""Anthropic Messages API adapter (normalized to OpenAI-compatible shapes)."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any

import httpx

from .base import ProviderAdapter, ProviderError, map_finish_reason, normalize_chunk


class AnthropicAdapter(ProviderAdapter):
    kind = "anthropic"

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "anthropic-version": self.config.get("anthropic_version", "2023-06-01"),
        }
        if self.api_key:
            headers["x-api-key"] = self.api_key
        extra = self.config.get("headers")
        if isinstance(extra, dict):
            headers.update({str(k): str(v) for k, v in extra.items()})
        return headers

    def _payload(self, payload: dict[str, Any]) -> dict[str, Any]:
        system_parts: list[str] = []
        messages: list[dict[str, Any]] = []
        for message in payload.get("messages", []):
            role = message.get("role", "user")
            content = message.get("content", "")
            if isinstance(content, list):
                content = "".join(
                    part.get("text", "") for part in content if isinstance(part, dict) and part.get("type") == "text"
                )
            if role in {"system", "developer"}:
                system_parts.append(str(content))
                continue
            messages.append({"role": "assistant" if role == "assistant" else "user", "content": content})
        body: dict[str, Any] = {
            "model": payload.get("model"),
            "messages": messages,
            "max_tokens": payload.get("max_tokens") or self.config.get("max_tokens", 1024),
        }
        if system_parts:
            body["system"] = "\n\n".join(system_parts)
        for key in ("temperature", "top_p", "stop"):
            if payload.get(key) is not None:
                body["stop_sequences" if key == "stop" else key] = payload[key]
        if payload.get("tools"):
            body["tools"] = [_convert_tool(tool) for tool in payload["tools"]]
        return body

    async def chat(self, payload: dict[str, Any]) -> dict[str, Any]:
        body = self._payload(payload)
        model = payload.get("model", "unknown")
        url = f"{self.base_url}/v1/messages"
        try:
            async with self.client() as client:
                response = await client.post(url, headers=self._headers(), json=body)
        except httpx.TimeoutException as exc:
            raise ProviderError(f"{self.name}: request timed out", status_code=504, retryable=True) from exc
        except httpx.HTTPError as exc:
            raise ProviderError(f"{self.name}: connection error: {exc}", status_code=502, retryable=True) from exc
        if response.status_code >= 400:
            raise ProviderError(
                f"{self.name} returned {response.status_code}: {_safe_detail(response)}",
                status_code=response.status_code if response.status_code in {429, 400, 401, 403, 404} else 502,
                retryable=response.status_code in {429, 500, 502, 503, 504},
            )
        data = response.json()
        text = "".join(
            block.get("text", "") for block in data.get("content", []) if isinstance(block, dict) and block.get("type") == "text"
        )
        return {
            "id": data.get("id", "msg_anthropic"),
            "object": "chat.completion",
            "model": data.get("model", model),
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": text},
                    "finish_reason": map_finish_reason(data.get("stop_reason")),
                }
            ],
            "usage": {
                "prompt_tokens": data.get("usage", {}).get("input_tokens", 0),
                "completion_tokens": data.get("usage", {}).get("output_tokens", 0),
                "total_tokens": data.get("usage", {}).get("input_tokens", 0) + data.get("usage", {}).get("output_tokens", 0),
            },
        }

    async def stream_chat(self, payload: dict[str, Any]) -> AsyncIterator[dict[str, Any]]:
        body = self._payload(payload)
        body["stream"] = True
        model = payload.get("model", "unknown")
        url = f"{self.base_url}/v1/messages"
        try:
            async with self.client() as client:
                async with client.stream("POST", url, headers=self._headers(), json=body) as response:
                    if response.status_code >= 400:
                        raw = await response.aread()
                        raise ProviderError(
                            f"{self.name} returned {response.status_code}: {raw.decode('utf-8', 'replace')[:300]}",
                            status_code=response.status_code if response.status_code in {429, 400, 401, 403, 404} else 502,
                            retryable=response.status_code in {429, 500, 502, 503, 504},
                        )
                    started = False
                    async for line in response.aiter_lines():
                        if not line or not line.startswith("data:"):
                            continue
                        raw = line[5:].strip()
                        try:
                            event = json.loads(raw)
                        except json.JSONDecodeError:
                            continue
                        event_type = event.get("type")
                        if event_type == "message_start":
                            model = event.get("message", {}).get("model", model)
                            if not started:
                                started = True
                                yield normalize_chunk(model=model, role="assistant")
                        elif event_type == "content_block_delta":
                            delta = event.get("delta", {})
                            if delta.get("type") == "text_delta" and delta.get("text"):
                                yield normalize_chunk(model=model, content=delta["text"])
                        elif event_type == "message_delta":
                            finish = map_finish_reason(event.get("delta", {}).get("stop_reason"))
                            usage = event.get("usage")
                            usage_payload = None
                            if usage:
                                usage_payload = {
                                    "prompt_tokens": usage.get("input_tokens", 0),
                                    "completion_tokens": usage.get("output_tokens", 0),
                                    "total_tokens": usage.get("input_tokens", 0) + usage.get("output_tokens", 0),
                                }
                            yield normalize_chunk(model=model, finish_reason=finish or "stop", usage=usage_payload)
                        elif event_type == "message_stop":
                            break
        except httpx.TimeoutException as exc:
            raise ProviderError(f"{self.name}: stream timed out", status_code=504, retryable=True) from exc
        except httpx.HTTPError as exc:
            raise ProviderError(f"{self.name}: stream connection error: {exc}", status_code=502, retryable=True) from exc

    async def list_models(self) -> list[str]:
        try:
            async with self.client(timeout=min(self.timeout, 15.0)) as client:
                response = await client.get(f"{self.base_url}/v1/models", headers=self._headers())
        except httpx.HTTPError as exc:
            raise ProviderError(f"{self.name}: connection error: {exc}", status_code=502) from exc
        if response.status_code >= 400:
            raise ProviderError(f"{self.name} returned {response.status_code}: {_safe_detail(response)}", status_code=502)
        data = response.json()
        return sorted({str(item.get("id")) for item in data.get("data", []) if isinstance(item, dict) and item.get("id")})


def _convert_tool(tool: dict[str, Any]) -> dict[str, Any]:
    function = tool.get("function", tool)
    return {
        "name": function.get("name", "tool"),
        "description": function.get("description", ""),
        "input_schema": function.get("parameters", {"type": "object", "properties": {}}),
    }


def _safe_detail(response: httpx.Response) -> str:
    try:
        data = response.json()
        error = data.get("error", data)
        if isinstance(error, dict):
            return str(error.get("message", error))[:300]
        return str(error)[:300]
    except Exception:  # noqa: BLE001
        return response.text[:300]
