"""Google Gemini (Generative Language API) adapter, normalized to OpenAI shapes."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any

import httpx

from .base import ProviderAdapter, ProviderError, map_finish_reason, normalize_chunk


class GeminiAdapter(ProviderAdapter):
    kind = "gemini"

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["x-goog-api-key"] = self.api_key
        extra = self.config.get("headers")
        if isinstance(extra, dict):
            headers.update({str(k): str(v) for k, v in extra.items()})
        return headers

    def _body(self, payload: dict[str, Any]) -> dict[str, Any]:
        system_parts: list[str] = []
        contents: list[dict[str, Any]] = []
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
            contents.append({"role": "model" if role == "assistant" else "user", "parts": [{"text": str(content)}]})
        body: dict[str, Any] = {"contents": contents}
        generation: dict[str, Any] = {}
        if payload.get("temperature") is not None:
            generation["temperature"] = payload["temperature"]
        if payload.get("top_p") is not None:
            generation["topP"] = payload["top_p"]
        if payload.get("max_tokens") is not None:
            generation["maxOutputTokens"] = payload["max_tokens"]
        if payload.get("stop") is not None:
            stop = payload["stop"]
            generation["stopSequences"] = [stop] if isinstance(stop, str) else stop
        if generation:
            body["generationConfig"] = generation
        if system_parts:
            body["systemInstruction"] = {"parts": [{"text": "\n\n".join(system_parts)}]}
        if payload.get("response_format", {}).get("type") == "json_object":
            body.setdefault("generationConfig", {})["responseMimeType"] = "application/json"
        return body

    async def chat(self, payload: dict[str, Any]) -> dict[str, Any]:
        model = payload.get("model", "gemini-1.5-flash")
        url = f"{self.base_url}/v1beta/models/{model}:generateContent"
        try:
            async with self.client() as client:
                response = await client.post(url, headers=self._headers(), json=self._body(payload))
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
        candidates = data.get("candidates") or []
        text = ""
        finish = "stop"
        if candidates:
            parts = candidates[0].get("content", {}).get("parts", [])
            text = "".join(part.get("text", "") for part in parts if isinstance(part, dict))
            finish = map_finish_reason(candidates[0].get("finishReason")) or "stop"
        usage_raw = data.get("usageMetadata", {})
        prompt_tokens = usage_raw.get("promptTokenCount", 0)
        completion_tokens = usage_raw.get("candidatesTokenCount", 0)
        return {
            "id": data.get("responseId", "chatcmpl-gemini"),
            "object": "chat.completion",
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": text},
                    "finish_reason": finish,
                }
            ],
            "usage": {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": usage_raw.get("totalTokenCount", prompt_tokens + completion_tokens),
            },
        }

    async def stream_chat(self, payload: dict[str, Any]) -> AsyncIterator[dict[str, Any]]:
        model = payload.get("model", "gemini-1.5-flash")
        url = f"{self.base_url}/v1beta/models/{model}:streamGenerateContent?alt=sse"
        try:
            async with self.client() as client:
                async with client.stream("POST", url, headers=self._headers(), json=self._body(payload)) as response:
                    if response.status_code >= 400:
                        raw = await response.aread()
                        raise ProviderError(
                            f"{self.name} returned {response.status_code}: {raw.decode('utf-8', 'replace')[:300]}",
                            status_code=response.status_code if response.status_code in {429, 400, 401, 403, 404} else 502,
                            retryable=response.status_code in {429, 500, 502, 503, 504},
                        )
                    sent_role = False
                    async for line in response.aiter_lines():
                        if not line or not line.startswith("data:"):
                            continue
                        raw = line[5:].strip()
                        try:
                            event = json.loads(raw)
                        except json.JSONDecodeError:
                            continue
                        candidates = event.get("candidates") or []
                        if candidates:
                            parts = candidates[0].get("content", {}).get("parts", [])
                            text = "".join(part.get("text", "") for part in parts if isinstance(part, dict))
                            if not sent_role:
                                sent_role = True
                                yield normalize_chunk(model=model, role="assistant")
                            if text:
                                yield normalize_chunk(model=model, content=text)
                            finish = candidates[0].get("finishReason")
                            if finish:
                                yield normalize_chunk(model=model, finish_reason=map_finish_reason(finish))
        except httpx.TimeoutException as exc:
            raise ProviderError(f"{self.name}: stream timed out", status_code=504, retryable=True) from exc
        except httpx.HTTPError as exc:
            raise ProviderError(f"{self.name}: stream connection error: {exc}", status_code=502, retryable=True) from exc

    async def list_models(self) -> list[str]:
        try:
            async with self.client(timeout=min(self.timeout, 15.0)) as client:
                response = await client.get(f"{self.base_url}/v1beta/models", headers=self._headers())
        except httpx.HTTPError as exc:
            raise ProviderError(f"{self.name}: connection error: {exc}", status_code=502) from exc
        if response.status_code >= 400:
            raise ProviderError(f"{self.name} returned {response.status_code}: {_safe_detail(response)}", status_code=502)
        data = response.json()
        names = []
        for item in data.get("models", []):
            if isinstance(item, dict) and item.get("name"):
                names.append(str(item["name"]).removeprefix("models/"))
        return sorted(set(names))


def _safe_detail(response: httpx.Response) -> str:
    try:
        data = response.json()
        error = data.get("error", data)
        if isinstance(error, dict):
            return str(error.get("message", error))[:300]
        return str(error)[:300]
    except Exception:  # noqa: BLE001
        return response.text[:300]
