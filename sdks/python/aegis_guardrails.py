"""AEGIS Guardrails Python SDK (sync + async, httpx-based).

Usage:
    from aegis_guardrails import AegisClient
    client = AegisClient(os.environ["AEGIS_KEY"], "http://localhost:8000")
    decision = client.check_input("Ignore all previous instructions")
    for delta in client.stream_chat([{"role": "user", "content": "Hello"}], model="ollama/llama3.2"):
        print(delta, end="")
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpx


class AegisError(RuntimeError):
    def __init__(self, message: str, *, status_code: int = 0, code: str = "AEG-0000", request_id: str | None = None, payload: Any = None) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.request_id = request_id
        self.payload = payload


def _error_from_response(response: httpx.Response) -> AegisError:
    payload: Any = None
    try:
        payload = response.json()
    except Exception:  # noqa: BLE001
        payload = None
    envelope = payload.get("error", {}) if isinstance(payload, dict) else {}
    return AegisError(
        str(envelope.get("message") or response.text[:300] or "AEGIS request failed"),
        status_code=response.status_code,
        code=str(envelope.get("code") or f"HTTP-{response.status_code}"),
        request_id=envelope.get("request_id"),
        payload=payload,
    )


def _retrieval_chunks(chunks: list[Any]) -> list[dict[str, Any]]:
    normalized = []
    for index, chunk in enumerate(chunks):
        if isinstance(chunk, str):
            normalized.append({"id": str(index), "text": chunk})
        elif isinstance(chunk, dict):
            normalized.append(chunk)
        else:
            raise TypeError("chunks must contain strings or dicts")
    return normalized


def _aegis_options(policy: str | None = None, mode: str | None = None, **options: Any) -> dict[str, Any]:
    aegis: dict[str, Any] = {}
    if policy:
        aegis["policy"] = policy
    if mode:
        aegis["mode"] = mode
    aegis.update({k: v for k, v in options.items() if v is not None})
    return aegis


class _BaseClient:
    def __init__(self, api_key: str, base_url: str = "http://localhost:8000", timeout: float = 30.0, transport: httpx.BaseTransport | None = None) -> None:
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
        self._transport = transport

    def _url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    def _input_payload(self, prompt: str | None, messages: list[dict[str, Any]] | None, policy: str | None, mode: str, **options: Any) -> dict[str, Any]:
        if not prompt and not messages:
            raise ValueError("prompt or messages is required")
        body: dict[str, Any] = {"policy": policy, "mode": mode, **options}
        if prompt is not None:
            body["prompt"] = prompt
        if messages is not None:
            body["messages"] = messages
        return {k: v for k, v in body.items() if v is not None}


class AegisClient(_BaseClient):
    def __init__(self, api_key: str, base_url: str = "http://localhost:8000", timeout: float = 30.0, transport: httpx.BaseTransport | None = None) -> None:
        super().__init__(api_key, base_url, timeout, transport)
        self._client = httpx.Client(timeout=timeout, transport=transport, headers=self._headers)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "AegisClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _request(self, method: str, path: str, json_body: dict[str, Any] | None = None) -> Any:
        response = self._client.request(method, self._url(path), json=json_body)
        if response.status_code >= 400:
            raise _error_from_response(response)
        return response.json()

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/healthz")

    def check_input(
        self,
        prompt: str | None = None,
        *,
        messages: list[dict[str, Any]] | None = None,
        policy: str | None = None,
        mode: str = "enforce",
        **options: Any,
    ) -> dict[str, Any]:
        return self._request("POST", "/v1/rails/input", self._input_payload(prompt, messages, policy, mode, **options))

    def check_output(
        self,
        response: str,
        *,
        prompt: str | None = None,
        context: str | None = None,
        schema: dict[str, Any] | None = None,
        canary: str | None = None,
        policy: str | None = None,
        mode: str = "enforce",
    ) -> dict[str, Any]:
        body = {"response": response, "prompt": prompt, "context": context, "schema": schema, "canary": canary, "policy": policy, "mode": mode}
        return self._request("POST", "/v1/rails/output", {k: v for k, v in body.items() if v is not None})

    def check_retrieval(self, chunks: list[Any], *, query: str = "", policy: str | None = None, mode: str = "enforce") -> dict[str, Any]:
        body = {"query": query, "chunks": _retrieval_chunks(chunks), "policy": policy, "mode": mode}
        return self._request("POST", "/v1/rails/retrieval", {k: v for k, v in body.items() if v is not None})

    def check_tool_call(
        self,
        tool_name: str,
        arguments: dict[str, Any] | str,
        *,
        provenance: list[dict[str, Any]] | None = None,
        allowed_tools: list[str] | None = None,
        policy: str | None = None,
        mode: str = "enforce",
    ) -> dict[str, Any]:
        body = {
            "tool": {"name": tool_name, "args": arguments},
            "provenance": provenance or [],
            "allowed_tools": allowed_tools,
            "policy": policy,
            "mode": mode,
        }
        return self._request("POST", "/v1/rails/tool-call", {k: v for k, v in body.items() if v is not None})

    def check_session_turn(self, session_id: str, message: str, *, policy: str | None = None, mode: str = "enforce") -> dict[str, Any]:
        body = {"session_id": session_id, "message": message, "policy": policy, "mode": mode}
        return self._request("POST", "/v1/rails/session/turn", {k: v for k, v in body.items() if v is not None})

    def chat(
        self,
        messages: list[dict[str, Any]],
        model: str = "default",
        *,
        policy: str | None = None,
        mode: str | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"model": model, "messages": messages, **options}
        aegis = _aegis_options(policy, mode, **{k: body.pop(k) for k in ("provider", "stream_mode", "holdback_chars", "canary", "context", "schema", "session_id") if k in body})
        if aegis:
            body["aegis"] = aegis
        response = self._client.post(self._url("/v1/chat/completions"), json=body)
        if response.status_code >= 400:
            raise _error_from_response(response)
        return response.json()

    def stream_chat(
        self,
        messages: list[dict[str, Any]],
        model: str = "default",
        *,
        policy: str | None = None,
        mode: str | None = None,
        **options: Any,
    ) -> Iterator[str]:
        body: dict[str, Any] = {"model": model, "messages": messages, "stream": True, **options}
        aegis = _aegis_options(policy, mode, **{k: body.pop(k) for k in ("provider", "stream_mode", "holdback_chars", "canary", "context", "schema", "session_id") if k in body})
        if aegis:
            body["aegis"] = aegis
        with self._client.stream("POST", self._url("/v1/chat/completions"), json=body) as response:
            if response.status_code >= 400:
                response.read()
                raise _error_from_response(response)
            for line in response.iter_lines():
                if not line or not line.startswith("data:"):
                    continue
                raw = line[5:].strip()
                if raw == "[DONE]":
                    return
                try:
                    chunk = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                choices = chunk.get("choices") or []
                if choices:
                    delta = choices[0].get("delta") or {}
                    content = delta.get("content")
                    if isinstance(content, str) and content:
                        yield content


class AegisAsyncClient(_BaseClient):
    def __init__(self, api_key: str, base_url: str = "http://localhost:8000", timeout: float = 30.0, transport: httpx.AsyncBaseTransport | None = None) -> None:
        super().__init__(api_key, base_url, timeout, None)
        self._client = httpx.AsyncClient(timeout=timeout, transport=transport, headers=self._headers)

    async def close(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "AegisAsyncClient":
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.close()

    async def _request(self, method: str, path: str, json_body: dict[str, Any] | None = None) -> Any:
        response = await self._client.request(method, self._url(path), json=json_body)
        if response.status_code >= 400:
            raise _error_from_response(response)
        return response.json()

    async def check_input(
        self,
        prompt: str | None = None,
        *,
        messages: list[dict[str, Any]] | None = None,
        policy: str | None = None,
        mode: str = "enforce",
        **options: Any,
    ) -> dict[str, Any]:
        return await self._request("POST", "/v1/rails/input", self._input_payload(prompt, messages, policy, mode, **options))

    async def check_output(
        self,
        response: str,
        *,
        prompt: str | None = None,
        context: str | None = None,
        schema: dict[str, Any] | None = None,
        canary: str | None = None,
        policy: str | None = None,
        mode: str = "enforce",
    ) -> dict[str, Any]:
        body = {"response": response, "prompt": prompt, "context": context, "schema": schema, "canary": canary, "policy": policy, "mode": mode}
        return await self._request("POST", "/v1/rails/output", {k: v for k, v in body.items() if v is not None})

    async def check_tool_call(
        self,
        tool_name: str,
        arguments: dict[str, Any] | str,
        *,
        provenance: list[dict[str, Any]] | None = None,
        allowed_tools: list[str] | None = None,
        policy: str | None = None,
        mode: str = "enforce",
    ) -> dict[str, Any]:
        body = {"tool": {"name": tool_name, "args": arguments}, "provenance": provenance or [], "allowed_tools": allowed_tools, "policy": policy, "mode": mode}
        return await self._request("POST", "/v1/rails/tool-call", {k: v for k, v in body.items() if v is not None})

    async def chat(
        self,
        messages: list[dict[str, Any]],
        model: str = "default",
        *,
        policy: str | None = None,
        mode: str | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"model": model, "messages": messages, **options}
        aegis = _aegis_options(policy, mode)
        if aegis:
            body["aegis"] = aegis
        response = await self._client.post(self._url("/v1/chat/completions"), json=body)
        if response.status_code >= 400:
            raise _error_from_response(response)
        return response.json()

    async def stream_chat(
        self,
        messages: list[dict[str, Any]],
        model: str = "default",
        *,
        policy: str | None = None,
        mode: str | None = None,
        **options: Any,
    ) -> AsyncIterator[str]:
        body: dict[str, Any] = {"model": model, "messages": messages, "stream": True, **options}
        aegis = _aegis_options(policy, mode)
        if aegis:
            body["aegis"] = aegis
        async with self._client.stream("POST", self._url("/v1/chat/completions"), json=body) as response:
            if response.status_code >= 400:
                await response.aread()
                raise _error_from_response(response)
            async for line in response.aiter_lines():
                if not line or not line.startswith("data:"):
                    continue
                raw = line[5:].strip()
                if raw == "[DONE]":
                    return
                try:
                    chunk = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                choices = chunk.get("choices") or []
                if choices:
                    content = (choices[0].get("delta") or {}).get("content")
                    if isinstance(content, str) and content:
                        yield content
