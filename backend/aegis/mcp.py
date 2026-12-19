"""Minimal MCP (Model Context Protocol) HTTP client and manifest utilities."""

from __future__ import annotations

import hashlib
import json
from typing import Any

import httpx


class McpError(RuntimeError):
    def __init__(self, message: str, *, status_code: int = 502) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def canonical_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    cleaned: list[dict[str, Any]] = []
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        cleaned.append(
            {
                "name": str(tool.get("name", "")),
                "description": str(tool.get("description", "")),
                "inputSchema": tool.get("inputSchema", tool.get("input_schema", {})),
            }
        )
    return sorted(cleaned, key=lambda item: item["name"])


def manifest_hash(tools: list[dict[str, Any]]) -> str:
    body = json.dumps(canonical_tools(tools), sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def extract_text_content(result: Any) -> str:
    if isinstance(result, str):
        return result
    if not isinstance(result, dict):
        return json.dumps(result, default=str)
    parts: list[str] = []
    content = result.get("content")
    if isinstance(content, list):
        for block in content:
            if isinstance(block, dict) and isinstance(block.get("text"), str):
                parts.append(block["text"])
            elif isinstance(block, str):
                parts.append(block)
    if parts:
        return "\n".join(parts)
    structured = result.get("structuredContent")
    if structured is not None:
        return json.dumps(structured, default=str)
    return json.dumps(result, default=str)


class McpHttpClient:
    """JSON-RPC over HTTP client for streamable MCP servers."""

    def __init__(
        self,
        url: str,
        *,
        api_key: str | None = None,
        timeout: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.url = url
        self.api_key = api_key
        self.timeout = timeout
        self.transport = transport
        self._counter = 0
        self._session_id: str | None = None

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        return headers

    async def _request(self, method: str, params: dict[str, Any] | None = None, *, notification: bool = False) -> Any:
        self._counter += 1
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        if not notification:
            payload["id"] = self._counter
        try:
            async with httpx.AsyncClient(timeout=self.timeout, transport=self.transport, follow_redirects=False) as client:
                response = await client.post(self.url, headers=self._headers(), json=payload)
        except httpx.TimeoutException as exc:
            raise McpError(f"MCP server timed out on {method}", status_code=504) from exc
        except httpx.HTTPError as exc:
            raise McpError(f"MCP server connection error: {exc}", status_code=502) from exc
        session_id = response.headers.get("mcp-session-id")
        if session_id:
            self._session_id = session_id
        if notification:
            return None
        if response.status_code >= 400:
            raise McpError(f"MCP server returned {response.status_code}: {response.text[:200]}", status_code=502)
        data = self._parse_body(response)
        if isinstance(data, dict) and data.get("error"):
            error = data["error"]
            message = error.get("message", str(error)) if isinstance(error, dict) else str(error)
            raise McpError(f"MCP error on {method}: {message}", status_code=502)
        return data.get("result") if isinstance(data, dict) else None

    @staticmethod
    def _parse_body(response: httpx.Response) -> Any:
        content_type = response.headers.get("content-type", "")
        if "text/event-stream" in content_type:
            last: Any = None
            for line in response.text.splitlines():
                if line.startswith("data:"):
                    raw = line[5:].strip()
                    if not raw:
                        continue
                    try:
                        parsed = json.loads(raw)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(parsed, dict) and ("result" in parsed or "error" in parsed):
                        last = parsed
            if last is None:
                raise McpError("MCP server returned an empty event stream")
            return last
        try:
            return response.json()
        except ValueError as exc:
            raise McpError("MCP server returned invalid JSON") from exc

    async def initialize(self) -> None:
        try:
            await self._request(
                "initialize",
                {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "aegis-guardrails", "version": "2.0.0"},
                },
            )
            await self._request("notifications/initialized", {}, notification=True)
        except McpError:
            # Many stateless MCP servers accept tools/list directly without a handshake.
            return

    async def list_tools(self) -> list[dict[str, Any]]:
        await self.initialize()
        result = await self._request("tools/list", {})
        tools = result.get("tools", []) if isinstance(result, dict) else []
        return [tool for tool in tools if isinstance(tool, dict) and tool.get("name")]

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        result = await self._request("tools/call", {"name": name, "arguments": arguments})
        return result if isinstance(result, dict) else {"content": [{"type": "text", "text": str(result)}]}
