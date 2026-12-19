"""Provider presets, resolution, credential decryption, and failover routing."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import Provider as ProviderRow
from ..security import decrypt_value
from .anthropic import AnthropicAdapter
from .base import ProviderAdapter, ProviderError
from .gemini import GeminiAdapter
from .openai_compat import OpenAICompatibleAdapter

PRESETS: dict[str, dict[str, Any]] = {
    "openai": {
        "label": "OpenAI",
        "kind": "openai_compatible",
        "base_url": "https://api.openai.com/v1",
        "requires_key": True,
        "models": ["gpt-4o-mini", "gpt-4o", "gpt-4.1-mini", "o4-mini"],
    },
    "anthropic": {
        "label": "Anthropic",
        "kind": "anthropic",
        "base_url": "https://api.anthropic.com",
        "requires_key": True,
        "models": ["claude-sonnet-4-20250514", "claude-3-7-sonnet-latest", "claude-3-5-haiku-latest"],
    },
    "gemini": {
        "label": "Google Gemini",
        "kind": "gemini",
        "base_url": "https://generativelanguage.googleapis.com",
        "requires_key": True,
        "models": ["gemini-2.5-flash", "gemini-2.5-pro", "gemini-1.5-flash"],
    },
    "groq": {
        "label": "Groq",
        "kind": "openai_compatible",
        "base_url": "https://api.groq.com/openai/v1",
        "requires_key": True,
        "models": ["llama-3.1-8b-instant", "llama-3.3-70b-versatile"],
    },
    "mistral": {
        "label": "Mistral AI",
        "kind": "openai_compatible",
        "base_url": "https://api.mistral.ai/v1",
        "requires_key": True,
        "models": ["mistral-small-latest", "mistral-large-latest"],
    },
    "deepseek": {
        "label": "DeepSeek",
        "kind": "openai_compatible",
        "base_url": "https://api.deepseek.com/v1",
        "requires_key": True,
        "models": ["deepseek-chat", "deepseek-reasoner"],
    },
    "openrouter": {
        "label": "OpenRouter",
        "kind": "openai_compatible",
        "base_url": "https://openrouter.ai/api/v1",
        "requires_key": True,
        "models": ["openai/gpt-4o-mini", "anthropic/claude-3.5-sonnet"],
    },
    "together": {
        "label": "Together AI",
        "kind": "openai_compatible",
        "base_url": "https://api.together.xyz/v1",
        "requires_key": True,
        "models": ["meta-llama/Llama-3.3-70B-Instruct-Turbo"],
    },
    "xai": {
        "label": "xAI",
        "kind": "openai_compatible",
        "base_url": "https://api.x.ai/v1",
        "requires_key": True,
        "models": ["grok-2-latest", "grok-beta"],
    },
    "fireworks": {
        "label": "Fireworks AI",
        "kind": "openai_compatible",
        "base_url": "https://api.fireworks.ai/inference/v1",
        "requires_key": True,
        "models": ["accounts/fireworks/models/llama-v3p1-8b-instruct"],
    },
    "perplexity": {
        "label": "Perplexity",
        "kind": "openai_compatible",
        "base_url": "https://api.perplexity.ai",
        "requires_key": True,
        "models": ["sonar", "sonar-pro"],
    },
    "azure_openai": {
        "label": "Azure OpenAI",
        "kind": "azure_openai",
        "base_url": "",
        "requires_key": True,
        "models": ["gpt-4o-mini", "gpt-4o"],
    },
    "ollama": {
        "label": "Ollama (local)",
        "kind": "openai_compatible",
        "base_url": "http://localhost:11434/v1",
        "requires_key": False,
        "models": ["llama3.2", "qwen2.5", "mistral"],
    },
    "vllm": {
        "label": "vLLM (local/server)",
        "kind": "openai_compatible",
        "base_url": "http://localhost:8000/v1",
        "requires_key": False,
        "models": ["local-model"],
    },
    "llamacpp": {
        "label": "llama.cpp server (local)",
        "kind": "openai_compatible",
        "base_url": "http://localhost:8080/v1",
        "requires_key": False,
        "models": ["local-model"],
    },
    "lmstudio": {
        "label": "LM Studio (local)",
        "kind": "openai_compatible",
        "base_url": "http://localhost:1234/v1",
        "requires_key": False,
        "models": ["local-model"],
    },
    "custom": {
        "label": "Custom OpenAI-compatible",
        "kind": "openai_compatible",
        "base_url": "",
        "requires_key": False,
        "models": [],
    },
}


def get_presets() -> list[dict[str, Any]]:
    return [{"id": preset_id, **preset} for preset_id, preset in PRESETS.items()]


def make_adapter(
    *,
    name: str,
    kind: str,
    base_url: str | None,
    api_key: str | None,
    timeout: float = 60.0,
    config: dict[str, Any] | None = None,
) -> ProviderAdapter:
    resolved_kind = kind or "openai_compatible"
    if resolved_kind == "anthropic":
        return AnthropicAdapter(
            name=name,
            base_url=base_url or PRESETS["anthropic"]["base_url"],
            api_key=api_key,
            timeout=timeout,
            config=config,
        )
    if resolved_kind in {"gemini", "google"}:
        return GeminiAdapter(
            name=name,
            base_url=base_url or PRESETS["gemini"]["base_url"],
            api_key=api_key,
            timeout=timeout,
            config=config,
        )
    if resolved_kind in {"azure", "azure_openai"}:
        return OpenAICompatibleAdapter(
            name=name,
            base_url=base_url or "",
            api_key=api_key,
            timeout=timeout,
            config=config,
        )
    adapter = OpenAICompatibleAdapter(
        name=name,
        base_url=base_url or "http://localhost:11434/v1",
        api_key=api_key or ("ollama" if resolved_kind == "ollama" else ""),
        timeout=timeout,
        config=config,
    )
    adapter.kind = resolved_kind
    return adapter


def adapter_from_row(row: ProviderRow, tenant_id: str | None = None) -> ProviderAdapter:
    api_key = None
    if row.api_key_encrypted:
        try:
            api_key = decrypt_value(row.api_key_encrypted, purpose="provider", tenant_id=tenant_id or row.tenant_id)
        except Exception:
            api_key = None
    if not api_key and (row.config or {}).get("api_key"):
        api_key = str(row.config["api_key"])
    return make_adapter(
        name=row.name,
        kind=row.kind,
        base_url=row.base_url,
        api_key=api_key,
        timeout=row.timeout_seconds or 60.0,
        config=row.config or {},
    )


class ProviderRouter:
    def __init__(self, session: AsyncSession, tenant_id: str) -> None:
        self.session = session
        self.tenant_id = tenant_id

    async def rows(self, include_disabled: bool = False) -> list[ProviderRow]:
        query = select(ProviderRow).where(ProviderRow.tenant_id == self.tenant_id)
        if not include_disabled:
            query = query.where(ProviderRow.enabled.is_(True))
        query = query.order_by(ProviderRow.priority.asc(), ProviderRow.created_at.asc())
        return list((await self.session.execute(query)).scalars().all())

    async def candidate_rows(
        self, model: str, provider_hint: str | None = None
    ) -> list[tuple[ProviderRow, str]]:
        rows = await self.rows()
        if not rows:
            raise ProviderError(
                "No LLM provider is configured. Add one in Providers & Models.",
                status_code=400,
            )
        by_name = {row.name.lower(): row for row in rows}
        by_id = {row.id: row for row in rows}
        requested_model = (model or "").strip()

        # 1) Explicit provider hint
        if provider_hint:
            row = by_id.get(provider_hint) or by_name.get(provider_hint.lower())
            if row is None:
                raise ProviderError(f"Provider '{provider_hint}' is not configured", status_code=400)
            return [(row, self._pick_model(row, requested_model))]

        # 2) "provider/model" syntax
        if "/" in requested_model:
            prefix, rest = requested_model.split("/", 1)
            row = by_id.get(prefix) or by_name.get(prefix.lower())
            if row is not None:
                return [(row, rest or row.default_model or "default")]

        # 3) Model matches a provider's model list or default model
        matches: list[tuple[ProviderRow, str]] = []
        for row in rows:
            models = [str(m) for m in (row.models or [])]
            if requested_model and (requested_model in models or requested_model == row.default_model):
                matches.append((row, requested_model))
        if matches:
            fallback = [(row, self._pick_model(row, requested_model)) for row in rows if row not in [m[0] for m in matches]]
            return matches + fallback

        # 4) First configured provider, using requested model or its default
        primary = rows[0]
        candidates = [(primary, self._pick_model(primary, requested_model))]
        for row in rows[1:]:
            candidates.append((row, self._pick_model(row, requested_model)))
        return candidates

    @staticmethod
    def _pick_model(row: ProviderRow, requested_model: str) -> str:
        if requested_model and requested_model not in {"default", ""}:
            return requested_model
        if row.default_model:
            return row.default_model
        models = [str(m) for m in (row.models or []) if m]
        if models:
            return models[0]
        return "default"

    async def chat(self, payload: dict[str, Any], provider_hint: str | None = None) -> tuple[dict[str, Any], str, str]:
        candidates = await self.candidate_rows(payload.get("model", ""), provider_hint)
        last_error: ProviderError | None = None
        for row, model in candidates:
            body = dict(payload)
            body["model"] = model
            adapter = adapter_from_row(row, self.tenant_id)
            try:
                response = await adapter.chat(body)
                return response, row.name, model
            except ProviderError as exc:
                last_error = exc
                if not exc.retryable:
                    break
        assert last_error is not None
        raise last_error

    async def stream_chat(
        self, payload: dict[str, Any], provider_hint: str | None = None
    ) -> AsyncIterator[tuple[dict[str, Any], str, str]]:
        candidates = await self.candidate_rows(payload.get("model", ""), provider_hint)
        last_error: ProviderError | None = None
        for row, model in candidates:
            body = dict(payload)
            body["model"] = model
            adapter = adapter_from_row(row, self.tenant_id)
            started = False
            try:
                async for chunk in adapter.stream_chat(body):
                    started = True
                    yield chunk, row.name, model
                return
            except ProviderError as exc:
                last_error = exc
                if started or not exc.retryable:
                    raise
        if last_error is not None:
            raise last_error
        raise ProviderError("No provider available", status_code=503)

    async def list_models(self) -> list[dict[str, Any]]:
        rows = await self.rows()
        models: list[dict[str, Any]] = []
        for row in rows:
            row_models = set(str(m) for m in (row.models or []))
            if row.default_model:
                row_models.add(row.default_model)
            for model in sorted(row_models):
                models.append(
                    {
                        "id": f"{row.name}/{model}",
                        "provider": row.name,
                        "provider_id": row.id,
                        "model": model,
                        "default": model == row.default_model,
                    }
                )
        return models
