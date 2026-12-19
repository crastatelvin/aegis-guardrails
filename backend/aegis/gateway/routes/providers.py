"""LLM provider configuration, connectivity testing, and model discovery."""

from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...db import Provider, get_session
from ...domain import new_id
from ...providers import PRESETS, ProviderError, ProviderRouter, adapter_from_row, get_presets
from ...security import encrypt_value, mask_secret
from ..services import AuthContext, require_admin, require_auth, require_scope

router = APIRouter(tags=["providers"])

LOCAL_KINDS = {"ollama", "vllm", "llamacpp", "lmstudio", "local", "openai_compatible"}
ALLOWED_KINDS = {
    "openai_compatible",
    "anthropic",
    "gemini",
    "google",
    "azure",
    "azure_openai",
    "ollama",
    "vllm",
    "llamacpp",
    "lmstudio",
    "local",
    *PRESETS.keys(),
}


class ProviderCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._ -]*$")
    kind: str = "openai_compatible"
    base_url: str | None = None
    api_key: str | None = None
    default_model: str | None = None
    models: list[str] = Field(default_factory=list)
    timeout_seconds: float = 60.0
    priority: int = 100
    enabled: bool = True
    config: dict[str, Any] = Field(default_factory=dict)


class ProviderUpdate(BaseModel):
    kind: str | None = None
    base_url: str | None = None
    api_key: str | None = None
    default_model: str | None = None
    models: list[str] | None = None
    timeout_seconds: float | None = None
    priority: int | None = None
    enabled: bool | None = None
    config: dict[str, Any] | None = None


def _public(row: Provider) -> dict:
    return {
        "id": row.id,
        "name": row.name,
        "kind": row.kind,
        "base_url": row.base_url,
        "key_configured": bool(row.api_key_encrypted),
        "key_hint": row.api_key_hint,
        "default_model": row.default_model,
        "models": list(row.models or []),
        "timeout_seconds": row.timeout_seconds,
        "priority": row.priority,
        "enabled": row.enabled,
        "config": row.config or {},
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


def _resolve_kind(kind: str, base_url: str | None) -> tuple[str, str | None, list[str]]:
    preset = PRESETS.get(kind)
    if preset:
        resolved_kind = preset["kind"]
        return resolved_kind, base_url or preset["base_url"], list(preset.get("models", []))
    if kind == "google":
        kind = "gemini"
    if kind == "azure":
        kind = "azure_openai"
    if kind not in ALLOWED_KINDS:
        raise HTTPException(status_code=422, detail={"code": "AEG-4223", "message": f"Unsupported provider kind '{kind}'"})
    if kind in {"anthropic", "gemini"}:
        return kind, base_url, []
    # openai-compatible / local / custom
    if kind in LOCAL_KINDS and not base_url:
        defaults = {
            "ollama": "http://localhost:11434/v1",
            "vllm": "http://localhost:8000/v1",
            "llamacpp": "http://localhost:8080/v1",
            "lmstudio": "http://localhost:1234/v1",
        }
        base_url = defaults.get(kind)
    return kind, base_url, []


async def _get_row(session: AsyncSession, auth: AuthContext, provider_id: str) -> Provider:
    row = await session.get(Provider, provider_id)
    if row is None or row.tenant_id != auth.tenant_id:
        raise HTTPException(status_code=404, detail={"code": "AEG-4046", "message": "Provider not found"})
    return row


@router.get("/v1/admin/provider-presets")
async def provider_presets(auth: AuthContext = Depends(require_auth)) -> list[dict]:
    require_scope(auth, "providers:read")
    return get_presets()


@router.get("/v1/admin/providers")
async def list_providers(
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> list[dict]:
    require_scope(auth, "providers:read")
    rows = (
        await session.execute(
            select(Provider).where(Provider.tenant_id == auth.tenant_id).order_by(Provider.priority.asc(), Provider.created_at.asc())
        )
    ).scalars().all()
    return [_public(row) for row in rows]


@router.post("/v1/admin/providers", status_code=201)
async def create_provider(
    body: ProviderCreate,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_admin(auth)
    existing = (
        await session.execute(
            select(Provider).where(Provider.tenant_id == auth.tenant_id, Provider.name == body.name)
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=409, detail={"code": "AEG-4094", "message": f"Provider '{body.name}' already exists"})
    kind, base_url, preset_models = _resolve_kind(body.kind, body.base_url)
    if kind not in {"anthropic", "gemini"} and not base_url:
        raise HTTPException(status_code=422, detail={"code": "AEG-4224", "message": "base_url is required for this provider kind"})
    if base_url and not base_url.startswith(("http://", "https://")):
        raise HTTPException(status_code=422, detail={"code": "AEG-4225", "message": "base_url must start with http:// or https://"})
    api_key = (body.api_key or "").strip()
    row = Provider(
        id=new_id("prov"),
        tenant_id=auth.tenant_id,
        name=body.name,
        kind=kind,
        base_url=base_url,
        api_key_encrypted=encrypt_value(api_key, purpose="provider", tenant_id=auth.tenant_id) if api_key else None,
        api_key_hint=mask_secret(api_key) if api_key else None,
        default_model=body.default_model or (preset_models[0] if preset_models else (body.models[0] if body.models else None)),
        models=body.models or preset_models,
        timeout_seconds=max(2.0, min(body.timeout_seconds, 600.0)),
        priority=body.priority,
        enabled=body.enabled,
        config=body.config,
    )
    session.add(row)
    await session.commit()
    return _public(row)


@router.patch("/v1/admin/providers/{provider_id}")
async def update_provider(
    provider_id: str,
    body: ProviderUpdate,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_admin(auth)
    row = await _get_row(session, auth, provider_id)
    if body.kind is not None:
        kind, base_url, preset_models = _resolve_kind(body.kind, body.base_url or row.base_url)
        row.kind = kind
        if body.base_url is None and base_url:
            row.base_url = base_url
        if body.models is None and preset_models and not row.models:
            row.models = preset_models
    if body.base_url is not None:
        if not body.base_url.startswith(("http://", "https://")):
            raise HTTPException(status_code=422, detail={"code": "AEG-4225", "message": "base_url must start with http:// or https://"})
        row.base_url = body.base_url
    if body.api_key is not None:
        key = body.api_key.strip()
        if key:
            row.api_key_encrypted = encrypt_value(key, purpose="provider", tenant_id=auth.tenant_id)
            row.api_key_hint = mask_secret(key)
        else:
            row.api_key_encrypted = None
            row.api_key_hint = None
    if body.default_model is not None:
        row.default_model = body.default_model or None
    if body.models is not None:
        row.models = body.models
    if body.timeout_seconds is not None:
        row.timeout_seconds = max(2.0, min(body.timeout_seconds, 600.0))
    if body.priority is not None:
        row.priority = body.priority
    if body.enabled is not None:
        row.enabled = body.enabled
    if body.config is not None:
        row.config = body.config
    await session.commit()
    return _public(row)


@router.delete("/v1/admin/providers/{provider_id}")
async def delete_provider(
    provider_id: str,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_admin(auth)
    row = await _get_row(session, auth, provider_id)
    await session.delete(row)
    await session.commit()
    return {"ok": True}


@router.post("/v1/admin/providers/{provider_id}/test")
async def test_provider(
    provider_id: str,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_admin(auth)
    row = await _get_row(session, auth, provider_id)
    adapter = adapter_from_row(row, auth.tenant_id)
    started = time.perf_counter()
    result = await adapter.test_connection()
    elapsed = round((time.perf_counter() - started) * 1000, 2)
    if result.get("ok") and result.get("models"):
        merged = sorted({str(m) for m in (row.models or [])} | {str(m) for m in result["models"]})
        row.models = merged[:200]
        if not row.default_model:
            row.default_model = result["models"][0]
        await session.commit()
    return {
        "ok": bool(result.get("ok")),
        "detail": result.get("detail", ""),
        "models": result.get("models", []),
        "latency_ms": elapsed,
    }


@router.get("/v1/admin/providers/{provider_id}/models")
async def provider_models(
    provider_id: str,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_scope(auth, "providers:read")
    row = await _get_row(session, auth, provider_id)
    adapter = adapter_from_row(row, auth.tenant_id)
    try:
        models = await adapter.list_models()
    except ProviderError as exc:
        raise HTTPException(status_code=502, detail={"code": "AEG-5021", "message": exc.message}) from exc
    if models:
        row.models = models[:200]
        if not row.default_model:
            row.default_model = models[0]
        await session.commit()
    return {"models": models, "default_model": row.default_model}


class ModelLookup(BaseModel):
    include_providers: bool = True


@router.get("/v1/models")
async def list_models(
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_scope(auth, "models:read")
    router_service = ProviderRouter(session, auth.tenant_id)
    items = await router_service.list_models()
    return {"object": "list", "data": items}
