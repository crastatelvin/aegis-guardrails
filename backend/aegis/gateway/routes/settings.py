"""Tenant and application settings endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from ...db import App, Tenant, get_session
from ..services import AuthContext, require_admin, require_auth, require_scope

router = APIRouter(prefix="/v1/admin/settings", tags=["settings"])


class SettingsUpdate(BaseModel):
    tenant_name: str | None = None
    app_env: str | None = None
    retention_days: int | None = None
    content_capture: bool | None = None
    allow_payload_storage: bool | None = None


@router.get("")
async def get_settings_endpoint(
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_scope(auth, "settings:read")
    tenant = await session.get(Tenant, auth.tenant_id)
    app = await session.get(App, auth.app_id)
    if tenant is None:
        raise HTTPException(status_code=404, detail={"code": "AEG-4043", "message": "Tenant not found"})
    from ...config import get_settings as _get_settings

    runtime = _get_settings()
    return {
        "tenant": {
            "id": tenant.id,
            "name": tenant.name,
            "slug": tenant.slug,
            "settings": tenant.settings or {},
        },
        "app": {"id": app.id, "name": app.name, "env": app.env} if app else None,
        "features": {
            "require_policy_approval": runtime.require_policy_approval,
            "oidc_enabled": bool(runtime.oidc_enabled),
            "scim_enabled": bool(runtime.scim_token),
            "payload_store_enabled": runtime.payload_store_enabled,
            "cache_enabled": runtime.cache_enabled,
            "breaker_enabled": runtime.breaker_enabled,
        },
    }


@router.patch("")
async def update_settings_endpoint(
    body: SettingsUpdate,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_admin(auth)
    tenant = await session.get(Tenant, auth.tenant_id)
    app = await session.get(App, auth.app_id)
    if tenant is None or app is None:
        raise HTTPException(status_code=404, detail={"code": "AEG-4043", "message": "Tenant or app not found"})
    if body.tenant_name is not None:
        tenant.name = body.tenant_name[:200]
    settings = dict(tenant.settings or {})
    if body.retention_days is not None:
        if not 1 <= body.retention_days <= 3650:
            raise HTTPException(status_code=422, detail={"code": "AEG-4221", "message": "retention_days must be 1-3650"})
        settings["retention_days"] = body.retention_days
    if body.content_capture is not None:
        settings["content_capture"] = body.content_capture
    if body.allow_payload_storage is not None:
        settings["allow_payload_storage"] = body.allow_payload_storage
    tenant.settings = settings
    if body.app_env is not None:
        app.env = body.app_env[:32]
    await session.commit()
    return {
        "tenant": {"id": tenant.id, "name": tenant.name, "slug": tenant.slug, "settings": tenant.settings},
        "app": {"id": app.id, "name": app.name, "env": app.env},
    }
