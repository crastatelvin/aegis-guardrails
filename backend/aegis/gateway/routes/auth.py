"""Authentication verification and profile endpoints."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from ...config import get_settings
from ...db import AdminSession, App, Tenant, get_session
from ..services import AuthContext, require_auth

router = APIRouter(tags=["auth"])


async def _profile(auth: AuthContext, session: AsyncSession) -> dict:
    tenant = await session.get(Tenant, auth.tenant_id)
    app = await session.get(App, auth.app_id)
    settings = get_settings()
    return {
        "key_id": auth.key_id,
        "name": auth.name,
        "tenant_id": auth.tenant_id,
        "app_id": auth.app_id,
        "scopes": auth.scopes,
        "env": auth.env,
        "is_admin": auth.is_admin,
        "tenant": {"id": tenant.id, "name": tenant.name, "slug": tenant.slug} if tenant else None,
        "app": {"id": app.id, "name": app.name, "env": app.env} if app else None,
        "version": settings.version,
        "runtime_env": settings.env,
        "auth_method": auth.auth_method,
        "features": {
            "require_policy_approval": settings.require_policy_approval,
            "oidc_enabled": bool(settings.oidc_enabled),
            "scim_enabled": bool(settings.scim_token),
            "payload_store_enabled": settings.payload_store_enabled,
            "cache_enabled": settings.cache_enabled,
            "breaker_enabled": settings.breaker_enabled,
        },
    }


@router.get("/v1/auth/verify")
async def verify(auth: AuthContext = Depends(require_auth), session: AsyncSession = Depends(get_session)) -> dict:
    return await _profile(auth, session)


@router.get("/v1/admin/me")
async def me(auth: AuthContext = Depends(require_auth), session: AsyncSession = Depends(get_session)) -> dict:
    return await _profile(auth, session)


@router.post("/v1/auth/logout")
async def logout(auth: AuthContext = Depends(require_auth), session: AsyncSession = Depends(get_session)) -> dict:
    if auth.auth_method == "session":
        row = await session.get(AdminSession, auth.key_id)
        if row is not None and row.revoked_at is None:
            row.revoked_at = datetime.now(UTC)
            await session.commit()
    return {"ok": True}
