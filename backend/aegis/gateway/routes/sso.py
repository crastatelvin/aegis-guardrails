"""OIDC single sign-on endpoints."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...config import get_settings
from ...db import AdminSession, AdminUser, OidcState, get_session
from .. import oidc

router = APIRouter(prefix="/v1/auth/oidc", tags=["sso"])
TENANT_ID = "ten_default"


@router.get("/config")
async def oidc_config() -> dict:
    settings = get_settings()
    enabled = oidc.oidc_configured()
    return {
        "enabled": enabled,
        "issuer": settings.oidc_issuer if enabled else None,
        "client_id": settings.oidc_client_id if enabled else None,
        "login_url": "/v1/auth/oidc/login" if enabled else None,
    }


@router.get("/login")
async def oidc_login(session: AsyncSession = Depends(get_session)):
    if not oidc.oidc_configured():
        raise HTTPException(status_code=404, detail={"code": "AEG-4048", "message": "OIDC is not configured"})
    provider = await oidc.discover_provider()
    state_row = oidc.create_state()
    session.add(state_row)
    await session.commit()
    url = oidc.build_authorize_url(provider, state_row.state, state_row.nonce)
    return RedirectResponse(url, status_code=302)


@router.get("/callback")
async def oidc_callback(
    request: Request,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
    session: AsyncSession = Depends(get_session),
):
    settings = get_settings()
    redirect_base = settings.oidc_frontend_redirect or "/"
    if error:
        return RedirectResponse(f"/login?sso_error={error}", status_code=302)
    if not code or not state:
        raise HTTPException(status_code=400, detail={"code": "AEG-4008", "message": "Missing code or state"})
    state_row = await session.get(OidcState, state)
    if state_row is None:
        raise HTTPException(status_code=400, detail={"code": "AEG-4008", "message": "Invalid OIDC state"})
    expires = state_row.expires_at if state_row.expires_at.tzinfo else state_row.expires_at.replace(tzinfo=UTC)
    await session.delete(state_row)
    await session.commit()
    if expires < datetime.now(UTC):
        raise HTTPException(status_code=400, detail={"code": "AEG-4008", "message": "OIDC state expired"})
    claims = await oidc.exchange_and_verify(code, state_row.nonce)
    email = str(claims.get("email") or claims.get("preferred_username") or claims.get("upn") or "").strip().lower()
    if not email:
        raise HTTPException(status_code=400, detail={"code": "AEG-4009", "message": "OIDC token did not include an email claim"})
    if not oidc.allowed_admin(email):
        return RedirectResponse("/login?sso_error=not_authorized", status_code=302)
    sub = str(claims.get("sub"))
    user = (
        await session.execute(
            select(AdminUser).where(AdminUser.tenant_id == TENANT_ID, (AdminUser.oidc_sub == sub) | (AdminUser.username == email))
        )
    ).scalars().first()
    display_name = str(claims.get("name") or claims.get("preferred_username") or email)
    if user is None:
        user = AdminUser(tenant_id=TENANT_ID, username=email, display_name=display_name, oidc_sub=sub, roles=["admin"], active=True)
        session.add(user)
    else:
        user.oidc_sub = sub
        user.display_name = display_name
        user.active = True
        if not user.roles:
            user.roles = ["admin"]
    await session.flush()
    token, token_hash = oidc.issue_session_token()
    session.add(
        AdminSession(
            tenant_id=TENANT_ID,
            user_id=user.id,
            token_hash=token_hash,
            expires_at=datetime.now(UTC) + timedelta(hours=12),
        )
    )
    await session.commit()
    separator = "#" if "#" not in redirect_base else "&"
    return RedirectResponse(f"{redirect_base}{separator}sso_token={token}", status_code=302)
