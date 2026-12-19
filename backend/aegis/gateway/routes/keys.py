"""API key management endpoints."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...db import ApiKey, get_session
from ...domain import new_id
from ...security import generate_api_key
from ..services import AuthContext, require_admin, require_auth

router = APIRouter(prefix="/v1/admin/keys", tags=["keys"])

ALLOWED_SCOPES = {
    "*",
    "admin",
    "rails:check",
    "proxy:chat",
    "models:read",
    "audit:read",
    "policies:read",
    "detectors:read",
    "providers:read",
    "settings:read",
    "keys:read",
    "mcp:call",
}


class KeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    scopes: list[str] = Field(default_factory=lambda: ["rails:check", "proxy:chat", "models:read"])
    expires_at: datetime | None = None


def _public(row: ApiKey) -> dict:
    return {
        "id": row.id,
        "name": row.name,
        "prefix": row.prefix,
        "scopes": list(row.scopes or []),
        "env": row.env,
        "created_at": row.created_at,
        "last_used_at": row.last_used_at,
        "revoked_at": row.revoked_at,
        "expires_at": row.expires_at,
    }


@router.get("")
async def list_keys(
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> list[dict]:
    require_admin(auth)
    rows = (
        await session.execute(
            select(ApiKey).where(ApiKey.tenant_id == auth.tenant_id).order_by(ApiKey.created_at.desc())
        )
    ).scalars().all()
    return [_public(row) for row in rows]


@router.post("", status_code=201)
async def create_key(
    body: KeyCreate,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_admin(auth)
    scopes = body.scopes or ["rails:check"]
    invalid = [scope for scope in scopes if scope not in ALLOWED_SCOPES]
    if invalid:
        raise HTTPException(
            status_code=422,
            detail={"code": "AEG-4226", "message": f"Invalid scope(s): {', '.join(invalid)}", "allowed": sorted(ALLOWED_SCOPES)},
        )
    full_key = ""
    prefix = ""
    key_hash = ""
    for _ in range(5):
        full_key, prefix, key_hash = generate_api_key()
        exists = (
            await session.execute(select(ApiKey.id).where(ApiKey.prefix == prefix))
        ).scalar_one_or_none()
        if exists is None:
            break
    else:
        raise HTTPException(status_code=500, detail={"code": "AEG-5001", "message": "Could not generate unique key prefix"})
    row = ApiKey(
        id=new_id("key"),
        tenant_id=auth.tenant_id,
        app_id=auth.app_id,
        name=body.name,
        prefix=prefix,
        key_hash=key_hash,
        scopes=scopes,
        env=auth.env,
        expires_at=body.expires_at,
    )
    session.add(row)
    await session.commit()
    return {**_public(row), "secret": full_key}


@router.delete("/{key_id}")
async def revoke_key(
    key_id: str,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_admin(auth)
    row = await session.get(ApiKey, key_id)
    if row is None or row.tenant_id != auth.tenant_id:
        raise HTTPException(status_code=404, detail={"code": "AEG-4047", "message": "API key not found"})
    if row.revoked_at is None:
        rows = (
            await session.execute(
                select(ApiKey).where(ApiKey.tenant_id == auth.tenant_id, ApiKey.revoked_at.is_(None))
            )
        ).scalars().all()
        other_admin = [
            r for r in rows if r.id != row.id and ("*" in (r.scopes or []) or "admin" in (r.scopes or []))
        ]
        if not other_admin:
            raise HTTPException(
                status_code=409,
                detail={"code": "AEG-4095", "message": "Cannot revoke the last active admin key"},
            )
        row.revoked_at = datetime.now(UTC)
        await session.commit()
    return {"ok": True, "id": row.id, "revoked_at": row.revoked_at}
