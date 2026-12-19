"""Operational endpoints: breaker status/reset, cache stats, admin audit."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...breaker import get_breaker
from ...cache import get_decision_cache
from ...db import AdminAudit, get_session
from ..services import AuthContext, require_admin, require_auth

router = APIRouter(prefix="/v1/admin", tags=["operations"])


@router.get("/breaker/status")
async def breaker_status(auth: AuthContext = Depends(require_auth)) -> dict:
    require_admin(auth)
    return await get_breaker().status(auth.tenant_id)


@router.post("/breaker/reset")
async def breaker_reset(auth: AuthContext = Depends(require_auth), session: AsyncSession = Depends(get_session)) -> dict:
    require_admin(auth)
    await get_breaker().reset(auth.tenant_id)
    session.add(
        AdminAudit(
            tenant_id=auth.tenant_id,
            actor=auth.name,
            action="breaker.reset",
            target=auth.tenant_id,
            detail={},
        )
    )
    await session.commit()
    return {"ok": True, **await get_breaker().status(auth.tenant_id)}


@router.get("/cache/stats")
async def cache_stats(auth: AuthContext = Depends(require_auth)) -> dict:
    require_admin(auth)
    return get_decision_cache().stats()


@router.post("/cache/clear")
async def cache_clear(auth: AuthContext = Depends(require_auth), session: AsyncSession = Depends(get_session)) -> dict:
    require_admin(auth)
    await get_decision_cache().clear(auth.tenant_id)
    session.add(
        AdminAudit(
            tenant_id=auth.tenant_id,
            actor=auth.name,
            action="cache.clear",
            target="decision-cache",
            detail={},
        )
    )
    await session.commit()
    return {"ok": True, "stats": get_decision_cache().stats()}


@router.get("/admin-audit")
async def admin_audit(
    limit: int = 100,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> list[dict]:
    require_admin(auth)
    rows = (
        await session.execute(
            select(AdminAudit)
            .where(AdminAudit.tenant_id == auth.tenant_id)
            .order_by(AdminAudit.ts.desc())
            .limit(min(max(limit, 1), 500))
        )
    ).scalars().all()
    return [
        {
            "id": row.id,
            "actor": row.actor,
            "action": row.action,
            "target": row.target,
            "detail": row.detail or {},
            "ts": row.ts,
        }
        for row in rows
    ]
