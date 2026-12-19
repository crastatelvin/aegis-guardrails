"""Detector registry and per-tenant configuration endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...db import DetectorConfig, get_session
from ...detectors import all_detectors, get_detector
from ..services import AuthContext, require_admin, require_auth, require_scope

router = APIRouter(prefix="/v1/admin/detectors", tags=["detectors"])


class DetectorUpdate(BaseModel):
    enabled: bool | None = None
    config: dict = Field(default_factory=dict)


@router.get("")
async def list_detectors(
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> list[dict]:
    require_scope(auth, "detectors:read")
    rows = (
        await session.execute(select(DetectorConfig).where(DetectorConfig.tenant_id == auth.tenant_id))
    ).scalars().all()
    overrides = {row.detector_id: row for row in rows}
    result = []
    for detector in all_detectors():
        manifest = detector.manifest()
        override = overrides.get(detector.id)
        manifest["enabled"] = override.enabled if override else detector.default_enabled
        manifest["config"] = override.config if override else {}
        manifest["tenant_override"] = override is not None
        result.append(manifest)
    return result


@router.patch("/{detector_id}")
async def update_detector(
    detector_id: str,
    body: DetectorUpdate,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_admin(auth)
    detector = get_detector(detector_id)
    if detector is None:
        raise HTTPException(status_code=404, detail={"code": "AEG-4045", "message": f"Detector '{detector_id}' not found"})
    row = (
        await session.execute(
            select(DetectorConfig).where(
                DetectorConfig.tenant_id == auth.tenant_id, DetectorConfig.detector_id == detector_id
            )
        )
    ).scalar_one_or_none()
    if row is None:
        row = DetectorConfig(tenant_id=auth.tenant_id, detector_id=detector_id, enabled=True, config={})
        session.add(row)
    if body.enabled is not None:
        row.enabled = body.enabled
    if body.config:
        merged = dict(row.config or {})
        merged.update(body.config)
        row.config = merged
    await session.commit()
    manifest = detector.manifest()
    manifest["enabled"] = row.enabled
    manifest["config"] = row.config or {}
    manifest["tenant_override"] = True
    return manifest


@router.delete("/{detector_id}/override")
async def reset_detector(
    detector_id: str,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_admin(auth)
    row = (
        await session.execute(
            select(DetectorConfig).where(
                DetectorConfig.tenant_id == auth.tenant_id, DetectorConfig.detector_id == detector_id
            )
        )
    ).scalar_one_or_none()
    if row is not None:
        await session.delete(row)
        await session.commit()
    return {"ok": True}
