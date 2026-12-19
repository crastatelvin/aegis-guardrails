"""Health, readiness, and market metrics endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ...config import get_settings
from ...db import get_session
from ..metrics import metrics_payload

router = APIRouter(tags=["system"])


@router.get("/healthz")
async def healthz() -> dict:
    settings = get_settings()
    return {"status": "ok", "version": settings.version, "env": settings.env, "region": settings.region, "service": "aegis-gateway"}


@router.get("/readyz")
async def readyz(session: AsyncSession = Depends(get_session)) -> dict:
    await session.execute(text("SELECT 1"))
    return {"status": "ready"}


@router.get("/metrics")
async def metrics() -> Response:
    payload, content_type = metrics_payload()
    return Response(content=payload, media_type=content_type)
