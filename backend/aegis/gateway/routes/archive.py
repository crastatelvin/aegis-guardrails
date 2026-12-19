"""Encrypted payload reveal, retention purge, and WORM archive endpoints."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...archive import create_audit_archive, list_archives, purge_expired_payloads, verify_archive_manifest
from ...db import AdminAudit, AuditPayload, get_session
from ...security import decrypt_value
from ..services import AuthContext, require_admin, require_auth

router = APIRouter(prefix="/v1", tags=["archive"])


@router.get("/audit/events/{event_id}/payload")
async def reveal_payload(
    event_id: str,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_admin(auth)
    payload = (
        await session.execute(
            select(AuditPayload).where(AuditPayload.audit_id == event_id, AuditPayload.tenant_id == auth.tenant_id)
        )
    ).scalar_one_or_none()
    if payload is None:
        raise HTTPException(
            status_code=404,
            detail={"code": "AEG-4051", "message": "No stored payload for this event (payload storage disabled, disabled by tenant, or expired)"},
        )
    if payload.expires_at:
        expires = payload.expires_at if payload.expires_at.tzinfo else payload.expires_at.replace(tzinfo=UTC)
        if expires < datetime.now(UTC) and not payload.legal_hold:
            raise HTTPException(status_code=410, detail={"code": "AEG-4100", "message": "Stored payload has expired"})
    try:
        decrypted = json.loads(decrypt_value(payload.ciphertext.decode(), purpose="payload", tenant_id=auth.tenant_id))
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail={"code": "AEG-5002", "message": "Unable to decrypt stored payload"}) from exc
    session.add(
        AdminAudit(
            tenant_id=auth.tenant_id,
            actor=auth.name,
            action="audit.payload_revealed",
            target=event_id,
            detail={"expires_at": payload.expires_at.isoformat() if payload.expires_at else None},
        )
    )
    await session.commit()
    return {
        "audit_id": event_id,
        "input": decrypted.get("input", ""),
        "output": decrypted.get("output", ""),
        "expires_at": payload.expires_at,
        "legal_hold": payload.legal_hold,
    }


@router.post("/admin/audit/purge-payloads")
async def purge_payloads(
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_admin(auth)
    removed = await purge_expired_payloads(session, auth.tenant_id)
    session.add(
        AdminAudit(
            tenant_id=auth.tenant_id,
            actor=auth.name,
            action="audit.payloads_purged",
            target=auth.tenant_id,
            detail={"removed": removed},
        )
    )
    await session.commit()
    return {"ok": True, "removed": removed}


@router.post("/admin/audit/archive")
async def archive_audit(
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_admin(auth)
    from ...config import get_settings

    try:
        result = await create_audit_archive(session, auth.tenant_id)
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail={"code": "AEG-5003", "message": str(exc)}) from exc
    session.add(
        AdminAudit(
            tenant_id=auth.tenant_id,
            actor=auth.name,
            action="audit.archive_created",
            target=result["manifest"]["archive_id"],
            detail={
                "event_count": result["manifest"]["event_count"],
                "sha256": result["manifest"]["sha256"],
                "region": get_settings().region,
            },
        )
    )
    await session.commit()
    return result


@router.get("/admin/audit/archives")
async def archives_list(
    auth: AuthContext = Depends(require_auth),
) -> list[dict]:
    require_admin(auth)
    return list_archives(auth.tenant_id)


@router.get("/admin/audit/archives/{archive_id}/verify")
async def archive_verify(
    archive_id: str,
    auth: AuthContext = Depends(require_auth),
) -> dict:
    require_admin(auth)
    from pathlib import Path

    from ...config import get_settings

    root = Path(get_settings().archive_dir) / auth.tenant_id
    path = root / f"{archive_id}.manifest.json"
    if not path.exists():
        raise HTTPException(status_code=404, detail={"code": "AEG-4052", "message": "Archive not found"})
    return verify_archive_manifest(path)
