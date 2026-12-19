"""Approval queue endpoints for four-eyes policy publishing and tool-call approvals."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...db import AdminAudit, Approval, get_session
from ..services import AuthContext, require_admin, require_auth

router = APIRouter(prefix="/v1/admin/approvals", tags=["approvals"])


class ApprovalDecision(BaseModel):
    reason: str = ""


def _public(row: Approval) -> dict[str, Any]:
    return {
        "id": row.id,
        "kind": row.kind,
        "status": row.status,
        "subject_hash": row.subject_hash,
        "requested_by": row.requested_by,
        "decided_by": row.decided_by,
        "reason": row.reason,
        "created_at": row.created_at,
        "expires_at": row.expires_at,
    }


@router.get("")
async def list_approvals(
    status: str | None = None,
    kind: str | None = None,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> list[dict[str, Any]]:
    require_admin(auth)
    query = select(Approval).where(Approval.tenant_id == auth.tenant_id)
    if status:
        query = query.where(Approval.status == status)
    if kind:
        query = query.where(Approval.kind == kind)
    rows = (await session.execute(query.order_by(Approval.created_at.desc()).limit(200))).scalars().all()
    return [_public(row) for row in rows]


async def _load(session: AsyncSession, auth: AuthContext, approval_id: str) -> Approval:
    row = await session.get(Approval, approval_id)
    if row is None or row.tenant_id != auth.tenant_id:
        raise HTTPException(status_code=404, detail={"code": "AEG-4048", "message": "Approval not found"})
    return row


def _check_pending(row: Approval) -> None:
    if row.status != "pending":
        raise HTTPException(status_code=409, detail={"code": "AEG-4098", "message": f"Approval is already {row.status}"})
    if row.expires_at is not None:
        expires = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=UTC)
        if expires < datetime.now(UTC):
            row.status = "expired"
            raise HTTPException(status_code=409, detail={"code": "AEG-4099", "message": "Approval request has expired"})


@router.post("/{approval_id}/approve")
async def approve(
    approval_id: str,
    body: ApprovalDecision,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    require_admin(auth)
    row = await _load(session, auth, approval_id)
    _check_pending(row)
    if row.requested_by == auth.name:
        raise HTTPException(
            status_code=409,
            detail={"code": "AEG-4097", "message": "Approver must be a different admin than the requester"},
        )
    row.status = "approved"
    row.decided_by = auth.name
    if body.reason:
        row.reason = f"{row.reason} | decision: {body.reason}"[:500]
    session.add(
        AdminAudit(
            tenant_id=auth.tenant_id,
            actor=auth.name,
            action=f"{row.kind}.approved",
            target=row.id,
            detail={"requested_by": row.requested_by, "reason": body.reason},
        )
    )
    await session.commit()
    return _public(row)


@router.post("/{approval_id}/reject")
async def reject(
    approval_id: str,
    body: ApprovalDecision,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    require_admin(auth)
    row = await _load(session, auth, approval_id)
    _check_pending(row)
    if row.requested_by == auth.name:
        raise HTTPException(
            status_code=409,
            detail={"code": "AEG-4097", "message": "Reviewer must be a different admin than the requester"},
        )
    row.status = "rejected"
    row.decided_by = auth.name
    if body.reason:
        row.reason = f"{row.reason} | rejected: {body.reason}"[:500]
    session.add(
        AdminAudit(
            tenant_id=auth.tenant_id,
            actor=auth.name,
            action=f"{row.kind}.rejected",
            target=row.id,
            detail={"requested_by": row.requested_by, "reason": body.reason},
        )
    )
    await session.commit()
    return _public(row)
