"""Approval workflow helpers shared by tool-call, MCP, and policy publish rails."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .db import Approval


def _is_expired(row: Approval) -> bool:
    if row.expires_at is None:
        return False
    expires = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=UTC)
    return expires < datetime.now(UTC)


async def find_valid_approval(
    session: AsyncSession, tenant_id: str, kind: str, subject_hash: str
) -> Approval | None:
    rows = (
        await session.execute(
            select(Approval)
            .where(
                Approval.tenant_id == tenant_id,
                Approval.kind == kind,
                Approval.subject_hash == subject_hash,
                Approval.status == "approved",
            )
            .order_by(Approval.created_at.desc())
        )
    ).scalars().all()
    for row in rows:
        if _is_expired(row):
            continue
        if not row.decided_by or row.decided_by == row.requested_by:
            continue
        return row
    return None


async def get_or_create_pending(
    session: AsyncSession,
    *,
    tenant_id: str,
    kind: str,
    subject_hash: str,
    requested_by: str,
    reason: str,
    minutes: int = 30,
) -> Approval:
    rows = (
        await session.execute(
            select(Approval)
            .where(
                Approval.tenant_id == tenant_id,
                Approval.kind == kind,
                Approval.subject_hash == subject_hash,
                Approval.status == "pending",
            )
            .order_by(Approval.created_at.desc())
        )
    ).scalars().all()
    for row in rows:
        if _is_expired(row):
            row.status = "expired"
            continue
        return row
    approval = Approval(
        tenant_id=tenant_id,
        kind=kind,
        subject_hash=subject_hash,
        status="pending",
        requested_by=requested_by,
        reason=reason,
        expires_at=datetime.now(UTC) + timedelta(minutes=minutes),
    )
    session.add(approval)
    await session.flush()
    return approval
