"""Statistics, threats, and audit endpoints."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from ...audit import aggregate_stats, event_to_public, get_event, list_events, verify_chain
from ...db import get_session
from ..services import AuthContext, require_auth, require_scope

router = APIRouter(tags=["audit"])


def _parse_since(hours: int | None, since: str | None) -> datetime | None:
    if since:
        try:
            parsed = datetime.fromisoformat(since.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "AEG-4222", "message": "Invalid 'since' timestamp"}) from exc
    if hours:
        return datetime.now(UTC) - timedelta(hours=hours)
    return None


@router.get("/v1/stats")
async def stats(
    hours: int = Query(default=24, ge=1, le=24 * 30),
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    result = await aggregate_stats(session, auth.tenant_id, hours=hours)
    return result.model_dump()


@router.get("/v1/threats")
async def threats(
    limit: int = Query(default=50, ge=1, le=500),
    action: str | None = None,
    severity: str | None = None,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> list[dict]:
    rows, _ = await list_events(session, auth.tenant_id, limit=limit, action=action, severity=severity)
    return [event_to_public(row) for row in rows]


async def _query_events(
    session: AsyncSession,
    auth: AuthContext,
    *,
    limit: int,
    offset: int,
    action: str | None,
    severity: str | None,
    category: str | None,
    rail: str | None,
    q: str | None,
    hours: int | None,
    since: str | None,
):
    rows, total = await list_events(
        session,
        auth.tenant_id,
        limit=limit,
        offset=offset,
        action=action,
        severity=severity,
        category=category,
        rail=rail,
        q=q,
        since=_parse_since(hours, since),
    )
    return {"items": [event_to_public(row) for row in rows], "total": total, "limit": limit, "offset": offset}


@router.get("/v1/audit/events")
async def audit_events(
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    action: str | None = None,
    severity: str | None = None,
    category: str | None = None,
    rail: str | None = None,
    q: str | None = None,
    hours: int | None = Query(default=None, ge=1, le=24 * 90),
    since: str | None = None,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_scope(auth, "audit:read")
    return await _query_events(
        session,
        auth,
        limit=limit,
        offset=offset,
        action=action,
        severity=severity,
        category=category,
        rail=rail,
        q=q,
        hours=hours,
        since=since,
    )


@router.get("/v1/audit/events/{event_id}")
async def audit_event_detail(
    event_id: str,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_scope(auth, "audit:read")
    row = await get_event(session, auth.tenant_id, event_id)
    if row is None:
        raise HTTPException(status_code=404, detail={"code": "AEG-4044", "message": "Audit event not found"})
    return event_to_public(row)


@router.post("/v1/audit/verify")
async def audit_verify(
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_scope(auth, "audit:read")
    return await verify_chain(session, auth.tenant_id)


@router.get("/v1/audit/export")
async def audit_export(
    format: str = Query(default="jsonl", pattern="^(jsonl|csv)$"),
    limit: int = Query(default=1000, ge=1, le=10000),
    action: str | None = None,
    severity: str | None = None,
    hours: int | None = Query(default=None, ge=1, le=24 * 365),
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> Response:
    require_scope(auth, "audit:read")
    rows, _ = await list_events(
        session,
        auth.tenant_id,
        limit=limit,
        action=action,
        severity=severity,
        since=_parse_since(hours, None),
    )
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    if format == "jsonl":
        body = "".join(json.dumps(event_to_public(row), default=str) + "\n" for row in rows)
        return Response(
            content=body,
            media_type="application/x-ndjson",
            headers={"Content-Disposition": f'attachment; filename="aegis-audit-{timestamp}.jsonl"'},
        )
    buffer = io.StringIO()
    fields = ["id", "ts", "request_id", "rail", "action", "severity", "risk_score", "categories", "reason", "policy_version", "hash"]
    writer = csv.DictWriter(buffer, fieldnames=fields)
    writer.writeheader()
    for row in rows:
        item = event_to_public(row)
        writer.writerow(
            {
                "id": item["id"],
                "ts": item["ts"],
                "request_id": item["request_id"],
                "rail": item["rail"],
                "action": item["action"],
                "severity": item["severity"],
                "risk_score": item["risk_score"],
                "categories": ",".join(item["categories"]),
                "reason": item["reason"],
                "policy_version": item["policy_version"],
                "hash": item["hash"],
            }
        )
    return Response(
        content=buffer.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="aegis-audit-{timestamp}.csv"'},
    )
