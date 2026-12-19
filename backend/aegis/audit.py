"""Tamper-evident audit log service."""

from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .config import get_settings
from .db import AuditEvent, AuditPayload
from .domain import Decision, StatsResponse, new_id

_CHAIN_LOCK = asyncio.Lock()


def canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def compute_event_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    body = canonical_json(payload)
    return hashlib.sha256(f"{prev_hash}|{body}".encode()).hexdigest()


def _ts_iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _event_payload(event: AuditEvent) -> dict[str, Any]:
    return {
        "id": event.id,
        "tenant_id": event.tenant_id,
        "app_id": event.app_id,
        "ts": _ts_iso(event.ts),
        "request_id": event.request_id,
        "trace_id": event.trace_id,
        "rail": event.rail,
        "action": event.action,
        "severity": event.severity,
        "risk_score": event.risk_score,
        "categories": event.categories,
        "reason": event.reason,
        "policy_name": event.policy_name,
        "policy_version": event.policy_version,
        "provider": event.provider,
        "model": event.model,
        "input_hash": event.input_hash,
        "output_hash": event.output_hash,
        "fail_mode": event.fail_mode,
    }


async def append_event(
    session: AsyncSession,
    tenant_id: str,
    app_id: str,
    decision: Decision,
    *,
    input_text: str = "",
    output_text: str = "",
    metadata: dict[str, Any] | None = None,
    store_payload: bool = False,
) -> AuditEvent:
    """Append a hash-chained audit event for a decision."""
    get_settings()
    async with _CHAIN_LOCK:
        prev_row = (
            await session.execute(
                select(AuditEvent.hash)
                .where(AuditEvent.tenant_id == tenant_id)
                .order_by(AuditEvent.ts.desc(), AuditEvent.id.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        prev_hash = prev_row or ""

        findings_dump = [
            {
                "detector": f.detector,
                "detector_version": f.detector_version,
                "label": f.label,
                "category": f.category,
                "score": f.score,
                "severity": str(f.severity),
                "detail": f.detail[:300],
                "spans": f.spans[:20],
                "layer": f.layer,
                "degraded": f.degraded,
            }
            for f in decision.findings[:50]
        ]
        safe_input_preview = decision.metadata.get("input_preview")
        safe_output_preview = decision.metadata.get("output_preview")
        if safe_input_preview is None and input_text:
            redacted = decision.transformed.get("redacted_text") or decision.transformed.get("prompt")
            safe_input_preview = str(redacted if redacted is not None else input_text)[:160]
        if safe_output_preview is None and output_text:
            redacted = decision.transformed.get("redacted_text") or decision.transformed.get("clean_response")
            safe_output_preview = str(redacted if redacted is not None else output_text)[:160]

        event = AuditEvent(
            id=new_id("aud"),
            tenant_id=tenant_id,
            app_id=app_id,
            ts=decision.timestamp.astimezone(UTC) if decision.timestamp.tzinfo else decision.timestamp,
            request_id=decision.request_id,
            trace_id=decision.trace_id,
            rail=str(decision.rail),
            action=str(decision.action),
            severity=str(decision.severity),
            risk_score=decision.risk_score,
            categories=decision.categories,
            findings=findings_dump,
            reason=decision.reason,
            policy_name=decision.policy_name,
            policy_version=decision.policy_version,
            provider=decision.provider,
            model=decision.model,
            latency_ms=decision.latency_ms,
            fail_mode=decision.fail_mode_used,
            input_hash=hashlib.sha256(input_text.encode()).hexdigest() if input_text else "",
            output_hash=hashlib.sha256(output_text.encode()).hexdigest() if output_text else "",
            input_preview=safe_input_preview,
            output_preview=safe_output_preview,
            meta=metadata or {},
            prev_hash=prev_hash,
        )
        event.hash = compute_event_hash(prev_hash, _event_payload(event))
        session.add(event)
        await session.flush()

        if store_payload and (input_text or output_text):
            from .security import encrypt_value

            payload_blob = json.dumps({"input": input_text, "output": output_text})
            expires = datetime.now(UTC) + timedelta(days=7)
            session.add(
                AuditPayload(
                    id=new_id("pay"),
                    audit_id=event.id,
                    tenant_id=tenant_id,
                    ciphertext=encrypt_value(payload_blob, purpose="payload", tenant_id=tenant_id).encode(),
                    expires_at=expires,
                )
            )
            await session.flush()
        decision.audit_id = event.id
        return event


async def verify_chain(session: AsyncSession, tenant_id: str) -> dict[str, Any]:
    rows = (
        await session.execute(
            select(AuditEvent).where(AuditEvent.tenant_id == tenant_id).order_by(AuditEvent.ts.asc(), AuditEvent.id.asc())
        )
    ).scalars().all()
    prev = ""
    for index, event in enumerate(rows):
        if event.prev_hash != prev:
            return {"valid": False, "checked": index, "broken_at": event.id, "reason": "prev_hash mismatch"}
        expected = compute_event_hash(event.prev_hash, _event_payload(event))
        if expected != event.hash:
            return {"valid": False, "checked": index, "broken_at": event.id, "reason": "hash mismatch"}
        prev = event.hash
    return {"valid": True, "checked": len(rows), "broken_at": None, "reason": ""}


def event_to_public(event: AuditEvent) -> dict[str, Any]:
    return {
        "id": event.id,
        "tenant_id": event.tenant_id,
        "app_id": event.app_id,
        "ts": event.ts,
        "request_id": event.request_id,
        "trace_id": event.trace_id,
        "rail": event.rail,
        "action": event.action,
        "severity": event.severity,
        "risk_score": event.risk_score,
        "categories": event.categories or [],
        "findings": event.findings or [],
        "reason": event.reason,
        "policy_name": event.policy_name,
        "policy_version": event.policy_version,
        "provider": event.provider,
        "model": event.model,
        "latency_ms": event.latency_ms or {},
        "fail_mode": event.fail_mode,
        "input_preview": event.input_preview,
        "output_preview": event.output_preview,
        "prev_hash": event.prev_hash,
        "hash": event.hash,
        "metadata": event.meta or {},
    }


async def list_events(
    session: AsyncSession,
    tenant_id: str,
    *,
    limit: int = 50,
    offset: int = 0,
    action: str | None = None,
    severity: str | None = None,
    category: str | None = None,
    rail: str | None = None,
    q: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> tuple[list[AuditEvent], int]:
    query = select(AuditEvent).where(AuditEvent.tenant_id == tenant_id)
    count_query = select(func.count()).select_from(AuditEvent).where(AuditEvent.tenant_id == tenant_id)
    if action:
        query = query.where(AuditEvent.action == action)
        count_query = count_query.where(AuditEvent.action == action)
    if severity:
        query = query.where(AuditEvent.severity == severity)
        count_query = count_query.where(AuditEvent.severity == severity)
    if rail:
        query = query.where(AuditEvent.rail == rail)
        count_query = count_query.where(AuditEvent.rail == rail)
    if since:
        query = query.where(AuditEvent.ts >= since)
        count_query = count_query.where(AuditEvent.ts >= since)
    if until:
        query = query.where(AuditEvent.ts <= until)
        count_query = count_query.where(AuditEvent.ts <= until)
    if q:
        pattern = f"%{q}%"
        query = query.where(AuditEvent.request_id.ilike(pattern) | AuditEvent.input_preview.ilike(pattern))
        count_query = count_query.where(AuditEvent.request_id.ilike(pattern) | AuditEvent.input_preview.ilike(pattern))
    query = query.order_by(AuditEvent.ts.desc(), AuditEvent.id.desc()).offset(offset).limit(limit)
    rows = (await session.execute(query)).scalars().all()
    if category:
        rows = [row for row in rows if category in (row.categories or [])]
    total = int((await session.execute(count_query)).scalar_one())
    return list(rows), total


async def get_event(session: AsyncSession, tenant_id: str, event_id: str) -> AuditEvent | None:
    return (
        await session.execute(
            select(AuditEvent).where(AuditEvent.tenant_id == tenant_id, AuditEvent.id == event_id)
        )
    ).scalar_one_or_none()


async def aggregate_stats(session: AsyncSession, tenant_id: str, hours: int = 24) -> StatsResponse:
    since = datetime.now(UTC) - timedelta(hours=hours)
    rows = (
        await session.execute(
            select(AuditEvent).where(AuditEvent.tenant_id == tenant_id, AuditEvent.ts >= since).order_by(AuditEvent.ts.asc())
        )
    ).scalars().all()

    stats = StatsResponse()
    by_hour: dict[str, dict[str, Any]] = {}
    by_type: dict[str, int] = {}
    by_action: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    latencies: list[float] = []

    for event in rows:
        stats.total_requests += 1
        action = event.action
        by_action[action] = by_action.get(action, 0) + 1
        if action == "block":
            stats.blocked += 1
        elif action == "redact":
            stats.redacted += 1
        elif action == "flag":
            stats.flagged += 1
        elif action == "allow":
            stats.allowed += 1
        if event.findings or action != "allow":
            stats.threats_detected += 1
        for category in event.categories or []:
            by_type[category] = by_type.get(category, 0) + 1
        by_severity[event.severity] = by_severity.get(event.severity, 0) + 1
        total_latency = float((event.latency_ms or {}).get("total", 0.0))
        if total_latency > 0:
            latencies.append(total_latency)
        hour_key = event.ts.strftime("%Y-%m-%dT%H:00:00Z") if hours <= 48 else event.ts.strftime("%Y-%m-%dT00:00:00Z")
        bucket = by_hour.setdefault(
            hour_key,
            {"hour": hour_key, "requests": 0, "threats": 0, "blocked": 0, "latency_sum": 0.0, "latency_max": 0.0},
        )
        bucket["requests"] += 1
        if event.findings or action != "allow":
            bucket["threats"] += 1
        if action == "block":
            bucket["blocked"] += 1
        bucket["latency_sum"] += total_latency
        bucket["latency_max"] = max(bucket["latency_max"], total_latency)

    if hours <= 48:
        for offset in range(hours, -1, -1):
            key = (datetime.now(UTC) - timedelta(hours=offset)).strftime("%Y-%m-%dT%H:00:00Z")
            by_hour.setdefault(
                key,
                {"hour": key, "requests": 0, "threats": 0, "blocked": 0, "latency_sum": 0.0, "latency_max": 0.0},
            )
    else:
        days = min(hours // 24 + 1, 31)
        for offset in range(days, -1, -1):
            key = (datetime.now(UTC) - timedelta(days=offset)).strftime("%Y-%m-%dT00:00:00Z")
            by_hour.setdefault(
                key,
                {"hour": key, "requests": 0, "threats": 0, "blocked": 0, "latency_sum": 0.0, "latency_max": 0.0},
            )

    total = max(stats.total_requests, 1)
    stats.block_rate = round(stats.blocked / total * 100, 1)
    stats.threat_rate = round(stats.threats_detected / total * 100, 1)
    stats.avg_latency_ms = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
    stats.by_type = by_type
    stats.by_action = by_action
    stats.by_severity = by_severity
    stats.requests_by_hour = [
        {
            "hour": bucket["hour"],
            "requests": bucket["requests"],
            "threats": bucket["threats"],
            "blocked": bucket["blocked"],
            "avg_latency_ms": round(bucket["latency_sum"] / max(bucket["requests"], 1), 2),
        }
        for bucket in sorted(by_hour.values(), key=lambda b: b["hour"])
    ]
    stats.latency_series = [
        {"hour": item["hour"], "avg_latency_ms": item["avg_latency_ms"]}
        for item in stats.requests_by_hour
    ]
    return stats
