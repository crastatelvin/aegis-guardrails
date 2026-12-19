"""Gateway service helpers: auth context, policy loading, decision persistence."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import append_event
from ..config import get_settings
from ..db import (
    ApiKey,
    AuditEvent,
    Policy,
    PolicyVersion,
    get_session,
)
from ..domain import Decision
from ..gateway.events import broadcast_event
from ..policy import CompiledPolicy, default_policy, parse_policy
from ..security import key_prefix_from, verify_api_key


@dataclass
class AuthContext:
    key_id: str
    tenant_id: str
    app_id: str
    name: str
    scopes: list[str]
    env: str

    @property
    def is_admin(self) -> bool:
        return "*" in self.scopes or "admin" in self.scopes or "admin:*" in self.scopes

    def has_scope(self, scope: str) -> bool:
        if "*" in self.scopes or "admin" in self.scopes:
            return True
        if scope in self.scopes:
            return True
        prefix = scope.split(":")[0]
        return f"{prefix}:*" in self.scopes


async def authenticate_raw(session: AsyncSession, raw_key: str | None) -> AuthContext:
    if not raw_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "AEG-4001", "message": "Missing API key. Provide Authorization: Bearer <key> or X-API-Key."},
        )
    prefix = key_prefix_from(raw_key)
    if not prefix:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail={"code": "AEG-4001", "message": "Invalid API key format."})
    row = (await session.execute(select(ApiKey).where(ApiKey.prefix == prefix))).scalar_one_or_none()
    if row is None or not verify_api_key(raw_key, row.key_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail={"code": "AEG-4002", "message": "Invalid API key."})
    if row.revoked_at is not None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail={"code": "AEG-4003", "message": "API key has been revoked."})
    if row.expires_at is not None:
        expires = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=UTC)
        if expires < datetime.now(UTC):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail={"code": "AEG-4004", "message": "API key has expired."})
    row.last_used_at = datetime.now(UTC)
    await session.flush()
    return AuthContext(
        key_id=row.id,
        tenant_id=row.tenant_id,
        app_id=row.app_id,
        name=row.name,
        scopes=list(row.scopes or []),
        env=row.env,
    )


async def authenticate(request: Request, session: AsyncSession) -> AuthContext:
    raw_key = None
    auth_header = request.headers.get("authorization")
    if auth_header and auth_header.lower().startswith("bearer "):
        raw_key = auth_header[7:].strip()
    if not raw_key:
        raw_key = request.headers.get("x-api-key")
    return await authenticate_raw(session, raw_key)


async def require_auth(request: Request, session: AsyncSession = Depends(get_session)) -> AuthContext:
    return await authenticate(request, session)


def require_admin(auth: AuthContext) -> AuthContext:
    if not auth.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "AEG-4010", "message": "Admin scope is required for this operation."},
        )
    return auth


def require_scope(auth: AuthContext, scope: str) -> None:
    if not auth.has_scope(scope):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "AEG-4011", "message": f"Missing required scope: {scope}"},
        )


async def get_policy(
    session: AsyncSession,
    tenant_id: str,
    app_id: str,
    *,
    policy_name: str | None = None,
    version_id: str | None = None,
) -> CompiledPolicy:
    if version_id:
        version = await session.get(PolicyVersion, version_id)
        if version is None:
            raise HTTPException(status_code=404, detail={"code": "AEG-4041", "message": "Policy version not found"})
        parent = await session.get(Policy, version.policy_id)
        if parent is None or parent.tenant_id != tenant_id:
            raise HTTPException(status_code=404, detail={"code": "AEG-4041", "message": "Policy version not found"})
        return _compiled_from_version(version, parent.name, get_settings().secret_key)

    query = select(Policy).where(Policy.tenant_id == tenant_id, Policy.app_id == app_id)
    if policy_name:
        query = query.where(Policy.name == policy_name)
    policies = (await session.execute(query)).scalars().all()
    policy = None
    if policy_name:
        policy = policies[0] if policies else None
    else:
        policy = next((p for p in policies if p.name == "default"), policies[0] if policies else None)
    if policy is None or not policy.active_version_id:
        if policy_name:
            raise HTTPException(status_code=404, detail={"code": "AEG-4042", "message": f"Policy '{policy_name}' not found"})
        return default_policy()
    version = await session.get(PolicyVersion, policy.active_version_id)
    if version is None:
        return default_policy()
    return _compiled_from_version(version, policy.name, get_settings().secret_key)


def _compiled_from_version(version: PolicyVersion, policy_name: str, secret: str) -> CompiledPolicy:
    compiled = parse_policy(version.yaml)
    # Preserve policy name from the parent if metadata name is generic.
    if compiled.name and compiled.name != "default":
        return compiled
    return compiled.model_copy(update={"name": policy_name})


async def log_decision(
    session: AsyncSession,
    auth: AuthContext,
    decision: Decision,
    *,
    input_text: str = "",
    output_text: str = "",
    metadata: dict | None = None,
) -> AuditEvent:
    event = await append_event(
        session,
        auth.tenant_id,
        auth.app_id,
        decision,
        input_text=input_text,
        output_text=output_text,
        metadata=metadata,
    )
    await session.commit()
    await broadcast_event(
        auth.tenant_id,
        {
            "event": "decision",
            "data": {
                "id": event.id,
                "audit_id": event.id,
                "request_id": event.request_id,
                "ts": event.ts.isoformat() if event.ts else None,
                "rail": event.rail,
                "action": event.action,
                "severity": event.severity,
                "risk_score": event.risk_score,
                "categories": event.categories or [],
                "reason": event.reason,
                "policy_version": event.policy_version,
                "provider": event.provider,
                "model": event.model,
                "latency_ms": event.latency_ms or {},
                "input_preview": event.input_preview,
                "tenant_id": event.tenant_id,
            },
        },
    )
    return event


def decision_payload(decision: Decision) -> dict:
    data = decision.model_dump(mode="json")
    return data
