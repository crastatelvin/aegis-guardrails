"""Policy management, linting, simulation, publishing, and diffing."""

from __future__ import annotations

import difflib
import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ...config import get_settings
from ...db import AdminAudit, Approval, Policy, PolicyVersion, get_session
from ...detectors import all_detectors
from ...domain import Rail, new_id
from ...pipeline import GuardrailEngine
from ...policy import (
    DEFAULT_POLICY_YAML,
    PolicyError,
    compute_policy_hash,
    lint_policy,
    parse_policy,
    sign_policy,
)
from ..services import AuthContext, require_admin, require_auth, require_scope

router = APIRouter(prefix="/v1/admin/policies", tags=["policies"])
engine = GuardrailEngine()


class PolicyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")
    description: str = ""
    yaml: str | None = None
    publish: bool = True


class VersionUpdate(BaseModel):
    yaml: str


class LintRequest(BaseModel):
    yaml: str


class SimulateRequest(BaseModel):
    yaml: str | None = None
    policy_version_id: str | None = None
    rail: Literal["input", "output", "retrieval", "tool"] = "input"
    text: str
    system_prompt: str | None = None
    context: str | None = None
    schema_: dict[str, Any] | None = Field(default=None, alias="schema")
    mode: Literal["enforce", "log_only", "shadow"] = "enforce"
    canary: str | None = None


def _version_public(version: PolicyVersion) -> dict:
    return {
        "id": version.id,
        "policy_id": version.policy_id,
        "version": version.version,
        "yaml": version.yaml,
        "status": version.status,
        "sha256": version.sha256,
        "created_by": version.created_by,
        "created_at": version.created_at,
        "published_at": version.published_at,
    }


def _policy_public(policy: Policy, active: PolicyVersion | None, version_count: int) -> dict:
    return {
        "id": policy.id,
        "name": policy.name,
        "description": policy.description,
        "status": policy.status,
        "active_version_id": policy.active_version_id,
        "active_version": active.version if active else None,
        "active_sha256": active.sha256 if active else None,
        "version_count": version_count,
        "created_at": policy.created_at,
        "updated_at": policy.updated_at,
    }


async def _known_detectors(session: AsyncSession, tenant_id: str) -> set[str]:
    return {d.id for d in all_detectors()}


async def _load_policy(session: AsyncSession, auth: AuthContext, policy_id: str) -> Policy:
    policy = await session.get(Policy, policy_id)
    if policy is None or policy.tenant_id != auth.tenant_id:
        raise HTTPException(status_code=404, detail={"code": "AEG-4042", "message": "Policy not found"})
    return policy


@router.get("")
async def list_policies(
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> list[dict]:
    require_scope(auth, "policies:read")
    policies = (
        await session.execute(
            select(Policy).where(Policy.tenant_id == auth.tenant_id).order_by(Policy.created_at.asc())
        )
    ).scalars().all()
    result = []
    for policy in policies:
        active = await session.get(PolicyVersion, policy.active_version_id) if policy.active_version_id else None
        count = int(
            (
                await session.execute(select(func.count()).select_from(PolicyVersion).where(PolicyVersion.policy_id == policy.id))
            ).scalar_one()
        )
        result.append(_policy_public(policy, active, count))
    return result


@router.post("", status_code=201)
async def create_policy(
    body: PolicyCreate,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_admin(auth)
    existing = (
        await session.execute(
            select(Policy).where(Policy.tenant_id == auth.tenant_id, Policy.name == body.name)
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=409, detail={"code": "AEG-4091", "message": f"Policy '{body.name}' already exists"})
    yaml_source = body.yaml or DEFAULT_POLICY_YAML
    try:
        compiled = parse_policy(yaml_source)
    except PolicyError as exc:
        raise HTTPException(status_code=422, detail={"code": "AEG-4220", "message": str(exc)}) from exc
    known = await _known_detectors(session, auth.tenant_id)
    lint = lint_policy(yaml_source, known)
    if not lint["valid"]:
        raise HTTPException(status_code=422, detail={"code": "AEG-4220", "message": "; ".join(lint["errors"]), "lint": lint})
    policy = Policy(
        id=new_id("pol"),
        tenant_id=auth.tenant_id,
        app_id=auth.app_id,
        name=body.name,
        description=body.description or compiled.description.strip(),
    )
    session.add(policy)
    await session.flush()
    version = PolicyVersion(
        id=new_id("pver"),
        policy_id=policy.id,
        version=1,
        yaml=yaml_source,
        status="published" if body.publish else "draft",
        sha256=compute_policy_hash(yaml_source),
        signature=sign_policy(yaml_source, get_settings().secret_key) if body.publish else "",
        created_by=auth.name,
        published_at=datetime.now(UTC) if body.publish else None,
    )
    session.add(version)
    await session.flush()
    if body.publish:
        policy.active_version_id = version.id
    await session.commit()
    return {
        **_policy_public(policy, version if body.publish else None, 1),
        "versions": [_version_public(version)],
    }


@router.post("/lint")
async def lint_endpoint(
    body: LintRequest,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_scope(auth, "policies:read")
    known = {d.id for d in all_detectors()}
    return lint_policy(body.yaml, known)


@router.get("/{policy_id}")
async def get_policy_detail(
    policy_id: str,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_scope(auth, "policies:read")
    policy = await _load_policy(session, auth, policy_id)
    versions = (
        await session.execute(
            select(PolicyVersion).where(PolicyVersion.policy_id == policy.id).order_by(PolicyVersion.version.desc())
        )
    ).scalars().all()
    active = next((v for v in versions if v.id == policy.active_version_id), None)
    return {
        **_policy_public(policy, active, len(versions)),
        "versions": [_version_public(v) for v in versions],
    }


@router.post("/{policy_id}/versions", status_code=201)
async def create_version(
    policy_id: str,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_admin(auth)
    policy = await _load_policy(session, auth, policy_id)
    active = await session.get(PolicyVersion, policy.active_version_id) if policy.active_version_id else None
    latest_number = int(
        (
            await session.execute(select(func.max(PolicyVersion.version)).where(PolicyVersion.policy_id == policy.id))
        ).scalar_one()
        or 0
    )
    yaml_source = active.yaml if active else DEFAULT_POLICY_YAML
    version = PolicyVersion(
        id=new_id("pver"),
        policy_id=policy.id,
        version=latest_number + 1,
        yaml=yaml_source,
        status="draft",
        sha256=compute_policy_hash(yaml_source),
        created_by=auth.name,
    )
    session.add(version)
    await session.commit()
    return _version_public(version)


@router.put("/{policy_id}/versions/{version_id}")
async def update_version(
    policy_id: str,
    version_id: str,
    body: VersionUpdate,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_admin(auth)
    policy = await _load_policy(session, auth, policy_id)
    version = await session.get(PolicyVersion, version_id)
    if version is None or version.policy_id != policy.id:
        raise HTTPException(status_code=404, detail={"code": "AEG-4041", "message": "Policy version not found"})
    if version.status == "published":
        raise HTTPException(
            status_code=409,
            detail={"code": "AEG-4092", "message": "Published versions are immutable; create a new draft version"},
        )
    try:
        parse_policy(body.yaml)
    except PolicyError as exc:
        raise HTTPException(status_code=422, detail={"code": "AEG-4220", "message": str(exc)}) from exc
    version.yaml = body.yaml
    version.sha256 = compute_policy_hash(body.yaml)
    await session.commit()
    return _version_public(version)


@router.post("/{policy_id}/versions/{version_id}/publish")
async def publish_version(
    policy_id: str,
    version_id: str,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_admin(auth)
    policy = await _load_policy(session, auth, policy_id)
    version = await session.get(PolicyVersion, version_id)
    if version is None or version.policy_id != policy.id:
        raise HTTPException(status_code=404, detail={"code": "AEG-4041", "message": "Policy version not found"})
    known = await _known_detectors(session, auth.tenant_id)
    lint = lint_policy(version.yaml, known)
    if not lint["valid"]:
        raise HTTPException(status_code=422, detail={"code": "AEG-4220", "message": "; ".join(lint["errors"]), "lint": lint})
    compiled = parse_policy(version.yaml)
    runtime = get_settings()
    if runtime.require_policy_approval:
        subject_hash = hashlib.sha256(
            f"{policy.id}:{version.id}:{compute_policy_hash(version.yaml)}".encode()
        ).hexdigest()
        approved = (
            await session.execute(
                select(Approval).where(
                    Approval.tenant_id == auth.tenant_id,
                    Approval.kind == "policy_publish",
                    Approval.subject_hash == subject_hash,
                    Approval.status == "approved",
                )
            )
        ).scalars().first()
        if approved is None:
            pending = (
                await session.execute(
                    select(Approval).where(
                        Approval.tenant_id == auth.tenant_id,
                        Approval.kind == "policy_publish",
                        Approval.subject_hash == subject_hash,
                        Approval.status == "pending",
                    )
                )
            ).scalars().first()
            if pending is None:
                pending = Approval(
                    tenant_id=auth.tenant_id,
                    kind="policy_publish",
                    subject_hash=subject_hash,
                    status="pending",
                    requested_by=auth.name,
                    reason=f"Publish {policy.name} v{version.version} (sha256 {version.sha256[:12]})",
                    expires_at=datetime.now(UTC) + timedelta(hours=24),
                )
                session.add(pending)
                await session.flush()
                session.add(
                    AdminAudit(
                        tenant_id=auth.tenant_id,
                        actor=auth.name,
                        action="policy.publish_requested",
                        target=f"{policy.name}@v{version.version}",
                        detail={"approval_id": pending.id, "subject_hash": subject_hash},
                    )
                )
                await session.commit()
            raise HTTPException(
                status_code=409,
                detail={
                    "code": "AEG-4096",
                    "message": "Publishing requires approval from a second admin",
                    "approval_id": pending.id,
                    "approval_required": True,
                },
            )
    version.status = "published"
    version.published_at = datetime.now(UTC)
    version.signature = sign_policy(version.yaml, get_settings().secret_key)
    version.sha256 = compute_policy_hash(version.yaml)
    policy.active_version_id = version.id
    if compiled.description:
        policy.description = compiled.description.strip()
    await session.commit()
    return {
        "policy": _policy_public(policy, version, int((await session.execute(select(func.count()).select_from(PolicyVersion).where(PolicyVersion.policy_id == policy.id))).scalar_one())),
        "version": _version_public(version),
    }


@router.post("/{policy_id}/rollback/{version_id}")
async def rollback_version(
    policy_id: str,
    version_id: str,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_admin(auth)
    policy = await _load_policy(session, auth, policy_id)
    version = await session.get(PolicyVersion, version_id)
    if version is None or version.policy_id != policy.id:
        raise HTTPException(status_code=404, detail={"code": "AEG-4041", "message": "Policy version not found"})
    if version.status != "published":
        raise HTTPException(status_code=409, detail={"code": "AEG-4093", "message": "Only published versions can be activated"})
    policy.active_version_id = version.id
    await session.commit()
    return {
        "id": policy.id,
        "name": policy.name,
        "active_version_id": policy.active_version_id,
        "active_version": version.version,
    }


@router.get("/{policy_id}/diff")
async def diff_versions(
    policy_id: str,
    from_version: str = Query(alias="from"),
    to_version: str = Query(alias="to"),
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_scope(auth, "policies:read")
    policy = await _load_policy(session, auth, policy_id)
    left = await session.get(PolicyVersion, from_version)
    right = await session.get(PolicyVersion, to_version)
    if left is None or right is None or left.policy_id != policy.id or right.policy_id != policy.id:
        raise HTTPException(status_code=404, detail={"code": "AEG-4041", "message": "Policy version not found"})
    diff_lines = list(
        difflib.unified_diff(
            left.yaml.splitlines(),
            right.yaml.splitlines(),
            fromfile=f"{policy.name}@v{left.version}",
            tofile=f"{policy.name}@v{right.version}",
            lineterm="",
        )
    )
    return {"from_version": left.version, "to_version": right.version, "diff": "\n".join(diff_lines)}


@router.post("/{policy_id}/simulate")
async def simulate_policy(
    policy_id: str,
    body: SimulateRequest,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    require_scope(auth, "policies:read")
    policy = await _load_policy(session, auth, policy_id)
    yaml_source = body.yaml
    if yaml_source is None:
        if body.policy_version_id:
            version = await session.get(PolicyVersion, body.policy_version_id)
            if version is None or version.policy_id != policy.id:
                raise HTTPException(status_code=404, detail={"code": "AEG-4041", "message": "Policy version not found"})
            yaml_source = version.yaml
        else:
            active = await session.get(PolicyVersion, policy.active_version_id) if policy.active_version_id else None
            yaml_source = active.yaml if active else DEFAULT_POLICY_YAML
    try:
        compiled = parse_policy(yaml_source)
    except PolicyError as exc:
        raise HTTPException(status_code=422, detail={"code": "AEG-4220", "message": str(exc)}) from exc
    if body.rail == "input":
        decision = await engine.check(
            Rail.INPUT,
            body.text,
            tenant_id=auth.tenant_id,
            app_id=auth.app_id,
            policy=compiled,
            system_prompt=body.system_prompt,
            context_text=body.context,
            schema=body.schema_,
            mode=body.mode,
            extra={"canary": body.canary},
        )
    elif body.rail == "output":
        decision = await engine.check(
            Rail.OUTPUT,
            body.text,
            tenant_id=auth.tenant_id,
            app_id=auth.app_id,
            policy=compiled,
            system_prompt=body.system_prompt,
            context_text=body.context,
            schema=body.schema_,
            mode=body.mode,
            extra={"canary": body.canary},
        )
    elif body.rail == "retrieval":
        outcome = await engine.check_retrieval(
            [{"id": "sim-chunk", "text": body.text}],
            tenant_id=auth.tenant_id,
            app_id=auth.app_id,
            policy=compiled,
            mode=body.mode,
        )
        decision = outcome["decisions"][0]
    else:
        parts = body.text.split("\n", 1)
        tool_name = parts[0].removeprefix("tool:").strip() or "tool"
        args = parts[1].removeprefix("args:").strip() if len(parts) > 1 else "{}"
        decision = await engine.check_tool_call(
            tool_name,
            args,
            tenant_id=auth.tenant_id,
            app_id=auth.app_id,
            policy=compiled,
            mode=body.mode,
        )
    return {
        "decision": decision.model_dump(mode="json"),
        "policy": {"name": compiled.name, "sha256": compiled.sha256},
        "simulated": True,
    }
