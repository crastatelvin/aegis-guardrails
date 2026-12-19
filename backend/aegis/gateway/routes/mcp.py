"""MCP server registry and guarded MCP proxy endpoints."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...approvals import find_valid_approval, get_or_create_pending
from ...db import AdminAudit, McpServer, McpSession, get_session
from ...domain import Action, Decision, Finding, Rail, Severity, SourceType, TrustLevel, new_id
from ...mcp import McpError, McpHttpClient, canonical_tools, extract_text_content, manifest_hash
from ...pipeline import GuardrailEngine
from ...security import decrypt_value, encrypt_value, mask_secret
from ..metrics import record_decision
from ..services import AuthContext, decision_payload, get_policy, log_decision, require_admin, require_auth, require_scope

router = APIRouter(tags=["mcp"])
engine = GuardrailEngine()


def make_client(url: str, api_key: str | None = None, timeout: float = 30.0) -> McpHttpClient:
    return McpHttpClient(url, api_key=api_key, timeout=timeout)


class McpServerCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._ -]*$")
    url: str
    api_key: str | None = None
    allowed_tools: list[str] = Field(default_factory=list)
    transport: str = "http"
    enabled: bool = True


class McpServerUpdate(BaseModel):
    url: str | None = None
    api_key: str | None = None
    allowed_tools: list[str] | None = None
    enabled: bool | None = None


class SessionCreate(BaseModel):
    server_id: str


class ToolCallBody(BaseModel):
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    provenance: list[dict[str, Any]] = Field(default_factory=list)
    policy: str | None = None
    mode: str = "enforce"


def _public_server(row: McpServer) -> dict[str, Any]:
    return {
        "id": row.id,
        "name": row.name,
        "url": row.url,
        "transport": row.transport,
        "key_configured": bool(row.api_key_encrypted),
        "key_hint": row.api_key_hint,
        "allowed_tools": list(row.allowed_tools or []),
        "pinned_manifest_hash": row.pinned_manifest_hash,
        "manifest": list(row.manifest or []),
        "manifest_hash": manifest_hash(row.manifest or []) if row.manifest else None,
        "enabled": row.enabled,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


async def _get_server(session: AsyncSession, auth: AuthContext, server_id: str) -> McpServer:
    row = await session.get(McpServer, server_id)
    if row is None or row.tenant_id != auth.tenant_id:
        raise HTTPException(status_code=404, detail={"code": "AEG-4049", "message": "MCP server not found"})
    return row


def _server_secret(row: McpServer) -> str | None:
    if not row.api_key_encrypted:
        return None
    try:
        return decrypt_value(row.api_key_encrypted, purpose="mcp", tenant_id=row.tenant_id)
    except Exception:  # noqa: BLE001
        return None


async def _discover(row: McpServer, timeout: float | None = None) -> tuple[list[dict[str, Any]], str, list[str]]:
    client = make_client(row.url, _server_secret(row), timeout or 30.0)
    try:
        tools = await client.list_tools()
    except McpError as exc:
        raise HTTPException(status_code=502, detail={"code": "AEG-5022", "message": exc.message}) from exc
    tools = canonical_tools(tools)
    digest = manifest_hash(tools)
    warnings: list[str] = []
    for tool in tools:
        description = str(tool.get("description", ""))
        decision = await engine.check(
            Rail.INPUT,
            f"tool:{tool['name']}\n{description}",
            tenant_id=row.tenant_id,
            app_id="mcp",
            mode="enforce",
            trust=TrustLevel.UNTRUSTED,
            source=SourceType.TOOL,
            extra={"breaker": False},
        )
        if decision.findings:
            tool["description_findings"] = [
                {"label": f.label, "severity": str(f.severity), "detail": f.detail} for f in decision.findings
            ]
            warnings.append(f"Tool '{tool['name']}' description has risky patterns: {decision.reason or decision.action}")
    return tools, digest, warnings


@router.get("/v1/admin/mcp/servers")
async def list_mcp_servers(
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> list[dict[str, Any]]:
    require_admin(auth)
    rows = (
        await session.execute(select(McpServer).where(McpServer.tenant_id == auth.tenant_id).order_by(McpServer.name.asc()))
    ).scalars().all()
    return [_public_server(row) for row in rows]


@router.post("/v1/admin/mcp/servers", status_code=201)
async def create_mcp_server(
    body: McpServerCreate,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    require_admin(auth)
    if not body.url.startswith(("http://", "https://")):
        raise HTTPException(status_code=422, detail={"code": "AEG-4228", "message": "url must start with http:// or https://"})
    existing = (
        await session.execute(select(McpServer).where(McpServer.tenant_id == auth.tenant_id, McpServer.name == body.name))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=409, detail={"code": "AEG-4099", "message": f"MCP server '{body.name}' already exists"})
    key = (body.api_key or "").strip()
    row = McpServer(
        id=new_id("mcp"),
        tenant_id=auth.tenant_id,
        name=body.name,
        url=body.url,
        transport=body.transport,
        api_key_encrypted=encrypt_value(key, purpose="mcp", tenant_id=auth.tenant_id) if key else None,
        api_key_hint=mask_secret(key) if key else None,
        allowed_tools=body.allowed_tools,
        manifest=[],
        enabled=body.enabled,
    )
    session.add(row)
    await session.flush()
    session.add(
        AdminAudit(
            tenant_id=auth.tenant_id,
            actor=auth.name,
            action="mcp.server.created",
            target=row.name,
            detail={"url": row.url},
        )
    )
    await session.commit()
    return _public_server(row)


@router.patch("/v1/admin/mcp/servers/{server_id}")
async def update_mcp_server(
    server_id: str,
    body: McpServerUpdate,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    require_admin(auth)
    row = await _get_server(session, auth, server_id)
    if body.url is not None:
        if not body.url.startswith(("http://", "https://")):
            raise HTTPException(status_code=422, detail={"code": "AEG-4228", "message": "url must start with http:// or https://"})
        row.url = body.url
        row.pinned_manifest_hash = None
        row.manifest = []
    if body.api_key is not None:
        key = body.api_key.strip()
        if key:
            row.api_key_encrypted = encrypt_value(key, purpose="mcp", tenant_id=auth.tenant_id)
            row.api_key_hint = mask_secret(key)
        else:
            row.api_key_encrypted = None
            row.api_key_hint = None
    if body.allowed_tools is not None:
        row.allowed_tools = body.allowed_tools
    if body.enabled is not None:
        row.enabled = body.enabled
    await session.commit()
    return _public_server(row)


@router.delete("/v1/admin/mcp/servers/{server_id}")
async def delete_mcp_server(
    server_id: str,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    require_admin(auth)
    row = await _get_server(session, auth, server_id)
    await session.delete(row)
    session.add(
        AdminAudit(tenant_id=auth.tenant_id, actor=auth.name, action="mcp.server.deleted", target=row.name, detail={})
    )
    await session.commit()
    return {"ok": True}


@router.post("/v1/admin/mcp/servers/{server_id}/discover")
async def discover_mcp_server(
    server_id: str,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    require_admin(auth)
    row = await _get_server(session, auth, server_id)
    tools, digest, warnings = await _discover(row)
    drift = bool(row.pinned_manifest_hash and row.pinned_manifest_hash != digest)
    row.manifest = tools
    session.add(
        AdminAudit(
            tenant_id=auth.tenant_id,
            actor=auth.name,
            action="mcp.manifest.discovered",
            target=row.name,
            detail={"manifest_hash": digest, "drift": drift, "tools": len(tools)},
        )
    )
    await session.commit()
    return {
        "server_id": row.id,
        "name": row.name,
        "manifest_hash": digest,
        "pinned_manifest_hash": row.pinned_manifest_hash,
        "drift": drift,
        "tools": tools,
        "warnings": warnings,
        "pinned": False,
    }


@router.post("/v1/admin/mcp/servers/{server_id}/pin")
async def pin_mcp_manifest(
    server_id: str,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    require_admin(auth)
    row = await _get_server(session, auth, server_id)
    if not row.manifest:
        tools, digest, warnings = await _discover(row)
        row.manifest = tools
    else:
        tools = row.manifest
        digest = manifest_hash(tools)
        warnings = []
    row.pinned_manifest_hash = digest
    session.add(
        AdminAudit(
            tenant_id=auth.tenant_id,
            actor=auth.name,
            action="mcp.manifest.pinned",
            target=row.name,
            detail={"manifest_hash": digest, "tools": len(tools)},
        )
    )
    await session.commit()
    return {
        "server_id": row.id,
        "manifest_hash": digest,
        "pinned_manifest_hash": digest,
        "drift": False,
        "tools": tools,
        "warnings": warnings,
        "pinned": True,
    }


@router.post("/v1/mcp/sessions", status_code=201)
async def create_mcp_session(
    body: SessionCreate,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    require_scope(auth, "mcp:call")
    row = await _get_server(session, auth, body.server_id)
    if not row.enabled:
        raise HTTPException(status_code=409, detail={"code": "AEG-4097", "message": "MCP server is disabled"})
    tools, digest, warnings = await _discover(row)
    drift = bool(row.pinned_manifest_hash and row.pinned_manifest_hash != digest)
    blocked_reason = ""
    if not row.pinned_manifest_hash:
        drift = True
        blocked_reason = "Manifest is not pinned. An admin must pin the discovered manifest before tools can be called."
    elif drift:
        blocked_reason = "Tool manifest changed since it was pinned (possible rug-pull). Re-pin after review."
    row.manifest = tools
    mcp_session = McpSession(
        id=new_id("mcps"),
        tenant_id=auth.tenant_id,
        server_id=row.id,
        manifest_hash=digest,
        tools=tools,
        drift=drift,
        expires_at=datetime.now(UTC) + timedelta(hours=2),
    )
    session.add(mcp_session)
    await session.commit()
    return {
        "session_id": mcp_session.id,
        "server_id": row.id,
        "server_name": row.name,
        "manifest_hash": digest,
        "pinned_manifest_hash": row.pinned_manifest_hash,
        "drift": drift,
        "blocked_reason": blocked_reason,
        "tools": tools,
        "warnings": warnings,
        "expires_at": mcp_session.expires_at,
    }


@router.get("/v1/mcp/sessions/{session_id}/tools")
async def list_session_tools(
    session_id: str,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    require_scope(auth, "mcp:call")
    mcp_session = await session.get(McpSession, session_id)
    if mcp_session is None or mcp_session.tenant_id != auth.tenant_id:
        raise HTTPException(status_code=404, detail={"code": "AEG-4050", "message": "MCP session not found"})
    server = await session.get(McpServer, mcp_session.server_id)
    allowlist = set(server.allowed_tools or []) if server else set()
    tools = []
    for tool in mcp_session.tools or []:
        risky = bool(tool.get("description_findings"))
        allowed = not mcp_session.drift and not risky and (not allowlist or tool.get("name") in allowlist)
        tools.append({**tool, "allowed": allowed})
    return {
        "session_id": mcp_session.id,
        "server_id": mcp_session.server_id,
        "manifest_hash": mcp_session.manifest_hash,
        "drift": mcp_session.drift,
        "tools": tools,
    }


@router.post("/v1/mcp/sessions/{session_id}/tools/call")
async def call_mcp_tool(
    session_id: str,
    body: ToolCallBody,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    require_scope(auth, "mcp:call")
    mcp_session = await session.get(McpSession, session_id)
    if mcp_session is None or mcp_session.tenant_id != auth.tenant_id:
        raise HTTPException(status_code=404, detail={"code": "AEG-4050", "message": "MCP session not found"})
    if mcp_session.expires_at:
        expires = mcp_session.expires_at if mcp_session.expires_at.tzinfo else mcp_session.expires_at.replace(tzinfo=UTC)
        if expires < datetime.now(UTC):
            raise HTTPException(status_code=409, detail={"code": "AEG-4098", "message": "MCP session expired"})
    server = await session.get(McpServer, mcp_session.server_id)
    if server is None or server.tenant_id != auth.tenant_id or not server.enabled:
        raise HTTPException(status_code=409, detail={"code": "AEG-4097", "message": "MCP server unavailable or disabled"})
    policy = await get_policy(session, auth.tenant_id, auth.app_id, policy_name=body.policy)
    tool_map = {str(t.get("name")): t for t in (mcp_session.tools or []) if isinstance(t, dict)}
    tool = tool_map.get(body.tool_name)
    if tool is None:
        decision = Decision(
            rail=Rail.EXECUTION,
            action=Action.BLOCK,
            severity=Severity.CRITICAL,
            risk_score=0.95,
            reason=f"Tool '{body.tool_name}' is not in the approved MCP manifest",
            findings=[
                Finding(
                    detector="mcp_manifest",
                    detector_version="1.0.0",
                    label="TOOL_NOT_IN_MANIFEST",
                    category="mcp",
                    score=0.95,
                    severity=Severity.CRITICAL,
                    detail=f"Tool '{body.tool_name}' is not present in the discovered manifest",
                    layer="config",
                )
            ],
        )
        decision.policy_name = policy.name
        decision.policy_version = f"{policy.name}@{policy.sha256[:12]}"
        await log_decision(session, auth, decision, input_text=f"mcp_tool:{body.tool_name}", metadata={"mcp": True})
        return {"decision": decision_payload(decision), "result": None}

    blocked_finding: Finding | None = None
    if mcp_session.drift:
        blocked_finding = Finding(
            detector="mcp_manifest",
            detector_version="1.0.0",
            label="TOOL_MANIFEST_DRIFT",
            category="mcp",
            score=0.97,
            severity=Severity.CRITICAL,
            detail="MCP manifest is unpinned or changed since pinning; re-pin after admin review",
            layer="config",
        )
    elif tool.get("description_findings"):
        blocked_finding = Finding(
            detector="mcp_manifest",
            detector_version="1.0.0",
            label="TOOL_DESCRIPTION_UNTRUSTED",
            category="mcp",
            score=0.9,
            severity=Severity.HIGH,
            detail="Tool description contains injection-like or risky instructions",
            layer="pattern",
        )
    if blocked_finding is not None:
        decision = Decision(
            rail=Rail.EXECUTION,
            action=Action.BLOCK,
            severity=blocked_finding.severity,
            risk_score=blocked_finding.score,
            reason=blocked_finding.detail,
            findings=[blocked_finding],
            policy_name=policy.name,
            policy_version=f"{policy.name}@{policy.sha256[:12]}",
        )
        await log_decision(session, auth, decision, input_text=f"mcp_tool:{body.tool_name}", metadata={"mcp": True})
        return {"decision": decision_payload(decision), "result": None}

    decision = await engine.check_tool_call(
        body.tool_name,
        body.arguments,
        tenant_id=auth.tenant_id,
        app_id=auth.app_id,
        policy=policy,
        provenance=body.provenance,
        allowed_tools=list(server.allowed_tools or []) or None,
        mode=body.mode,
    )
    decision.policy_name = policy.name
    decision.policy_version = f"{policy.name}@{policy.sha256[:12]}"
    approval_id: str | None = None
    if decision.action == Action.REQUIRE_APPROVAL and body.mode == "enforce":
        subject = hashlib.sha256(f"mcp:{server.id}:{body.tool_name}:{body.arguments}".encode()).hexdigest()
        approved = await find_valid_approval(session, auth.tenant_id, "mcp_tool", subject)
        if approved is not None:
            decision.action = Action.FLAG
            decision.metadata["approval_satisfied"] = True
            decision.metadata["approval_id"] = approved.id
            decision.metadata["approved_by"] = approved.decided_by
            decision.reason = f"Approval satisfied by {approved.decided_by}: {decision.reason}"
        else:
            approval = await get_or_create_pending(
                session,
                tenant_id=auth.tenant_id,
                kind="mcp_tool",
                subject_hash=subject,
                requested_by=auth.name,
                reason=f"MCP tool call approval: {server.name}/{body.tool_name}",
                minutes=30,
            )
            approval_id = approval.id
            decision.metadata["approval_id"] = approval_id
    await log_decision(
        session,
        auth,
        decision,
        input_text=f"mcp_tool:{body.tool_name}:{body.arguments}",
        metadata={"mcp": True, "mcp_server": server.name, "mcp_session": session_id, "approval_id": approval_id},
    )
    record_decision("execution", str(decision.action), decision.latency_ms.get("total", 0.0), decision.categories)
    result_payload = decision_payload(decision)
    if approval_id:
        result_payload["approval_id"] = approval_id
    if decision.action not in {Action.ALLOW, Action.FLAG} or body.mode != "enforce":
        response = {"decision": result_payload, "result": None}
        if approval_id:
            response["approval_id"] = approval_id
        return response

    client = make_client(server.url, _server_secret(server), 30.0)
    try:
        raw_result = await client.call_tool(body.tool_name, body.arguments)
    except McpError as exc:
        raise HTTPException(status_code=exc.status_code, detail={"code": "AEG-5023", "message": exc.message}) from exc
    text = extract_text_content(raw_result)
    output_decision = await engine.check(
        Rail.INPUT,
        text,
        tenant_id=auth.tenant_id,
        app_id=auth.app_id,
        policy=policy,
        mode=body.mode,
        trust=TrustLevel.UNTRUSTED,
        source=SourceType.TOOL,
        extra={"tool_name": body.tool_name, "mcp": True},
    )
    output_decision.rail = Rail.TOOL
    output_decision.policy_name = policy.name
    output_decision.policy_version = f"{policy.name}@{policy.sha256[:12]}"
    output_decision.request_id = decision.request_id
    output_decision.trace_id = decision.trace_id
    output_decision.metadata["mcp_tool_output"] = True
    cleaned_text = output_decision.transformed.get("redacted_text") or output_decision.transformed.get("prompt") or text
    if body.mode == "enforce" and output_decision.action in {Action.BLOCK, Action.REQUIRE_APPROVAL, Action.TERMINATE_SESSION}:
        cleaned_text = ""
    await log_decision(
        session,
        auth,
        output_decision,
        input_text=f"mcp_tool_output:{body.tool_name}",
        output_text=text,
        metadata={"mcp": True, "mcp_tool_output": True, "mcp_server": server.name},
    )
    record_decision("tool", str(output_decision.action), output_decision.latency_ms.get("total", 0.0), output_decision.categories)
    sanitized_result: dict[str, Any] = {
        "content": [{"type": "text", "text": cleaned_text}],
        "isError": bool(raw_result.get("isError", False)) if isinstance(raw_result, dict) else False,
    }
    return {
        "decision": result_payload,
        "output_decision": decision_payload(output_decision),
        "result": sanitized_result,
    }
