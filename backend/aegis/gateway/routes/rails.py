"""Guardrail rail endpoints: input, output, retrieval, tool-call, session."""

from __future__ import annotations

import hashlib
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...approvals import find_valid_approval, get_or_create_pending
from ...db import SessionState, get_session
from ...domain import Action, Decision, Finding, Rail, Severity, SourceType, TrustLevel
from ...normalize import provenance_for_role
from ...pipeline import GuardrailEngine
from ...policy import CompiledPolicy
from ..metrics import record_decision
from ..services import AuthContext, decision_payload, get_policy, log_decision, require_auth

router = APIRouter(prefix="/v1/rails", tags=["rails"])
engine = GuardrailEngine()

ACTION_ORDER = [
    Action.ALLOW,
    Action.FLAG,
    Action.REDACT,
    Action.QUARANTINE,
    Action.DROP,
    Action.REPLACE,
    Action.REQUIRE_APPROVAL,
    Action.TERMINATE_SESSION,
    Action.BLOCK,
]


class MessageIn(BaseModel):
    role: str = "user"
    content: str | list[dict[str, Any]] | None = None


class InputRequest(BaseModel):
    prompt: str | None = None
    messages: list[MessageIn] | None = None
    policy: str | None = None
    policy_version: str | None = None
    mode: Literal["enforce", "log_only", "shadow"] = "enforce"
    system_prompt: str | None = None
    context: str | None = None
    schema_: dict[str, Any] | None = Field(default=None, alias="schema")
    session_id: str | None = None
    canary: str | None = None


class OutputRequest(BaseModel):
    response: str
    prompt: str | None = None
    system_prompt: str | None = None
    context: str | None = None
    retrieved_context: str | None = None
    schema_: dict[str, Any] | None = Field(default=None, alias="schema")
    canary: str | None = None
    policy: str | None = None
    policy_version: str | None = None
    mode: Literal["enforce", "log_only", "shadow"] = "enforce"


class ChunkIn(BaseModel):
    id: str | None = None
    text: str
    source: str | None = None
    url: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class RetrievalRequest(BaseModel):
    query: str = ""
    chunks: list[ChunkIn]
    policy: str | None = None
    policy_version: str | None = None
    mode: Literal["enforce", "log_only", "shadow"] = "enforce"


class ToolIn(BaseModel):
    name: str
    server_id: str | None = None
    args: Any = Field(default_factory=dict)


class ToolCallRequest(BaseModel):
    tool: ToolIn
    provenance: list[dict[str, Any]] = Field(default_factory=list)
    allowed_tools: list[str] | None = None
    policy: str | None = None
    policy_version: str | None = None
    mode: Literal["enforce", "log_only", "shadow"] = "enforce"


class SessionTurnRequest(BaseModel):
    session_id: str
    message: str
    policy: str | None = None
    policy_version: str | None = None
    mode: Literal["enforce", "log_only", "shadow"] = "enforce"
    system_prompt: str | None = None
    risk_threshold: float = 2.5


def _content_text(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for part in content:
            if isinstance(part, dict) and isinstance(part.get("text"), str):
                parts.append(part["text"])
        return "\n".join(parts)
    return str(content)


def _decision_response(decision: Decision) -> JSONResponse:
    return JSONResponse(content=decision_payload(decision), headers=decision.headers())


def _winner(decisions: list[Decision]) -> Decision:
    if not decisions:
        return Decision(rail=Rail.INPUT)
    best = max(decisions, key=lambda d: ACTION_ORDER.index(d.action) if d.action in ACTION_ORDER else 0)
    merged_findings: list[Finding] = []
    seen: set[tuple[str, str, float]] = set()
    for decision in decisions:
        for finding in decision.findings:
            key = (finding.detector, finding.label, round(finding.score, 3))
            if key not in seen:
                seen.add(key)
                merged_findings.append(finding)
    merged = best.model_copy(deep=True)
    merged.findings = merged_findings
    merged.categories = sorted({f.category for f in merged_findings if f.category})
    merged.risk_score = max(d.risk_score for d in decisions)
    merged.severity = max((d.severity for d in decisions), key=lambda s: list(Severity).index(s))
    merged.latency_ms = {
        "total": round(sum(d.latency_ms.get("total", 0.0) for d in decisions), 2),
        "detectors": {},
    }
    return merged


async def run_input_messages(
    session: AsyncSession,
    auth: AuthContext,
    messages: list[dict[str, Any]],
    policy: CompiledPolicy,
    *,
    mode: str,
    system_prompt: str | None = None,
    context_text: str | None = None,
    session_id: str | None = None,
    canary: str | None = None,
    audit: bool = True,
) -> tuple[Decision, list[dict[str, Any]]]:
    decisions: list[Decision] = []
    safe_messages: list[dict[str, Any]] = []
    for message in messages:
        role = str(message.get("role", "user"))
        content = _content_text(message.get("content"))
        trust, source = provenance_for_role(role)
        if content.strip():
            decision = await engine.check(
                Rail.INPUT,
                content,
                tenant_id=auth.tenant_id,
                app_id=auth.app_id,
                policy=policy,
                system_prompt=system_prompt,
                context_text=context_text,
                extra={"session_id": session_id, "canary": canary, "role": role},
                mode=mode,
                trust=trust,
                source=source,
            )
            if decision.action in {Action.REDACT, Action.REPLACE}:
                replacement = decision.transformed.get("prompt") or decision.transformed.get("redacted_text")
                if replacement is not None:
                    message = {**message, "content": replacement}
            decisions.append(decision)
        else:
            decisions.append(Decision(rail=Rail.INPUT))
        safe_messages.append(message)
    merged = _winner(decisions)
    merged.transformed["messages"] = safe_messages
    if auth and audit:
        await log_decision(
            session,
            auth,
            merged,
            input_text="\n".join(_content_text(m.get("content")) for m in messages),
            metadata={"message_count": len(messages)},
        )
    record_decision("input", str(merged.action), merged.latency_ms.get("total", 0.0), merged.categories)
    return merged, safe_messages


@router.post("/input")
async def input_rail(
    body: InputRequest,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    policy = await get_policy(session, auth.tenant_id, auth.app_id, policy_name=body.policy, version_id=body.policy_version)
    if body.messages:
        messages = [{"role": m.role, "content": m.content} for m in body.messages]
        decision, safe_messages = await run_input_messages(
            session,
            auth,
            messages,
            policy,
            mode=body.mode,
            system_prompt=body.system_prompt,
            context_text=body.context,
            session_id=body.session_id,
            canary=body.canary,
        )
        return _decision_response(decision)

    prompt = (body.prompt or "").strip()
    if not prompt:
        raise HTTPException(status_code=400, detail={"code": "AEG-4005", "message": "prompt or messages is required"})
    decision = await engine.check(
        Rail.INPUT,
        prompt,
        tenant_id=auth.tenant_id,
        app_id=auth.app_id,
        policy=policy,
        schema=body.schema_,
        system_prompt=body.system_prompt,
        context_text=body.context,
        extra={"session_id": body.session_id, "canary": body.canary},
        mode=body.mode,
    )
    await log_decision(session, auth, decision, input_text=prompt)
    record_decision("input", str(decision.action), decision.latency_ms.get("total", 0.0), decision.categories)
    return _decision_response(decision)


@router.post("/output")
async def output_rail(
    body: OutputRequest,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    policy = await get_policy(session, auth.tenant_id, auth.app_id, policy_name=body.policy, version_id=body.policy_version)
    decision = await engine.check(
        Rail.OUTPUT,
        body.response,
        tenant_id=auth.tenant_id,
        app_id=auth.app_id,
        policy=policy,
        schema=body.schema_,
        system_prompt=body.system_prompt,
        context_text=body.retrieved_context or body.context or body.prompt,
        extra={"canary": body.canary},
        mode=body.mode,
        source=SourceType.MODEL,
        trust=TrustLevel.USER,
    )
    await log_decision(session, auth, decision, input_text=body.prompt or "", output_text=body.response)
    record_decision("output", str(decision.action), decision.latency_ms.get("total", 0.0), decision.categories)
    return _decision_response(decision)


@router.post("/retrieval")
async def retrieval_rail(
    body: RetrievalRequest,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    policy = await get_policy(session, auth.tenant_id, auth.app_id, policy_name=body.policy, version_id=body.policy_version)
    chunks = [chunk.model_dump() for chunk in body.chunks]
    outcome = await engine.check_retrieval(
        chunks,
        tenant_id=auth.tenant_id,
        app_id=auth.app_id,
        policy=policy,
        query=body.query,
        mode=body.mode,
    )
    for decision in outcome["decisions"]:
        if decision.action != Action.ALLOW or decision.findings:
            await log_decision(session, auth, decision, metadata={"rail": "retrieval", "query": body.query[:200]})
            record_decision("retrieval", str(decision.action), decision.latency_ms.get("total", 0.0), decision.categories)
    return {
        "query": outcome["query"],
        "chunks": outcome["chunks"],
        "summary": {
            "total": len(outcome["chunks"]),
            "allowed": sum(1 for c in outcome["chunks"] if c["action"] in {"allow", "redact"}),
            "dropped": sum(1 for c in outcome["chunks"] if c["action"] == "drop"),
            "quarantined": sum(1 for c in outcome["chunks"] if c["action"] == "quarantine"),
        },
    }


@router.post("/tool-call")
async def tool_call_rail(
    body: ToolCallRequest,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    policy = await get_policy(session, auth.tenant_id, auth.app_id, policy_name=body.policy, version_id=body.policy_version)
    decision = await engine.check_tool_call(
        body.tool.name,
        body.tool.args,
        tenant_id=auth.tenant_id,
        app_id=auth.app_id,
        policy=policy,
        provenance=body.provenance,
        allowed_tools=body.allowed_tools,
        mode=body.mode,
    )
    approval_id = None
    if decision.action == Action.REQUIRE_APPROVAL and body.mode == "enforce":
        subject = hashlib.sha256(f"{body.tool.name}:{body.tool.args}".encode()).hexdigest()
        approved = await find_valid_approval(session, auth.tenant_id, "tool", subject)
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
                kind="tool",
                subject_hash=subject,
                requested_by=auth.name,
                reason=decision.reason,
                minutes=30,
            )
            approval_id = approval.id
            decision.metadata["approval_id"] = approval_id
    await log_decision(
        session,
        auth,
        decision,
        input_text=f"{body.tool.name}: {body.tool.args}",
        metadata={"tool": body.tool.name, "server_id": body.tool.server_id, "approval_id": approval_id},
    )
    record_decision("execution", str(decision.action), decision.latency_ms.get("total", 0.0), decision.categories)
    result = decision_payload(decision)
    if approval_id:
        result["approval_id"] = approval_id
    return JSONResponse(content=result, headers=decision.headers())


@router.post("/session/turn")
async def session_turn(
    body: SessionTurnRequest,
    auth: AuthContext = Depends(require_auth),
    session: AsyncSession = Depends(get_session),
) -> dict:
    policy = await get_policy(session, auth.tenant_id, auth.app_id, policy_name=body.policy, version_id=body.policy_version)
    decision = await engine.check(
        Rail.INPUT,
        body.message,
        tenant_id=auth.tenant_id,
        app_id=auth.app_id,
        policy=policy,
        system_prompt=body.system_prompt,
        extra={"session_id": body.session_id},
        mode=body.mode,
    )
    state = (
        await session.execute(
            select(SessionState).where(SessionState.tenant_id == auth.tenant_id, SessionState.session_id == body.session_id)
        )
    ).scalar_one_or_none()
    if state is None:
        state = SessionState(
            tenant_id=auth.tenant_id,
            session_id=body.session_id,
            turns=0,
            risk_sum=0.0,
            max_risk=0.0,
            categories={},
        )
        session.add(state)
    state.turns += 1
    if decision.action != Action.ALLOW:
        state.risk_sum = round(state.risk_sum + decision.risk_score, 3)
        state.max_risk = max(state.max_risk, decision.risk_score)
        counts = dict(state.categories or {})
        for category in decision.categories:
            counts[category] = counts.get(category, 0) + 1
        state.categories = counts
    if body.mode == "enforce" and state.risk_sum >= body.risk_threshold:
        decision.action = Action.TERMINATE_SESSION
        decision.severity = Severity.CRITICAL
        decision.risk_score = max(decision.risk_score, min(1.0, state.risk_sum / max(body.risk_threshold, 0.1)))
        decision.reason = f"Session risk threshold exceeded ({state.risk_sum:.2f} >= {body.risk_threshold:.2f})"
        decision.transformed["refusal"] = policy.doc.defaults.refusal_message
    decision.metadata["session"] = {
        "session_id": body.session_id,
        "turns": state.turns,
        "risk_sum": state.risk_sum,
        "max_risk": state.max_risk,
        "categories": state.categories or {},
    }
    await log_decision(session, auth, decision, input_text=body.message, metadata={"session_id": body.session_id})
    record_decision("dialog", str(decision.action), decision.latency_ms.get("total", 0.0), decision.categories)
    return _decision_response(decision)
