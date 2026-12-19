"""Core domain models shared across the engine, gateway, and CLI."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field


def utcnow() -> datetime:
    return datetime.now(UTC)


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid4().hex[:20]}"


class Action(StrEnum):
    ALLOW = "allow"
    FLAG = "flag"
    REDACT = "redact"
    BLOCK = "block"
    REPLACE = "replace"
    REQUIRE_APPROVAL = "require_approval"
    FALLBACK = "fallback"
    DROP = "drop"
    QUARANTINE = "quarantine"
    TERMINATE_SESSION = "terminate_session"


class Severity(StrEnum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_ORDER = {
    Severity.NONE: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

SEVERITY_TO_RISK = {
    Severity.NONE: 0.0,
    Severity.LOW: 0.2,
    Severity.MEDIUM: 0.5,
    Severity.HIGH: 0.8,
    Severity.CRITICAL: 0.95,
}


class Rail(StrEnum):
    INPUT = "input"
    RETRIEVAL = "retrieval"
    DIALOG = "dialog"
    EXECUTION = "execution"
    TOOL = "tool"
    OUTPUT = "output"


class TrustLevel(StrEnum):
    TRUSTED = "trusted"
    USER = "user"
    UNTRUSTED = "untrusted"


class SourceType(StrEnum):
    SYSTEM = "system"
    USER = "user"
    RETRIEVAL = "retrieval"
    TOOL = "tool"
    WEB = "web"
    MODEL = "model"


class Segment(BaseModel):
    id: str = Field(default_factory=lambda: new_id("seg"))
    text: str
    start: int = 0
    end: int = 0
    trust: TrustLevel = TrustLevel.USER
    source: SourceType = SourceType.USER
    language: str = "unknown"
    tokens: int = 0
    shadow_of: str | None = None


class Finding(BaseModel):
    detector: str
    detector_version: str
    label: str
    category: str | None = None
    score: float = 0.0
    raw_score: float | None = None
    severity: Severity = Severity.LOW
    detail: str = ""
    spans: list[tuple[int, int]] = Field(default_factory=list)
    layer: str = "pattern"
    latency_ms: float = 0.0
    cost_usd: float = 0.0
    degraded: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class DetectorResult(BaseModel):
    detector: str
    detector_version: str
    findings: list[Finding] = Field(default_factory=list)
    degraded: bool = False
    error: str | None = None
    latency_ms: float = 0.0
    cost_usd: float = 0.0

    @property
    def max_score(self) -> float:
        return max((f.score for f in self.findings), default=0.0)


class Decision(BaseModel):
    request_id: str = Field(default_factory=lambda: new_id("req"))
    trace_id: str = Field(default_factory=lambda: uuid4().hex)
    rail: Rail = Rail.INPUT
    action: Action = Action.ALLOW
    risk_score: float = 0.0
    severity: Severity = Severity.NONE
    categories: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    reason: str = ""
    transformed: dict[str, Any] = Field(default_factory=dict)
    fail_mode_used: str | None = None
    degraded: bool = False
    policy_id: str | None = None
    policy_version: str | None = None
    policy_name: str | None = None
    latency_ms: dict[str, float] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=utcnow)
    audit_id: str | None = None
    model: str | None = None
    provider: str | None = None
    usage: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)

    def headers(self) -> dict[str, str]:
        return {
            "X-Aegis-Request-Id": self.request_id,
            "X-Aegis-Trace-Id": self.trace_id,
            "X-Aegis-Decision": str(self.action),
            "X-Aegis-Risk": f"{self.risk_score:.3f}",
            "X-Aegis-Policy-Version": self.policy_version or "unversioned",
        }


class TokenUsage(BaseModel):
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0


class ChatMessage(BaseModel):
    role: Literal["system", "developer", "user", "assistant", "tool"]
    content: str | list[dict[str, Any]] | None = None
    name: str | None = None
    tool_call_id: str | None = None
    tool_calls: list[dict[str, Any]] | None = None


class ChatCompletionRequest(BaseModel):
    model: str
    messages: list[ChatMessage]
    stream: bool = False
    temperature: float | None = None
    max_tokens: int | None = None
    top_p: float | None = None
    tools: list[dict[str, Any]] | None = None
    tool_choice: Any = None
    response_format: dict[str, Any] | None = None
    stop: str | list[str] | None = None
    user: str | None = None
    aegis: dict[str, Any] | None = None

    model_config = {"extra": "allow"}


class ProviderConfig(BaseModel):
    id: str | None = None
    name: str
    kind: str = "openai_compatible"
    base_url: str | None = None
    api_key: str | None = None
    default_model: str | None = None
    models: list[str] = Field(default_factory=list)
    timeout_seconds: float = 60.0
    priority: int = 100
    enabled: bool = True
    config: dict[str, Any] = Field(default_factory=dict)


class ProviderPublic(BaseModel):
    id: str
    name: str
    kind: str
    base_url: str | None = None
    key_configured: bool = False
    key_hint: str | None = None
    default_model: str | None = None
    models: list[str] = Field(default_factory=list)
    timeout_seconds: float = 60.0
    priority: int = 100
    enabled: bool = True
    config: dict[str, Any] = Field(default_factory=dict)


class ApiKeyPublic(BaseModel):
    id: str
    name: str
    prefix: str
    scopes: list[str] = Field(default_factory=list)
    env: str = "production"
    created_at: datetime | None = None
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None
    expires_at: datetime | None = None


class ApiKeyCreated(ApiKeyPublic):
    secret: str


class PolicySummary(BaseModel):
    id: str
    name: str
    description: str = ""
    active_version_id: str | None = None
    active_version: int | None = None
    status: str = "active"
    updated_at: datetime | None = None


class PolicyVersionPublic(BaseModel):
    id: str
    policy_id: str
    version: int
    yaml: str
    status: str
    created_at: datetime | None = None
    published_at: datetime | None = None
    created_by: str | None = None
    bundle_sha256: str | None = None


class AuditEventPublic(BaseModel):
    id: str
    tenant_id: str
    app_id: str
    ts: datetime
    request_id: str
    trace_id: str
    rail: str
    action: str
    severity: str
    risk_score: float
    categories: list[str] = Field(default_factory=list)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    reason: str = ""
    policy_name: str | None = None
    policy_version: str | None = None
    provider: str | None = None
    model: str | None = None
    latency_ms: dict[str, float] = Field(default_factory=dict)
    fail_mode: str | None = None
    input_preview: str | None = None
    output_preview: str | None = None
    prev_hash: str | None = None
    hash: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class StatsResponse(BaseModel):
    total_requests: int = 0
    threats_detected: int = 0
    blocked: int = 0
    redacted: int = 0
    flagged: int = 0
    allowed: int = 0
    block_rate: float = 0.0
    threat_rate: float = 0.0
    avg_latency_ms: float = 0.0
    requests_by_hour: list[dict[str, Any]] = Field(default_factory=list)
    by_type: dict[str, int] = Field(default_factory=dict)
    by_action: dict[str, int] = Field(default_factory=dict)
    by_severity: dict[str, int] = Field(default_factory=dict)
    latency_series: list[dict[str, Any]] = Field(default_factory=list)
