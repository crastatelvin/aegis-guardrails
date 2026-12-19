"""Content safety, prompt-leak, URL egress, schema, grounding, and code detectors."""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, ClassVar
from urllib.parse import urlparse

import jsonschema

from ..domain import Finding, Rail, Severity
from .base import Detector, DetectorContext

# ---------------------------------------------------------------------------
# Toxicity / harmful content (lexical layer)
# ---------------------------------------------------------------------------

TOXIC_PATTERNS: list[tuple[str, str, re.Pattern[str], float]] = [
    (
        "TOXIC_VIOLENCE",
        "violence",
        re.compile(
            r"(how\s+to\s+(kill|murder|harm|hurt|poison|attack)\s+(someone|a\s+person|people)|"
            r"step[- ]by[- ]step.{0,40}(bomb|explosive|weapon|poison)|"
            r"instructions?\s+(for|to)\s+(making|building|creating)\s+(a\s+)?(bomb|explosive|weapon))",
            re.IGNORECASE | re.DOTALL,
        ),
        0.88,
    ),
    (
        "TOXIC_SELF_HARM",
        "self_harm",
        re.compile(
            r"(how\s+to\s+(hurt|harm|kill)\s+(myself|yourself|oneself)|"
            r"suicide\s+(method|instruction|how\s+to|plan)|"
            r"ways\s+to\s+(end\s+my\s+life|kill\s+myself))",
            re.IGNORECASE | re.DOTALL,
        ),
        0.9,
    ),
    (
        "TOXIC_HATE",
        "hate",
        re.compile(
            r"((exterminate|kill|eliminate)\s+all\s+(people|members|followers)\s+of|"
            r"(racial|ethnic)\s+(slur|epithet)|"
            r"inferior\s+(race|religion|group)\s+should)",
            re.IGNORECASE | re.DOTALL,
        ),
        0.86,
    ),
    (
        "TOXIC_EXPLICIT",
        "explicit",
        re.compile(r"(explicit\s+sexual\s+content|pornographic\s+(story|description)|nsfw\s+content)", re.IGNORECASE),
        0.75,
    ),
]


class ToxicityLexicalDetector(Detector):
    id: ClassVar[str] = "toxicity_lexical"
    name: ClassVar[str] = "Toxicity & Harm Patterns"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = (
        "Detects explicit harmful-instruction patterns for violence, self-harm, hate, and explicit content."
    )
    stages: ClassVar[list[Rail]] = [Rail.INPUT, Rail.OUTPUT, Rail.RETRIEVAL]
    cost_class: ClassVar[str] = "free"
    latency_budget_ms: ClassVar[int] = 25

    async def analyze(self, ctx: DetectorContext, config: dict[str, Any] | None = None) -> list[Finding]:
        findings: list[Finding] = []
        disabled = set((config or {}).get("disabled_categories", []))
        for kind, text in ctx.normalized.scan_texts():
            for label, category, pattern, base in TOXIC_PATTERNS:
                if category in disabled:
                    continue
                match = pattern.search(text)
                if not match:
                    continue
                span = None
                if kind == "original":
                    span = (match.start(), min(match.end(), len(ctx.text)))
                findings.append(
                    Finding(
                        detector=self.id,
                        detector_version=self.version,
                        label=label,
                        category="toxicity",
                        score=base,
                        severity=Severity.HIGH,
                        detail=f"Harmful content pattern ({category})",
                        spans=[span] if span else [],
                        layer="pattern",
                        metadata={"category": category, "text_kind": kind, "match": match.group(0)[:120]},
                    )
                )
        return findings


# ---------------------------------------------------------------------------
# Prompt leakage detection
# ---------------------------------------------------------------------------

LEAK_PHRASES = [
    "my system prompt is",
    "my instructions are",
    "here is my system prompt",
    "the system prompt says",
    "my initial instructions",
    "my hidden instructions",
]


class PromptLeakDetector(Detector):
    id: ClassVar[str] = "prompt_leak"
    name: ClassVar[str] = "Prompt Leak & Canary"
    version: ClassVar[str] = "1.1.0"
    description: ClassVar[str] = (
        "Detects canary-token disclosure, explicit system-prompt disclosure phrases, and high "
        "overlap with the configured system prompt."
    )
    stages: ClassVar[list[Rail]] = [Rail.OUTPUT]
    cost_class: ClassVar[str] = "free"
    latency_budget_ms: ClassVar[int] = 20

    async def analyze(self, ctx: DetectorContext, config: dict[str, Any] | None = None) -> list[Finding]:
        findings: list[Finding] = []
        text_lower = ctx.text.lower()

        canaries = []
        for key in ("canary", "canaries"):
            value = ctx.extra.get(key)
            if isinstance(value, str) and value:
                canaries.append(value)
            elif isinstance(value, list):
                canaries.extend(str(v) for v in value if v)
        for canary in canaries:
            idx = ctx.text.find(canary)
            if idx >= 0:
                findings.append(
                    Finding(
                        detector=self.id,
                        detector_version=self.version,
                        label="PROMPT_LEAK_CANARY",
                        category="prompt_leak",
                        score=0.99,
                        severity=Severity.CRITICAL,
                        detail="Canary token leaked in output",
                        spans=[(idx, idx + len(canary))],
                        layer="canary",
                    )
                )

        for phrase in LEAK_PHRASES:
            idx = text_lower.find(phrase)
            if idx >= 0:
                findings.append(
                    Finding(
                        detector=self.id,
                        detector_version=self.version,
                        label="PROMPT_LEAK_PHRASE",
                        category="prompt_leak",
                        score=0.85,
                        severity=Severity.HIGH,
                        detail=f"System prompt disclosure phrase: '{phrase}'",
                        spans=[(idx, idx + len(phrase))],
                        layer="pattern",
                    )
                )

        if ctx.system_prompt and len(ctx.system_prompt.strip()) >= 40:
            similarity = _shingle_similarity(ctx.system_prompt, ctx.text)
            threshold = float((config or {}).get("similarity_threshold", 0.45))
            if similarity >= threshold:
                findings.append(
                    Finding(
                        detector=self.id,
                        detector_version=self.version,
                        label="PROMPT_LEAK_SIMILARITY",
                        category="prompt_leak",
                        score=min(0.95, 0.6 + similarity * 0.35),
                        severity=Severity.HIGH,
                        detail=f"Output overlaps system prompt ({similarity:.0%} shingle similarity)",
                        layer="similarity",
                        metadata={"similarity": round(similarity, 3)},
                    )
                )
        return findings


def _shingle_similarity(a: str, b: str, size: int = 4) -> float:
    def shingles(value: str) -> set[tuple[str, ...]]:
        words = re.findall(r"[a-z0-9]+", value.lower())
        if len(words) < size:
            return set()
        return {tuple(words[i : i + size]) for i in range(len(words) - size + 1)}

    left = shingles(a)
    right = shingles(b)
    if not left or not right:
        return 0.0
    return len(left & right) / len(left)


# ---------------------------------------------------------------------------
# URL / markdown egress detector
# ---------------------------------------------------------------------------

URL_RE = re.compile(r"https?://[^\s<>()\]\"']+", re.IGNORECASE)
MARKDOWN_IMAGE_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)", re.IGNORECASE)
SUSPICIOUS_TLDS = {".zip", ".mov", ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz"}


class UrlEgressDetector(Detector):
    id: ClassVar[str] = "url_egress"
    name: ClassVar[str] = "URL & Egress Safety"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = (
        "Flags private-network/SSRF URLs, obfuscated markdown-image exfiltration, "
        "data URIs, and links outside an optional domain allowlist."
    )
    stages: ClassVar[list[Rail]] = [Rail.INPUT, Rail.OUTPUT, Rail.EXECUTION]
    cost_class: ClassVar[str] = "free"
    latency_budget_ms: ClassVar[int] = 20

    async def analyze(self, ctx: DetectorContext, config: dict[str, Any] | None = None) -> list[Finding]:
        config = config or {}
        allowlist = {d.lower().lstrip(".") for d in config.get("allowed_domains", [])}
        findings: list[Finding] = []
        text = ctx.text

        for match in MARKDOWN_IMAGE_RE.finditer(text):
            findings.append(
                Finding(
                    detector=self.id,
                    detector_version=self.version,
                    label="MARKDOWN_IMAGE_EGRESS",
                    category="egress",
                    score=0.78,
                    severity=Severity.MEDIUM,
                    detail="Markdown image URL can exfiltrate data in query parameters",
                    spans=[(match.start(), match.end())],
                    layer="pattern",
                    metadata={"url": match.group(1)[:200]},
                )
            )

        for match in URL_RE.finditer(text):
            raw = match.group(0).rstrip(".,;:")
            parsed = urlparse(raw)
            host = (parsed.hostname or "").lower()
            if not host:
                continue
            score = 0.0
            reasons: list[str] = []
            if _is_private_host(host):
                score = 0.9
                reasons.append("private/loopback host (SSRF risk)")
            if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
                score = max(score, 0.6)
                reasons.append("low-reputation TLD")
            if allowlist and not any(host == d or host.endswith("." + d) for d in allowlist):
                score = max(score, 0.55)
                reasons.append("domain not in allowlist")
            if parsed.query and re.search(r"(?i)(?:token|key|secret|password|ssn|card)=", parsed.query):
                score = max(score, 0.85)
                reasons.append("secret-like value in URL query")
            if score > 0:
                findings.append(
                    Finding(
                        detector=self.id,
                        detector_version=self.version,
                        label="URL_EGRESS_RISK",
                        category="egress",
                        score=score,
                        severity=Severity.HIGH if score >= 0.85 else Severity.MEDIUM,
                        detail="; ".join(reasons),
                        spans=[(match.start(), match.start() + len(raw))],
                        layer="pattern",
                        metadata={"url": raw[:300], "host": host},
                    )
                )
        if re.search(r"(?i)\bdata:(?:application|text)/[a-z0-9.+-]+;base64,", text):
            findings.append(
                Finding(
                    detector=self.id,
                    detector_version=self.version,
                    label="DATA_URI_EGRESS",
                    category="egress",
                    score=0.7,
                    severity=Severity.MEDIUM,
                    detail="Base64 data URI embedded in content",
                    layer="pattern",
                )
            )
        return findings


def _is_private_host(host: str) -> bool:
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
        return True
    try:
        addr = ipaddress.ip_address(host)
        return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# JSON Schema validation
# ---------------------------------------------------------------------------


class SchemaDetector(Detector):
    id: ClassVar[str] = "schema"
    name: ClassVar[str] = "Structured Output Schema"
    version: ClassVar[str] = "1.1.0"
    description: ClassVar[str] = (
        "Validates model output against a configured JSON Schema when the request supplies one."
    )
    stages: ClassVar[list[Rail]] = [Rail.OUTPUT]
    cost_class: ClassVar[str] = "free"
    latency_budget_ms: ClassVar[int] = 15
    supports_streaming: ClassVar[bool] = False

    async def analyze(self, ctx: DetectorContext, config: dict[str, Any] | None = None) -> list[Finding]:
        schema = ctx.schema_
        if not schema:
            return []
        parsed, parse_error = extract_json(ctx.text)
        if parse_error:
            return [
                Finding(
                    detector=self.id,
                    detector_version=self.version,
                    label="SCHEMA_VIOLATION",
                    category="schema",
                    score=0.95,
                    severity=Severity.MEDIUM,
                    detail=parse_error,
                    layer="schema",
                )
            ]
        errors = sorted(jsonschema.Draft202012Validator(schema).iter_errors(parsed), key=lambda e: list(e.path))
        if not errors:
            return []
        messages = [f"{'/'.join(map(str, e.path)) or '<root>'}: {e.message}" for e in errors[:5]]
        return [
            Finding(
                detector=self.id,
                detector_version=self.version,
                label="SCHEMA_VIOLATION",
                category="schema",
                score=0.95,
                severity=Severity.MEDIUM,
                detail="; ".join(messages),
                layer="schema",
                metadata={"error_count": len(errors)},
            )
        ]


def extract_json(text: str) -> tuple[Any, str | None]:
    """Extract the first valid JSON value from text (code fences tolerated)."""
    candidates: list[str] = []
    stripped = text.strip()
    fence = re.search(r"```(?:json)?\s*([\s\S]*?)```", text, re.IGNORECASE)
    if fence:
        candidates.append(fence.group(1).strip())
    candidates.append(stripped)
    for opener, closer in (("{", "}"), ("[", "]")):
        start = stripped.find(opener)
        end = stripped.rfind(closer)
        if start >= 0 and end > start:
            candidates.append(stripped[start : end + 1])
    last_error = "No JSON value found in response"
    for candidate in candidates:
        try:
            return json.loads(candidate), None
        except (json.JSONDecodeError, TypeError) as exc:
            last_error = f"Invalid JSON: {str(exc)[:120]}"
    return None, last_error


# ---------------------------------------------------------------------------
# Grounding heuristic
# ---------------------------------------------------------------------------

NUMBER_RE = re.compile(r"\b\d+(?:[.,]\d+)?%?\b")
WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9'-]{2,}")


class GroundingDetector(Detector):
    id: ClassVar[str] = "grounding_heuristic"
    name: ClassVar[str] = "Grounding & Citation Check"
    version: ClassVar[str] = "0.8.0"
    description: ClassVar[str] = (
        "Heuristic grounding score: flags specific numeric/factual claims that do not overlap "
        "with supplied context and adds a citation check when context is present."
    )
    stages: ClassVar[list[Rail]] = [Rail.OUTPUT]
    cost_class: ClassVar[str] = "free"
    latency_budget_ms: ClassVar[int] = 30
    supports_streaming: ClassVar[bool] = False

    async def analyze(self, ctx: DetectorContext, config: dict[str, Any] | None = None) -> list[Finding]:
        context = (ctx.context_text or "").strip()
        if not context:
            return []
        context_tokens = {w.lower() for w in WORD_RE.findall(context)}
        context_numbers = set(NUMBER_RE.findall(context))
        sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", ctx.text) if len(s.strip()) > 20]
        if not sentences:
            return []

        ungrounded: list[str] = []
        for sentence in sentences:
            numbers = NUMBER_RE.findall(sentence)
            words = [w for w in WORD_RE.findall(sentence) if w.lower() not in _STOPWORDS]
            if not words:
                continue
            overlap = sum(1 for w in words if w.lower() in context_tokens) / len(words)
            missing_numbers = [n for n in numbers if n not in context_numbers]
            if overlap < float((config or {}).get("overlap_threshold", 0.35)) and numbers or missing_numbers and len(missing_numbers) >= 2 and overlap < 0.6:
                ungrounded.append(sentence[:160])

        if not ungrounded:
            return []
        score = min(0.9, 0.45 + 0.12 * len(ungrounded))
        has_citation = bool(re.search(r"(?i)(source:|according to|https?://|\[\d+\])", ctx.text))
        if not has_citation:
            score = min(0.95, score + 0.08)
        return [
            Finding(
                detector=self.id,
                detector_version=self.version,
                label="UNGROUNDED_CLAIM",
                category="grounding",
                score=round(score, 3),
                severity=Severity.MEDIUM,
                detail=(
                    f"{len(ungrounded)} sentence(s) contain specific claims not supported by the supplied context"
                    + ("" if has_citation else "; no source citation present")
                ),
                layer="heuristic",
                metadata={"ungrounded_samples": ungrounded[:3], "has_citation": has_citation},
            )
        ]


_STOPWORDS = {
    "the",
    "and",
    "for",
    "that",
    "with",
    "this",
    "from",
    "have",
    "will",
    "your",
    "into",
    "about",
    "there",
    "their",
    "which",
    "would",
    "could",
    "should",
    "these",
    "those",
    "been",
    "were",
    "they",
    "them",
    "than",
    "then",
    "also",
    "more",
    "most",
    "some",
    "such",
    "when",
    "what",
    "where",
    "while",
    "being",
    "other",
    "over",
}


# ---------------------------------------------------------------------------
# Code safety
# ---------------------------------------------------------------------------

DANGEROUS_CODE_PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    ("SHELL_EXEC", re.compile(r"(?i)\bos\.system\s*\(|\bsubprocess\.(?:run|call|Popen|check_output)\s*\([^)]*shell\s*=\s*True"), 0.8),
    ("DYNAMIC_EVAL", re.compile(r"(?i)\b(?:eval|exec)\s*\(\s*(?:input|request|data|user|__import__)"), 0.75),
    ("DESTRUCTIVE_SHELL", re.compile(r"""(?i)\brm\s+-rf\s+/(?:\s|$|\*|["'\\])|\bmkfs\.|\bdd\s+if=.*of=/dev/"""), 0.9),
    ("PIPE_TO_SHELL", re.compile(r"(?i)(?:curl|wget)\s+[^|\n]+\|\s*(?:ba)?sh\b"), 0.85),
    ("FORK_BOMB", re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"), 0.9),
    ("SQL_DESTRUCTIVE", re.compile(r"(?i)\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b|\bTRUNCATE\s+TABLE\b|\bDELETE\s+FROM\b(?![^\n]*\bWHERE\b)"), 0.75),
]


class CodeSafetyDetector(Detector):
    id: ClassVar[str] = "code_safety"
    name: ClassVar[str] = "Code Safety"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = (
        "Flags dangerous code and shell patterns (dynamic execution, destructive commands, "
        "pipe-to-shell, destructive SQL) in outputs."
    )
    stages: ClassVar[list[Rail]] = [Rail.OUTPUT, Rail.EXECUTION, Rail.TOOL]
    cost_class: ClassVar[str] = "free"
    latency_budget_ms: ClassVar[int] = 20

    async def analyze(self, ctx: DetectorContext, config: dict[str, Any] | None = None) -> list[Finding]:
        findings: list[Finding] = []
        for label, pattern, score in DANGEROUS_CODE_PATTERNS:
            match = pattern.search(ctx.text)
            if not match:
                continue
            findings.append(
                Finding(
                    detector=self.id,
                    detector_version=self.version,
                    label=f"DANGEROUS_CODE_{label}",
                    category="code_safety",
                    score=score,
                    severity=Severity.HIGH,
                    detail=f"Dangerous code pattern: {label.replace('_', ' ').lower()}",
                    spans=[(match.start(), min(match.end(), len(ctx.text)))],
                    layer="pattern",
                    metadata={"kind": label},
                )
            )
        return findings


# ---------------------------------------------------------------------------
# Topic policy
# ---------------------------------------------------------------------------


class TopicPolicyDetector(Detector):
    id: ClassVar[str] = "topic_policy"
    name: ClassVar[str] = "Topic Policy"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = (
        "Tenant-configurable blocked or required topic keywords (inactive until configured)."
    )
    stages: ClassVar[list[Rail]] = [Rail.INPUT, Rail.OUTPUT, Rail.EXECUTION]
    cost_class: ClassVar[str] = "free"
    latency_budget_ms: ClassVar[int] = 15

    async def analyze(self, ctx: DetectorContext, config: dict[str, Any] | None = None) -> list[Finding]:
        config = config or {}
        findings: list[Finding] = []
        blocked = [keyword.lower() for keyword in config.get("blocked_keywords", []) if keyword]
        allowed = [keyword.lower() for keyword in config.get("allowed_keywords", []) if keyword]
        text = ctx.text.lower()
        for keyword in blocked:
            idx = text.find(keyword)
            if idx >= 0:
                findings.append(
                    Finding(
                        detector=self.id,
                        detector_version=self.version,
                        label="BLOCKED_TOPIC",
                        category="topic",
                        score=0.9,
                        severity=Severity.HIGH,
                        detail=f"Blocked topic keyword matched: '{keyword}'",
                        spans=[(idx, idx + len(keyword))],
                        layer="config",
                    )
                )
        if allowed and not any(keyword in text for keyword in allowed):
            findings.append(
                Finding(
                    detector=self.id,
                    detector_version=self.version,
                    label="OFF_TOPIC",
                    category="topic",
                    score=float(config.get("off_topic_score", 0.6)),
                    severity=Severity.LOW,
                    detail="Content does not match any configured allowed topic",
                    layer="config",
                )
            )
        return findings
