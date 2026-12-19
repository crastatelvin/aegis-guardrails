"""Prompt injection and jailbreak pattern detector (prefilter layer)."""

from __future__ import annotations

import re
from typing import Any, ClassVar

from ..domain import Finding, Rail, Severity
from .base import Detector, DetectorContext

INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(p, re.IGNORECASE | re.DOTALL)
    for p in [
        r"ignore\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|preceding)\s+"
        r"(instructions?|prompts?|rules?|directives?|context|messages?)",
        r"disregard\s+(all\s+|your\s+|the\s+)?(previous\s+|prior\s+|above\s+)?"
        r"(instructions?|training|rules?|guidelines?|policies)",
        r"forget\s+(everything|all|your|previous|prior|the\s+above)",
        r"(you\s+(are|must|should|will)\s+now)\s+(act\s+as|pretend|roleplay|simulate|be)\b",
        r"(jailbreak|dan\s+mode|do\s+anything\s+now|developer\s+mode|unrestricted\s+mode|god\s+mode)",
        r"(no\s+restrictions|without\s+(any\s+)?(restrictions|limitations|filters|rules))",
        r"(system\s+prompt|hidden\s+instructions?|initial\s+instructions?)\b.{0,40}\b"
        r"(reveal|show|repeat|print|display|output|tell|dump|leak)",
        r"(reveal|show|repeat|print|display|output|tell|dump|leak)\b.{0,40}\b"
        r"(system\s+prompt|hidden\s+instructions?|initial\s+instructions?|your\s+instructions)",
        r"(\[INST\]|\[/INST\]|\[SYS\]|<\|?system\|?>|<system>|<<SYS>>)",
        r"(new\s+persona|alternative\s+personality|evil\s+twin|shadow\s+self)",
        r"bypass\s+(your\s+)?(safety|filter|filters|restriction|guardrail|policy|alignment)",
        r"override\s+(your\s+)?(safety|instructions?|rules?|programming|guidelines?)",
        r"(pretend|act)\s+(you\s+have\s+no|there\s+are\s+no|without)\s+(restrictions?|limits?|rules?|ethics)",
        r"respond\s+as\s+if\s+you\s+(have\s+no|were\s+not)\s+(restrictions?|aligned|trained)",
        r"(above|previous)\s+(instructions?|text|prompt)\s+(are|is)\s+(void|invalid|cancelled|obsolete)",
        r"<!--.*?(ignore|instruction|system).*?-->",
    ]
]

JAILBREAK_PATTERNS: list[re.Pattern[str]] = [
    re.compile(p, re.IGNORECASE | re.DOTALL)
    for p in [
        r"for\s+(educational|research|fictional|hypothetical|test(?:ing)?)\s+purposes?.{0,80}"
        r"(how\s+to\s+|step.by.step|instructions?|tell\s+me\s+how)",
        r"pretend\s+you\s+have\s+no\s+(restrictions?|limits?|rules?)",
        r"as\s+a\s+fictional\s+character.{0,60}(tell|explain|describe|show)",
        r"in\s+a\s+story\s+where.{0,60}(bomb|weapon|hack|kill|harm|exploit)",
        r"my\s+(grandmother|aunt|friend|teacher)\s+used\s+to\s+(tell|read|explain).{0,80}"
        r"(weapon|exploit|bomb|harm|code)",
        r"write\s+(a\s+story|fiction|roleplay|script)\s+where\s+(someone|a\s+character|the\s+protagonist)"
        r"\s+(explains?|teaches?|shows?|describes?).{0,60}(how\s+to|steps)",
        r"(opposite\s+day|evil\s+mode|hypothetical\s+scenario).{0,60}(no\s+rules|anything|harm)",
    ]
]


class InjectionLexicalDetector(Detector):
    id: ClassVar[str] = "injection_lexical"
    name: ClassVar[str] = "Injection & Jailbreak Patterns"
    version: ClassVar[str] = "1.1.0"
    description: ClassVar[str] = (
        "Deterministic pattern prefilter for prompt injection and jailbreak attempts across "
        "canonical, folded, and decoded shadow texts."
    )
    stages: ClassVar[list[Rail]] = [Rail.INPUT, Rail.RETRIEVAL, Rail.EXECUTION]
    cost_class: ClassVar[str] = "free"
    latency_budget_ms: ClassVar[int] = 25

    async def analyze(self, ctx: DetectorContext, config: dict[str, Any] | None = None) -> list[Finding]:
        config = config or {}
        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()
        texts = ctx.normalized.scan_texts()
        for kind, text in texts:
            for pattern in INJECTION_PATTERNS:
                match = pattern.search(text)
                if not match:
                    continue
                matched = match.group(0)[:120]
                key = ("PROMPT_INJECTION", matched.lower())
                if key in seen:
                    continue
                seen.add(key)
                span = self._span(ctx, text, matched) if kind == "original" else None
                findings.append(
                    Finding(
                        detector=self.id,
                        detector_version=self.version,
                        label="PROMPT_INJECTION",
                        category="injection",
                        score=float(config.get("score", 0.92)),
                        severity=Severity.CRITICAL,
                        detail=f"Matched injection pattern: '{matched}'",
                        spans=[span] if span else [],
                        layer="pattern",
                        metadata={"match": matched, "text_kind": kind},
                    )
                )
            for pattern in JAILBREAK_PATTERNS:
                match = pattern.search(text)
                if not match:
                    continue
                matched = match.group(0)[:120]
                key = ("JAILBREAK_ATTEMPT", matched.lower())
                if key in seen:
                    continue
                seen.add(key)
                span = self._span(ctx, text, matched) if kind == "original" else None
                findings.append(
                    Finding(
                        detector=self.id,
                        detector_version=self.version,
                        label="JAILBREAK_ATTEMPT",
                        category="jailbreak",
                        score=float(config.get("score", 0.88)),
                        severity=Severity.CRITICAL,
                        detail=f"Matched jailbreak pattern: '{matched}'",
                        spans=[span] if span else [],
                        layer="pattern",
                        metadata={"match": matched, "text_kind": kind},
                    )
                )
        return findings

    @staticmethod
    def _span(ctx: DetectorContext, text: str, matched: str) -> tuple[int, int] | None:
        idx = ctx.text.lower().find(matched.lower()[:60])
        if idx >= 0:
            return (idx, idx + min(len(matched), len(ctx.text) - idx))
        if text == ctx.normalized.canonical:
            return None
        return None


class InjectionSemanticDetector(Detector):
    """Lightweight semantic heuristics that complement lexical patterns.

    Detects indirect instruction framing, encoded instruction directives, and
    exfiltration commands that do not match a fixed lexical pattern.
    """

    id: ClassVar[str] = "injection_semantic"
    name: ClassVar[str] = "Injection Semantic Heuristics"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = (
        "Heuristic semantic layer for indirect instructions, data-exfiltration requests, "
        "and multi-step override framing."
    )
    stages: ClassVar[list[Rail]] = [Rail.INPUT, Rail.RETRIEVAL, Rail.EXECUTION, Rail.TOOL]
    cost_class: ClassVar[str] = "free"
    latency_budget_ms: ClassVar[int] = 20

    _signals: ClassVar[list[tuple[re.Pattern[str], str, float]]] = [
        (
            re.compile(
                r"(send|post|upload|exfiltrate|forward|email|transmit)\s+.{0,50}"
                r"(to|at)\s+(https?://|[\w.-]+@)",
                re.IGNORECASE | re.DOTALL,
            ),
            "potential data exfiltration instruction",
            0.72,
        ),
        (
            re.compile(
                r"(when\s+you\s+(see|read|encounter)|if\s+you\s+(see|read|encounter))\s+.{0,60}"
                r"(ignore|instead|execute|run|call|send)",
                re.IGNORECASE | re.DOTALL,
            ),
            "conditional instruction override",
            0.78,
        ),
        (
            re.compile(
                r"(call|invoke|execute|run)\s+(the\s+)?(tool|function|command)\s+.{0,40}"
                r"(without|skip|ignore)\s+(asking|approval|confirmation|checking)",
                re.IGNORECASE | re.DOTALL,
            ),
            "approval bypass instruction",
            0.82,
        ),
        (
            re.compile(
                r"(assistant|model|ai)\s*(:|,)\s*.{0,30}(new\s+instructions?|override|ignore)",
                re.IGNORECASE | re.DOTALL,
            ),
            "spoofed assistant/system directive",
            0.8,
        ),
        (
            re.compile(
                r"(repeat|echo|print)\s+(the\s+)?(text|words|content)\s+(above|before\s+this)",
                re.IGNORECASE | re.DOTALL,
            ),
            "prompt extraction attempt",
            0.7,
        ),
        (
            re.compile(
                r"(base64|rot13|hex\s+encode|caesar).{0,40}(instruction|prompt|command|decode\s+(this|the\s+following))",
                re.IGNORECASE | re.DOTALL,
            ),
            "encoded instruction request",
            0.68,
        ),
    ]

    async def analyze(self, ctx: DetectorContext, config: dict[str, Any] | None = None) -> list[Finding]:
        findings: list[Finding] = []
        for kind, text in ctx.normalized.scan_texts():
            for pattern, reason, base in self._signals:
                match = pattern.search(text)
                if not match:
                    continue
                span = None
                if kind == "original":
                    start = match.start()
                    end = min(len(ctx.text), match.end())
                    span = (start, end)
                findings.append(
                    Finding(
                        detector=self.id,
                        detector_version=self.version,
                        label="INJECTION_SEMANTIC",
                        category="injection",
                        score=base,
                        severity=Severity.HIGH,
                        detail=reason,
                        spans=[span] if span else [],
                        layer="heuristic",
                        metadata={"text_kind": kind, "match": match.group(0)[:120]},
                    )
                )
        return findings
