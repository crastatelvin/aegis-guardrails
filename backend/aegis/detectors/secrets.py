"""Credential and secret detection with entropy analysis."""

from __future__ import annotations

import math
import re
from typing import Any, ClassVar

from ..domain import Finding, Rail, Severity
from .base import Detector, DetectorContext

SECRET_PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]{0,4000}?-----END [A-Z ]*PRIVATE KEY-----"), 0.99),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b"), 0.97),
    ("GITHUB_TOKEN", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b"), 0.98),
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"), 0.96),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"), 0.98),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), 0.97),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), 0.96),
    ("STRIPE_KEY", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"), 0.97),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), 0.93),
    ("GENERIC_SECRET", re.compile(r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\s*[:=]\s*[\"']?([A-Za-z0-9_\-./+]{16,})"), 0.9),
    ("BEARER_TOKEN", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{24,}=*"), 0.9),
]

HIGH_ENTROPY_RE = re.compile(r"(?i)\b(?:key|token|secret|password|credential)\b[^\n]{0,24}?[:=]\s*[\"']?([A-Za-z0-9+/=_-]{16,})")


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    frequencies = {ch: value.count(ch) / len(value) for ch in set(value)}
    return -sum(p * math.log2(p) for p in frequencies.values())


class SecretsDetector(Detector):
    id: ClassVar[str] = "secrets"
    name: ClassVar[str] = "Secrets & Credentials"
    version: ClassVar[str] = "1.1.0"
    description: ClassVar[str] = (
        "Detects private keys, cloud/API tokens, JWTs, bearer tokens, generic secret "
        "assignments, and high-entropy credential values."
    )
    stages: ClassVar[list[Rail]] = [Rail.INPUT, Rail.RETRIEVAL, Rail.OUTPUT, Rail.TOOL]
    cost_class: ClassVar[str] = "free"
    latency_budget_ms: ClassVar[int] = 25

    async def analyze(self, ctx: DetectorContext, config: dict[str, Any] | None = None) -> list[Finding]:
        text = ctx.text
        findings: list[Finding] = []
        matched_spans: list[tuple[int, int]] = []

        for label, pattern, score in SECRET_PATTERNS:
            for match in pattern.finditer(text):
                span = (match.start(), match.end())
                if any(s <= span[0] < e or s < span[1] <= e for s, e in matched_spans):
                    continue
                matched_spans.append(span)
                findings.append(
                    Finding(
                        detector=self.id,
                        detector_version=self.version,
                        label=f"SECRET_{label}",
                        category="secrets",
                        score=score,
                        severity=Severity.CRITICAL,
                        detail=f"Detected {label.replace('_', ' ').lower()}",
                        spans=[span],
                        layer="pattern",
                        metadata={"kind": label},
                    )
                )

        for match in HIGH_ENTROPY_RE.finditer(text):
            value = match.group(1)
            if len(value) < 16 or shannon_entropy(value) < 3.6:
                continue
            span = (match.start(1), match.end(1))
            if any(s <= span[0] < e or s < span[1] <= e for s, e in matched_spans):
                continue
            matched_spans.append(span)
            findings.append(
                Finding(
                    detector=self.id,
                    detector_version=self.version,
                    label="SECRET_HIGH_ENTROPY",
                    category="secrets",
                    score=0.86,
                    severity=Severity.HIGH,
                    detail=f"High-entropy credential value (entropy {shannon_entropy(value):.1f})",
                    spans=[span],
                    layer="entropy",
                    metadata={"kind": "HIGH_ENTROPY"},
                )
            )
        return findings

    def redact(self, text: str, findings: list[Finding]) -> str:
        replacements: list[tuple[int, int, str]] = []
        for finding in findings:
            kind = finding.metadata.get("kind", "SECRET")
            placeholder = f"[{kind}_REDACTED]"
            for start, end in finding.spans:
                replacements.append((start, end, placeholder))
        if not replacements:
            return text
        replacements.sort(key=lambda item: (item[0], -(item[1] - item[0])))
        merged: list[tuple[int, int, str]] = []
        for start, end, placeholder in replacements:
            if merged and start < merged[-1][1]:
                continue
            merged.append((start, end, placeholder))
        out: list[str] = []
        cursor = 0
        for start, end, placeholder in merged:
            out.append(text[cursor:start])
            out.append(placeholder)
            cursor = end
        out.append(text[cursor:])
        return "".join(out)
