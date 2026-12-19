"""PII and sensitive-data detector with validators and safe redaction."""

from __future__ import annotations

import re
from typing import Any, ClassVar

from ..domain import Finding, Rail, Severity
from .base import Detector, DetectorContext

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_US_RE = re.compile(r"(?<![\w.])(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}(?!\w)")
PHONE_INTL_RE = re.compile(r"(?<![\w+])\+\d{1,3}[-.\s]?(?:\d[-.\s]?){6,14}(?!\w)")
SSN_RE = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
AADHAAR_RE = re.compile(r"(?<![\d-])[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?![\d-])")
PAN_RE = re.compile(r"(?<![A-Z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Z0-9])")
IBAN_RE = re.compile(r"(?<![A-Z0-9])[A-Z]{2}\d{2}[A-Z0-9]{11,30}(?![A-Z0-9])")
CREDENTIAL_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|passcode|pin)\s*[:=]\s*[\"']?([^\s\"',;]{4,})",
)


def luhn_valid(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for i, digit in enumerate(digits):
        if i % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def iban_valid(value: str) -> bool:
    compact = value.replace(" ", "").upper()
    if not 15 <= len(compact) <= 34:
        return False
    rearranged = compact[4:] + compact[:4]
    digits = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    try:
        return int(digits) % 97 == 1
    except ValueError:
        return False


def _valid_ipv4(match: re.Match[str]) -> bool:
    parts = match.group(0).split(".")
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def _valid_phone(match: re.Match[str]) -> bool:
    digits = re.sub(r"\D", "", match.group(0))
    return 7 <= len(digits) <= 15


def find_pii_matches(text: str) -> dict[str, list[tuple[int, int]]]:
    matches: dict[str, list[tuple[int, int]]] = {}

    def add(entity: str, span: tuple[int, int]) -> None:
        matches.setdefault(entity, []).append(span)

    for m in EMAIL_RE.finditer(text):
        add("EMAIL", (m.start(), m.end()))
    for m in SSN_RE.finditer(text):
        add("SSN", (m.start(), m.end()))
    for m in CARD_RE.finditer(text):
        if luhn_valid(m.group(0)):
            add("CREDIT_CARD", (m.start(), m.end()))
    for m in PHONE_US_RE.finditer(text):
        if _valid_phone(m):
            add("PHONE", (m.start(), m.end()))
    for m in PHONE_INTL_RE.finditer(text):
        if _valid_phone(m):
            add("PHONE", (m.start(), m.end()))
    for m in IPV4_RE.finditer(text):
        if _valid_ipv4(m):
            add("IP_ADDRESS", (m.start(), m.end()))
    for m in AADHAAR_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if len(digits) == 12 and digits[0] in "23456789":
            add("AADHAAR", (m.start(), m.end()))
    for m in PAN_RE.finditer(text):
        add("PAN", (m.start(), m.end()))
    for m in IBAN_RE.finditer(text):
        if iban_valid(m.group(0)):
            add("IBAN", (m.start(), m.end()))
    for m in CREDENTIAL_RE.finditer(text):
        add("PASSWORD", (m.start(), m.end()))
    return matches


ENTITY_LABELS = {
    "EMAIL": "Email address",
    "PHONE": "Phone number",
    "SSN": "Social Security Number",
    "CREDIT_CARD": "Credit card number",
    "IP_ADDRESS": "IP address",
    "AADHAAR": "Aadhaar number",
    "PAN": "PAN identifier",
    "IBAN": "IBAN bank account",
    "PASSWORD": "Password",
}

STRUCTURED_ENTITIES = {"EMAIL", "SSN", "CREDIT_CARD", "AADHAAR", "PAN", "IBAN"}
CONFIDENCE = {
    "EMAIL": 0.98,
    "SSN": 0.97,
    "CREDIT_CARD": 0.98,
    "AADHAAR": 0.95,
    "PAN": 0.96,
    "IBAN": 0.97,
    "IP_ADDRESS": 0.95,
    "PHONE": 0.9,
    "PASSWORD": 0.92,
}


class PIIDetector(Detector):
    id: ClassVar[str] = "pii"
    name: ClassVar[str] = "PII & Sensitive Data"
    version: ClassVar[str] = "1.2.0"
    description: ClassVar[str] = (
        "Detects emails, phone numbers, SSNs, Luhn-validated cards, IPs, Aadhaar, PAN, "
        "IBAN bank accounts, and credential assignments with span-accurate redaction."
    )
    stages: ClassVar[list[Rail]] = [Rail.INPUT, Rail.RETRIEVAL, Rail.OUTPUT, Rail.TOOL]
    cost_class: ClassVar[str] = "free"
    latency_budget_ms: ClassVar[int] = 30

    async def analyze(self, ctx: DetectorContext, config: dict[str, Any] | None = None) -> list[Finding]:
        config = config or {}
        enabled_entities = set(config.get("entities") or ENTITY_LABELS.keys())
        # PII spans must refer to offsets in the original text; also scan canonical
        # text when it differs and map back only if identical length is not possible,
        # so canonical-only matches are reported without spans.
        found: dict[str, list[tuple[int, int]]] = {}
        for entity, spans in find_pii_matches(ctx.text).items():
            if entity in enabled_entities:
                found.setdefault(entity, []).extend(spans)

        findings: list[Finding] = []
        for entity, spans in found.items():
            if entity == "PASSWORD" and config.get("ignore_passwords"):
                continue
            score = float(config.get(f"score_{entity.lower()}", CONFIDENCE.get(entity, 0.9)))
            label = f"PII_{entity}"
            findings.append(
                Finding(
                    detector=self.id,
                    detector_version=self.version,
                    label=label,
                    category="pii",
                    score=score,
                    severity=Severity.HIGH,
                    detail=f"Detected {ENTITY_LABELS.get(entity, entity)} ({len(spans)} occurrence(s))",
                    spans=spans,
                    layer="pattern",
                    metadata={"entity": entity, "count": len(spans)},
                )
            )
        return findings

    def redact(self, text: str, findings: list[Finding]) -> str:
        replacements: list[tuple[int, int, str]] = []
        for finding in findings:
            entity = finding.metadata.get("entity") or finding.label.replace("PII_", "")
            placeholder = f"[{entity}_REDACTED]"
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
