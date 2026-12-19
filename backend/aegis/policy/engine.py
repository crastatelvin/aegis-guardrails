"""Deterministic policy evaluation engine."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from ..detectors import DetectorContext, get_detector
from ..domain import (
    SEVERITY_TO_RISK,
    Action,
    Decision,
    Finding,
    Rail,
    Severity,
)
from .schema import (
    CompiledPolicy,
    Matcher,
    PolicyError,
    Rule,
    matcher_detectors,
)

ACTION_PRECEDENCE: dict[Action, int] = {
    Action.ALLOW: 10,
    Action.FLAG: 40,
    Action.QUARANTINE: 50,
    Action.DROP: 55,
    Action.REDACT: 60,
    Action.REPLACE: 80,
    Action.REQUIRE_APPROVAL: 90,
    Action.TERMINATE_SESSION: 95,
    Action.BLOCK: 100,
}

SEVERITY_BY_ACTION: dict[Action, Severity] = {
    Action.ALLOW: Severity.NONE,
    Action.FLAG: Severity.LOW,
    Action.REDACT: Severity.MEDIUM,
    Action.REPLACE: Severity.HIGH,
    Action.REQUIRE_APPROVAL: Severity.HIGH,
    Action.BLOCK: Severity.HIGH,
    Action.DROP: Severity.HIGH,
    Action.QUARANTINE: Severity.MEDIUM,
    Action.TERMINATE_SESSION: Severity.CRITICAL,
}


class EvalResult(BaseModel):
    action: Action = Action.ALLOW
    severity: Severity = Severity.NONE
    risk_score: float = 0.0
    categories: list[str] = Field(default_factory=list)
    matched_rules: list[str] = Field(default_factory=list)
    reason: str = ""
    replacement: str | None = None
    redacted_text: str | None = None
    stream_mode: str = "incremental"
    findings: list[Finding] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


def _finding_matches(matcher: Matcher, finding: Finding) -> bool:
    if matcher.detector and finding.detector != matcher.detector:
        return False
    if matcher.detectors and finding.detector not in matcher.detectors:
        return False
    if matcher.label and finding.label != matcher.label:
        return False
    if matcher.category and finding.category != matcher.category:
        return False
    if matcher.min_score is not None and finding.score < matcher.min_score:
        return False
    return True


def matcher_matches(matcher: Matcher, findings: list[Finding]) -> bool:
    if matcher.any_ is not None:
        return any(matcher_matches(child, findings) for child in matcher.any_)
    if matcher.all_ is not None:
        return all(matcher_matches(child, findings) for child in matcher.all_)
    if matcher.not_ is not None:
        return not matcher_matches(matcher.not_, findings)
    if matcher.always is True:
        return True
    if matcher.always is False:
        return False
    if not findings:
        return False
    return any(_finding_matches(matcher, finding) for finding in findings)


def evaluate(
    policy: CompiledPolicy,
    rail: Rail,
    findings: list[Finding],
    *,
    text: str,
    detector_context: DetectorContext | None = None,
    default_stream_mode: str | None = None,
) -> EvalResult:
    rail_key = rail.value
    rules: list[Rule] = policy.doc.rails.get(rail_key, [])

    matched: list[Rule] = []
    for rule in rules:
        try:
            if matcher_matches(rule.when, findings):
                matched.append(rule)
        except PolicyError:
            continue

    if not matched:
        return EvalResult(
            action=Action.ALLOW,
            severity=Severity.NONE,
            risk_score=round(max((f.score for f in findings), default=0.0), 3),
            categories=sorted({f.category for f in findings if f.category}),
            findings=findings,
            stream_mode=default_stream_mode or policy.doc.streaming.default_mode,
        )

    # Deny-overrides by action precedence; ties keep the first declared rule.
    primary = matched[0]
    for rule in matched[1:]:
        if ACTION_PRECEDENCE[rule.action] > ACTION_PRECEDENCE[primary.action]:
            primary = rule

    rule_severity = max(
        (SEVERITY_BY_ACTION[rule.action] for rule in matched),
        key=lambda sev: list(Severity).index(sev),
    )
    explicit_severity = max(
        (rule.severity for rule in matched),
        key=lambda sev: list(Severity).index(sev),
    )
    severity = explicit_severity if list(Severity).index(explicit_severity) >= list(Severity).index(rule_severity) else rule_severity
    finding_severity = max(
        (f.severity for f in findings),
        key=lambda sev: list(Severity).index(sev),
        default=Severity.NONE,
    )
    if list(Severity).index(finding_severity) > list(Severity).index(severity):
        severity = finding_severity

    risk = max((f.score for f in findings), default=0.0)
    if primary.action != Action.ALLOW and not findings:
        risk = max(risk, SEVERITY_TO_RISK.get(severity, 0.5))
    risk = min(1.0, round(risk, 3))

    categories = sorted({f.category for f in findings if f.category})
    reason = primary.reason or f"Matched policy rule '{primary.id}'"

    replacement = None
    if primary.action == Action.REPLACE:
        replacement = primary.action_params.get("replacement") or policy.doc.defaults.refusal_message

    redacted_text = None
    redact_rules = [rule for rule in matched if rule.action == Action.REDACT]
    if redact_rules:
        redacted_text = apply_redactions(text, findings, redact_rules)

    stream_mode = default_stream_mode or policy.doc.streaming.default_mode
    for rule in matched:
        if rule.stream_mode == "buffered":
            stream_mode = "buffered"
        elif rule.stream_mode == "incremental" and default_stream_mode is None:
            stream_mode = "incremental"

    # Determine whether any supplying detector must buffer (non-streaming detector).
    if stream_mode == "incremental":
        relevant_detectors: set[str] = set()
        for rule in matched:
            relevant_detectors.update(matcher_detectors(rule.when))
        for detector_id in relevant_detectors:
            detector = get_detector(detector_id)
            if detector is not None and not detector.supports_streaming:
                stream_mode = "buffered"
                break

    return EvalResult(
        action=primary.action,
        severity=severity,
        risk_score=risk,
        categories=categories,
        matched_rules=[rule.id for rule in matched],
        reason=reason,
        replacement=replacement,
        redacted_text=redacted_text,
        stream_mode=stream_mode,
        findings=findings,
        metadata={
            "matched_rules": [
                {"id": r.id, "action": str(r.action), "severity": str(r.severity)} for r in matched
            ],
            "primary_rule": primary.id,
        },
    )


def apply_redactions(text: str, findings: list[Finding], rules: list[Rule]) -> str:
    detector_ids: set[str] = set()
    for rule in rules:
        detector_ids.update(matcher_detectors(rule.when))
        if rule.when.category:
            detector_ids.update({f.detector for f in findings if f.category == rule.when.category})
    selected = [f for f in findings if f.detector in detector_ids or not detector_ids]
    # Apply per detector so each detector's span-aware redactor can be used.
    result = text
    # Compute replacements on original offsets in one pass to avoid span drift.
    replacements: list[tuple[int, int, str]] = []
    for finding in selected:
        detector = get_detector(finding.detector)
        label = finding.label.replace("SECRET_", "").replace("PII_", "")
        placeholder = f"[{label}_REDACTED]"
        for start, end in finding.spans:
            if 0 <= start < end <= len(text):
                replacements.append((start, end, placeholder))
    if not replacements:
        return result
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


def decide(
    policy: CompiledPolicy,
    rail: Rail,
    findings: list[Finding],
    *,
    text: str,
    decision: Decision | None = None,
    default_stream_mode: str | None = None,
) -> tuple[Decision, EvalResult]:
    result = evaluate(policy, rail, findings, text=text, default_stream_mode=default_stream_mode)
    target = decision or Decision(rail=rail)
    target.action = result.action
    target.severity = result.severity
    target.risk_score = result.risk_score
    target.categories = result.categories
    target.findings = result.findings
    target.reason = result.reason
    target.fail_mode_used = None
    target.policy_name = policy.name
    target.policy_version = f"{policy.name}@{policy.sha256[:12]}"
    if result.action == Action.REDACT and result.redacted_text is not None:
        target.transformed["redacted_text"] = result.redacted_text
    if result.action == Action.REPLACE and result.replacement:
        target.transformed["replacement"] = result.replacement
    target.metadata["matched_rules"] = result.matched_rules
    target.metadata["stream_mode"] = result.stream_mode
    return target, result
