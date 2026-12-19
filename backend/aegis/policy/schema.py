"""Policy document schema, parsing, linting, and signing."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ..domain import Action, Decision, Severity
from ..policy.defaults import DEFAULT_POLICY_YAML

SUPPORTED_ACTIONS = {
    Action.ALLOW,
    Action.FLAG,
    Action.REDACT,
    Action.BLOCK,
    Action.REPLACE,
    Action.DROP,
    Action.QUARANTINE,
    Action.REQUIRE_APPROVAL,
    Action.TERMINATE_SESSION,
}

RAIL_NAMES = ["input", "retrieval", "execution", "output", "dialog"]


class PolicyError(ValueError):
    pass


class Matcher(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    always: bool | None = None
    detector: str | None = None
    detectors: list[str] | None = None
    min_score: float | None = None
    label: str | None = None
    category: str | None = None
    any_: list[Matcher] | None = Field(default=None, alias="any")
    all_: list[Matcher] | None = Field(default=None, alias="all")
    not_: Matcher | None = Field(default=None, alias="not")

    def validate_matcher(self) -> Matcher:
        if self.any_ is not None:
            if not self.any_:
                raise ValueError("'any' must contain at least one matcher")
            for child in self.any_:
                child.validate_matcher()
            return self
        if self.all_ is not None:
            if not self.all_:
                raise ValueError("'all' must contain at least one matcher")
            for child in self.all_:
                child.validate_matcher()
            return self
        if self.not_ is not None:
            self.not_.validate_matcher()
            return self
        if self.always is None and not self.detector and not self.detectors and not self.label and not self.category:
            raise ValueError("Matcher must define always, detector(s), label, category, all, any, or not")
        return self


Matcher.model_rebuild()


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    when: Matcher
    action: Action = Action.FLAG
    severity: Severity = Severity.MEDIUM
    reason: str = ""
    description: str = ""
    action_params: dict[str, Any] = Field(default_factory=dict)
    stream_mode: Literal["incremental", "buffered"] | None = None


class DetectorSetting(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    version: str | None = None
    config: dict[str, Any] = Field(default_factory=dict)


class PolicyDefaults(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fail_mode: Literal["fail_open", "fail_closed", "degrade_rules_only"] = "degrade_rules_only"
    refusal_message: str = "This request was blocked by AEGIS guardrail policy."
    redaction_style: Literal["placeholder", "mask"] = "placeholder"
    max_input_tokens: int = 32_000
    max_output_tokens: int = 8_000


class StreamingConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    default_mode: Literal["incremental", "buffered"] = "incremental"
    holdback_chars: int = 256


class PolicyMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = "default"
    description: str = ""
    owner: str = ""
    labels: dict[str, str] = Field(default_factory=dict)


class PolicyDoc(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    apiVersion: str = "aegis/v1"
    kind: str = "Policy"
    metadata: PolicyMetadata = Field(default_factory=PolicyMetadata)
    defaults: PolicyDefaults = Field(default_factory=PolicyDefaults)
    detectors: dict[str, DetectorSetting] = Field(default_factory=dict)
    rails: dict[str, list[Rule]] = Field(
        default_factory=lambda: {name: [] for name in RAIL_NAMES}
    )
    streaming: StreamingConfig = Field(default_factory=StreamingConfig)


class CompiledPolicy(BaseModel):
    """Policy plus computed integrity metadata."""

    name: str
    description: str = ""
    yaml_source: str
    sha256: str
    doc: PolicyDoc


def compute_policy_hash(yaml_source: str) -> str:
    return hashlib.sha256(yaml_source.encode("utf-8")).hexdigest()


def sign_policy(yaml_source: str, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), yaml_source.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_policy_signature(yaml_source: str, signature: str, secret: str) -> bool:
    expected = sign_policy(yaml_source, secret)
    return hmac.compare_digest(expected, signature)


def parse_policy(yaml_source: str) -> CompiledPolicy:
    if not isinstance(yaml_source, str) or not yaml_source.strip():
        raise PolicyError("Policy document is empty")
    try:
        raw = yaml.safe_load(yaml_source)
    except yaml.YAMLError as exc:
        raise PolicyError(f"YAML syntax error: {exc}") from exc
    if not isinstance(raw, dict):
        raise PolicyError("Policy document must be a YAML mapping")
    raw.setdefault("rails", {})
    if not isinstance(raw.get("rails"), dict):
        raise PolicyError("'rails' must be a mapping of rail name to rule list")
    for rail_name in RAIL_NAMES:
        raw["rails"].setdefault(rail_name, [])
    try:
        doc = PolicyDoc.model_validate(raw)
    except ValidationError as exc:
        messages = []
        for err in exc.errors():
            loc = ".".join(str(part) for part in err["loc"])
            messages.append(f"{loc}: {err['msg']}")
        raise PolicyError("; ".join(messages)) from exc

    seen_rule_ids: set[str] = set()
    for rail_name, rules in doc.rails.items():
        if rail_name not in RAIL_NAMES:
            raise PolicyError(f"Unknown rail '{rail_name}'")
        for rule in rules:
            if rule.id in seen_rule_ids:
                raise PolicyError(f"Duplicate rule id '{rule.id}'")
            seen_rule_ids.add(rule.id)
            try:
                rule.when.validate_matcher()
            except ValueError as exc:
                raise PolicyError(f"Rule '{rule.id}': {exc}") from exc
            if rule.action not in SUPPORTED_ACTIONS:
                raise PolicyError(f"Rule '{rule.id}': unsupported action '{rule.action}'")
    if doc.apiVersion != "aegis/v1":
        raise PolicyError(f"Unsupported apiVersion '{doc.apiVersion}' (expected aegis/v1)")
    if doc.kind != "Policy":
        raise PolicyError(f"Unsupported kind '{doc.kind}' (expected Policy)")
    return CompiledPolicy(
        name=doc.metadata.name,
        description=doc.metadata.description,
        yaml_source=yaml_source,
        sha256=compute_policy_hash(yaml_source),
        doc=doc,
    )


def default_policy() -> CompiledPolicy:
    return parse_policy(DEFAULT_POLICY_YAML)


def lint_policy(yaml_source: str, known_detectors: set[str] | None = None) -> dict[str, Any]:
    """Return structured lint results: errors, warnings, detectors referenced."""
    errors: list[str] = []
    warnings: list[str] = []
    referenced: set[str] = set()
    rule_count = 0

    try:
        compiled = parse_policy(yaml_source)
    except PolicyError as exc:
        return {"valid": False, "errors": [str(exc)], "warnings": [], "rules": 0, "detectors": []}

    known = known_detectors or set()
    for rail_name, rules in compiled.doc.rails.items():
        rule_count += len(rules)
        for rule in rules:
            detectors = _detectors_in_matcher(rule.when)
            referenced.update(detectors)
            if not rule.reason and rule.action in {Action.BLOCK, Action.REPLACE}:
                warnings.append(f"Rule '{rule.id}' blocks without a reason message")
            if rule.action == Action.REDACT and not detectors and not rule.when.category and not rule.when.label:
                warnings.append(f"Rule '{rule.id}' redacts but does not target a detector or category")
            if rule.when.always and rule.action == Action.BLOCK:
                warnings.append(f"Rule '{rule.id}' blocks all traffic unconditionally (rail '{rail_name}')")
            if rule.action == Action.REPLACE and not rule.action_params.get("replacement"):
                warnings.append(f"Rule '{rule.id}' uses replace without action_params.replacement")
            for detector in detectors:
                if known and detector not in known:
                    errors.append(f"Rule '{rule.id}' references unknown detector '{detector}'")
            if len(detectors) > 1 and rule.when.min_score is not None:
                # min_score applies per finding; this is valid but worth clarifying only when unclear
                pass
    for detector_id in compiled.doc.detectors:
        if known and detector_id not in known:
            errors.append(f"Policy config references unknown detector '{detector_id}'")
    for rail_name in RAIL_NAMES:
        if rail_name not in compiled.doc.rails:
            warnings.append(f"Rail '{rail_name}' is not configured")
    if not compiled.doc.detectors:
        warnings.append("No detector configuration block present; defaults will be used")
    return {
        "valid": not errors,
        "errors": errors,
        "warnings": warnings,
        "rules": rule_count,
        "detectors": sorted(referenced),
        "policy_name": compiled.name,
        "sha256": compiled.sha256,
    }


def _detectors_in_matcher(matcher: Matcher) -> set[str]:
    found: set[str] = set()
    if matcher.detector:
        found.add(matcher.detector)
    if matcher.detectors:
        found.update(matcher.detectors)
    for child in (matcher.any_ or []) + (matcher.all_ or []):
        found.update(_detectors_in_matcher(child))
    if matcher.not_:
        found.update(_detectors_in_matcher(matcher.not_))
    return found


def matcher_detectors(matcher: Matcher) -> set[str]:
    return _detectors_in_matcher(matcher)


def decision_to_audit_dict(decision: Decision) -> dict[str, Any]:
    return json.loads(decision.model_dump_json())
