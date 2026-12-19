"""Detector plugin contract and registry."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, ClassVar

from pydantic import BaseModel, Field

from ..domain import Finding, Rail
from ..normalize import NormalizedInput


class DetectorContext(BaseModel):
    text: str
    normalized: NormalizedInput
    rail: Rail = Rail.INPUT
    schema_: dict[str, Any] | None = Field(default=None, alias="schema")
    system_prompt: str | None = None
    context_text: str | None = None
    provenance: dict[str, Any] = Field(default_factory=dict)
    session_id: str | None = None
    extra: dict[str, Any] = Field(default_factory=dict)

    model_config = {"populate_by_name": True, "arbitrary_types_allowed": True}


class Detector(ABC):
    id: ClassVar[str]
    name: ClassVar[str]
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = ""
    stages: ClassVar[list[Rail]] = [Rail.INPUT, Rail.OUTPUT]
    cost_class: ClassVar[str] = "free"
    latency_budget_ms: ClassVar[int] = 100
    supports_streaming: ClassVar[bool] = True
    default_enabled: ClassVar[bool] = True

    @abstractmethod
    async def analyze(self, ctx: DetectorContext, config: dict[str, Any] | None = None) -> list[Finding]:
        """Return findings for the given context."""

    def redact(self, text: str, findings: list[Finding]) -> str:
        """Default redaction: replace reported spans with typed placeholders."""
        replacements: list[tuple[int, int, str]] = []
        for finding in findings:
            label = finding.label.replace("SECRET_", "").replace("PII_", "")
            placeholder = f"[{label}_REDACTED]"
            for start, end in finding.spans:
                if 0 <= start < end <= len(text):
                    replacements.append((start, end, placeholder))
        if not replacements:
            return text
        # Prefer wider spans first, merge overlaps deterministically.
        replacements.sort(key=lambda r: (r[0], -(r[1] - r[0])))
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

    def manifest(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "stages": [str(s) for s in self.stages],
            "cost_class": self.cost_class,
            "latency_budget_ms": self.latency_budget_ms,
            "supports_streaming": self.supports_streaming,
            "default_enabled": self.default_enabled,
            "enabled": self.default_enabled,
        }


_REGISTRY: dict[str, Detector] = {}


def register_detector(detector: Detector) -> Detector:
    _REGISTRY[detector.id] = detector
    return detector


def get_detector(detector_id: str) -> Detector | None:
    return _REGISTRY.get(detector_id)


def all_detectors() -> list[Detector]:
    return list(_REGISTRY.values())


def detector_manifests() -> list[dict[str, Any]]:
    return [d.manifest() for d in _REGISTRY.values()]
