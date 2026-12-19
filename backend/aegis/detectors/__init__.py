"""Detector registry bootstrap."""

from __future__ import annotations

from ..domain import Rail
from .base import (
    Detector,
    DetectorContext,
    all_detectors,
    detector_manifests,
    get_detector,
    register_detector,
)
from .content import (
    CodeSafetyDetector,
    GroundingDetector,
    PromptLeakDetector,
    SchemaDetector,
    TopicPolicyDetector,
    ToxicityLexicalDetector,
    UrlEgressDetector,
)
from .injection import InjectionLexicalDetector, InjectionSemanticDetector
from .neural import LlamaGuardDetector, PresidioNERDetector, PromptGuardDetector
from .pii import PIIDetector
from .secrets import SecretsDetector

_BUILTINS: list[Detector] = [
    InjectionLexicalDetector(),
    InjectionSemanticDetector(),
    PIIDetector(),
    SecretsDetector(),
    ToxicityLexicalDetector(),
    PromptLeakDetector(),
    UrlEgressDetector(),
    SchemaDetector(),
    GroundingDetector(),
    CodeSafetyDetector(),
    TopicPolicyDetector(),
    PromptGuardDetector(),
    LlamaGuardDetector(),
    PresidioNERDetector(),
]

for _detector in _BUILTINS:
    register_detector(_detector)


def detectors_for_rail(rail: Rail) -> list[Detector]:
    return [d for d in all_detectors() if rail in d.stages]


__all__ = [
    "Detector",
    "DetectorContext",
    "all_detectors",
    "detector_manifests",
    "detectors_for_rail",
    "get_detector",
    "register_detector",
]
