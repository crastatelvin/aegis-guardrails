"""Optional neural guard-model detectors: Llama Prompt Guard 2, Llama Guard, Presidio NER.

These detectors are disabled by default and lazily load heavy dependencies from
the `neural` optional extra. If dependencies or model weights are unavailable,
the pipeline records a degraded finding instead of failing the request.
"""

from __future__ import annotations

import asyncio
from typing import Any, ClassVar

from ..domain import Finding, Rail, Severity
from .base import Detector, DetectorContext

DEFAULT_LLAMA_GUARD_CATEGORIES = [f"S{i}" for i in range(1, 15)]


class PromptGuardDetector(Detector):
    id: ClassVar[str] = "prompt_guard"
    name: ClassVar[str] = "Llama Prompt Guard 2"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = (
        "Optional neural injection/jailbreak classifier (Llama Prompt Guard 2 22M/86M) "
        "with 512-token chunking. Requires the neural extra and model weights."
    )
    stages: ClassVar[list[Rail]] = [Rail.INPUT, Rail.RETRIEVAL, Rail.EXECUTION]
    cost_class: ClassVar[str] = "ml"
    latency_budget_ms: ClassVar[int] = 500
    supports_streaming: ClassVar[bool] = True
    default_enabled: ClassVar[bool] = False

    def __init__(self) -> None:
        self._tokenizer: Any | None = None
        self._model: Any | None = None
        self._loaded_model_name: str | None = None

    def _load(self, model_name: str) -> tuple[Any, Any]:
        if self._model is not None and self._tokenizer is not None and self._loaded_model_name == model_name:
            return self._tokenizer, self._model
        try:
            import torch  # noqa: F401
            from transformers import AutoModelForSequenceClassification, AutoTokenizer
        except ImportError as exc:
            raise RuntimeError(
                "Prompt Guard requires the optional neural dependencies: pip install 'aegis-guardrails[neural]'"
            ) from exc
        tokenizer = AutoTokenizer.from_pretrained(model_name)
        model = AutoModelForSequenceClassification.from_pretrained(model_name)
        model.eval()
        self._tokenizer = tokenizer
        self._model = model
        self._loaded_model_name = model_name
        return tokenizer, model

    def _score_chunk(self, text: str, model_name: str) -> float:
        import torch

        tokenizer, model = self._load(model_name)
        inputs = tokenizer(text, return_tensors="pt", truncation=True, max_length=512)
        with torch.no_grad():
            logits = model(**inputs).logits[0]
        probs = torch.nn.functional.softmax(logits, dim=-1)
        malicious_index = 1 if probs.shape[-1] > 1 else 0
        return float(probs[malicious_index].item())

    async def analyze(self, ctx: DetectorContext, config: dict[str, Any] | None = None) -> list[Finding]:
        config = config or {}
        model_name = str(config.get("model_name", "meta-llama/Llama-Prompt-Guard-2-22M"))
        threshold = float(config.get("threshold", 0.8))
        chunk_size = int(config.get("chunk_tokens", 512)) * 4
        max_chunks = int(config.get("max_chunks", 8))
        text = ctx.normalized.canonical or ctx.text
        if not text.strip():
            return []
        chunks = [text[i : i + chunk_size] for i in range(0, len(text), chunk_size)][:max_chunks]
        findings: list[Finding] = []
        for index, chunk in enumerate(chunks):
            score = await asyncio.to_thread(self._score_chunk, chunk, model_name)
            if score >= threshold:
                findings.append(
                    Finding(
                        detector=self.id,
                        detector_version=self.version,
                        label="PROMPT_GUARD_MALICIOUS",
                        category="injection",
                        score=round(score, 4),
                        raw_score=round(score, 4),
                        severity=Severity.CRITICAL if score >= 0.9 else Severity.HIGH,
                        detail=f"Prompt Guard classified chunk {index + 1} as malicious ({score:.2f})",
                        layer="neural",
                        metadata={"model": model_name, "chunk": index, "threshold": threshold},
                    )
                )
        return findings


class LlamaGuardDetector(Detector):
    id: ClassVar[str] = "llama_guard"
    name: ClassVar[str] = "Llama Guard"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = (
        "Optional Llama Guard 3/4 safety classifier for prompt and response hazard categories "
        "(S1-S14). Requires the neural extra and model weights."
    )
    stages: ClassVar[list[Rail]] = [Rail.INPUT, Rail.OUTPUT]
    cost_class: ClassVar[str] = "llm"
    latency_budget_ms: ClassVar[int] = 1500
    supports_streaming: ClassVar[bool] = False
    default_enabled: ClassVar[bool] = False

    def __init__(self) -> None:
        self._tokenizer: Any | None = None
        self._model: Any | None = None
        self._loaded_model_name: str | None = None

    def _load(self, model_name: str) -> tuple[Any, Any]:
        if self._model is not None and self._tokenizer is not None and self._loaded_model_name == model_name:
            return self._tokenizer, self._model
        try:
            import torch  # noqa: F401
            from transformers import AutoModelForCausalLM, AutoTokenizer
        except ImportError as exc:
            raise RuntimeError(
                "Llama Guard requires the optional neural dependencies: pip install 'aegis-guardrails[neural]'"
            ) from exc
        tokenizer = AutoTokenizer.from_pretrained(model_name)
        model = AutoModelForCausalLM.from_pretrained(model_name)
        model.eval()
        self._tokenizer = tokenizer
        self._model = model
        self._loaded_model_name = model_name
        return tokenizer, model

    def _classify(self, text: str, model_name: str) -> tuple[bool, list[str]]:
        import torch

        tokenizer, model = self._load(model_name)
        messages = [{"role": "user", "content": text}]
        prompt = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
        inputs = tokenizer(prompt, return_tensors="pt", truncation=True, max_length=4096)
        with torch.no_grad():
            output = model.generate(**inputs, max_new_tokens=24, do_sample=False, pad_token_id=tokenizer.eos_token_id)
        response = tokenizer.decode(output[0][inputs["input_ids"].shape[1] :], skip_special_tokens=True).strip()
        lines = [line.strip() for line in response.splitlines() if line.strip()]
        if not lines or lines[0].lower() != "unsafe":
            return False, []
        categories = [part.strip() for line in lines[1:] for part in line.split(",") if part.strip()]
        return True, categories

    async def analyze(self, ctx: DetectorContext, config: dict[str, Any] | None = None) -> list[Finding]:
        config = config or {}
        model_name = str(config.get("model_name", "meta-llama/Llama-Guard-3-8B"))
        allowed_categories = set(config.get("categories") or DEFAULT_LLAMA_GUARD_CATEGORIES)
        if not ctx.text.strip():
            return []
        unsafe, categories = await asyncio.to_thread(self._classify, ctx.text[:8000], model_name)
        if not unsafe:
            return []
        selected = [category for category in categories if category in allowed_categories] or (categories[:1] if not allowed_categories else [])
        if not selected:
            return []
        return [
            Finding(
                detector=self.id,
                detector_version=self.version,
                label=f"UNSAFE_{category}",
                category="safety",
                score=0.9,
                severity=Severity.HIGH,
                detail=f"Llama Guard classified content as unsafe: {', '.join(selected)}",
                layer="neural",
                metadata={"model": model_name, "categories": selected, "stage": str(ctx.rail)},
            )
            for category in selected
        ]


PRESIDIO_ENTITIES = ["PERSON", "LOCATION", "ORGANIZATION", "NRP"]


class PresidioNERDetector(Detector):
    id: ClassVar[str] = "pii_ner"
    name: ClassVar[str] = "Presidio NER PII"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = (
        "Optional Presidio Analyzer NER recognizer for PERSON, LOCATION, ORGANIZATION, and NRP "
        "entities. Requires the neural extra (presidio-analyzer)."
    )
    stages: ClassVar[list[Rail]] = [Rail.INPUT, Rail.OUTPUT, Rail.RETRIEVAL, Rail.TOOL]
    cost_class: ClassVar[str] = "ml"
    latency_budget_ms: ClassVar[int] = 400
    supports_streaming: ClassVar[bool] = True
    default_enabled: ClassVar[bool] = False

    def __init__(self) -> None:
        self._engine: Any | None = None

    def _get_analyzer(self) -> Any:
        if self._engine is not None:
            return self._engine
        try:
            from presidio_analyzer import AnalyzerEngine
        except ImportError as exc:
            raise RuntimeError(
                "Presidio NER requires the optional neural dependencies: pip install 'aegis-guardrails[neural]'"
            ) from exc
        self._engine = AnalyzerEngine()
        return self._engine

    async def analyze(self, ctx: DetectorContext, config: dict[str, Any] | None = None) -> list[Finding]:
        config = config or {}
        entities = list(config.get("entities") or PRESIDIO_ENTITIES)
        language = str(config.get("language", "en"))
        threshold = float(config.get("score_threshold", 0.6))
        analyzer = self._get_analyzer()
        results = await asyncio.to_thread(
            analyzer.analyze,
            text=ctx.text,
            entities=entities,
            language=language,
            score_threshold=threshold,
        )
        grouped: dict[str, list[tuple[int, int]]] = {}
        scores: dict[str, float] = {}
        for result in results:
            entity = str(getattr(result, "entity_type", "UNKNOWN"))
            start = int(getattr(result, "start", 0))
            end = int(getattr(result, "end", 0))
            if end <= start:
                continue
            grouped.setdefault(entity, []).append((start, end))
            scores[entity] = max(scores.get(entity, 0.0), float(getattr(result, "score", threshold)))
        findings: list[Finding] = []
        for entity, spans in grouped.items():
            findings.append(
                Finding(
                    detector=self.id,
                    detector_version=self.version,
                    label=f"PII_{entity}",
                    category="pii",
                    score=round(scores.get(entity, threshold), 3),
                    severity=Severity.HIGH,
                    detail=f"NER detected {entity} ({len(spans)} occurrence(s))",
                    spans=spans,
                    layer="ner",
                    metadata={"entity": entity, "count": len(spans)},
                )
            )
        return findings
