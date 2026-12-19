"""Guardrail pipeline: normalization, detector fan-out, policy evaluation, transforms."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from typing import Any

from .breaker import get_breaker
from .cache import build_decision_cache_key, get_decision_cache
from .config import Settings, get_settings
from .detectors import DetectorContext, detectors_for_rail, get_detector
from .domain import (
    Action,
    Decision,
    Finding,
    Rail,
    Severity,
    SourceType,
    TrustLevel,
)
from .normalize import normalize_input
from .policy import CompiledPolicy, default_policy, evaluate

ACTION_TO_RETRIEVAL = {
    Action.DROP: "drop",
    Action.QUARANTINE: "quarantine",
    Action.BLOCK: "drop",
    Action.REPLACE: "drop",
}


class GuardrailEngine:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()

    async def check(
        self,
        rail: Rail,
        text: str,
        *,
        tenant_id: str,
        app_id: str,
        policy: CompiledPolicy | None = None,
        schema: dict[str, Any] | None = None,
        system_prompt: str | None = None,
        context_text: str | None = None,
        extra: dict[str, Any] | None = None,
        mode: str = "enforce",
        detectors_enabled: dict[str, bool] | None = None,
        detector_config_overrides: dict[str, dict[str, Any]] | None = None,
        trust: TrustLevel = TrustLevel.USER,
        source: SourceType = SourceType.USER,
    ) -> Decision:
        started = time.perf_counter()
        policy = policy or default_policy()
        settings = self.settings
        if len(text.encode("utf-8", errors="ignore")) > settings.max_input_bytes:
            decision = Decision(
                rail=rail,
                action=Action.BLOCK,
                severity=Severity.HIGH,
                risk_score=1.0,
                reason=f"Input exceeds maximum size of {settings.max_input_bytes} bytes",
                policy_id=policy.name,
                policy_name=policy.name,
                policy_version=f"{policy.name}@{policy.sha256[:12]}",
                latency_ms={"total": 0.0},
                metadata={"input_preview": ""},
            )
            return decision

        normalized = normalize_input(text, trust=trust, source=source, max_segments=settings.max_segments)
        ctx = DetectorContext(
            text=text,
            normalized=normalized,
            rail=rail,
            schema=schema,
            system_prompt=system_prompt,
            context_text=context_text,
            extra=extra or {},
        )

        policy_detectors = policy.doc.detectors
        runs: list[tuple[str, dict[str, Any]]] = []
        for detector in detectors_for_rail(rail):
            setting = policy_detectors.get(detector.id)
            if setting is not None and not setting.enabled:
                continue
            if setting is None and not detector.default_enabled:
                continue
            if detectors_enabled is not None and detectors_enabled.get(detector.id) is False:
                continue
            config: dict[str, Any] = {}
            if setting is not None:
                config.update(setting.config)
            if detector_config_overrides and detector.id in detector_config_overrides:
                config.update(detector_config_overrides[detector.id])
            runs.append((detector.id, config))

        detector_signature = hashlib.sha256(
            json.dumps([[det_id, config] for det_id, config in runs], sort_keys=True, default=str).encode()
        ).hexdigest()
        cache_key: str | None = None
        cache_enabled = (
            settings.cache_enabled
            and mode == "enforce"
            and rail in {Rail.INPUT, Rail.OUTPUT}
            and len(text) <= 16_000
            and not any((extra or {}).get(k) for k in ("session_id", "canary"))
        )
        if cache_enabled:
            cache_key = build_decision_cache_key(
                tenant_id=tenant_id,
                app_id=app_id,
                rail=str(rail),
                text=text,
                policy_sha256=policy.sha256,
                detector_signature=detector_signature,
                mode=mode,
                schema=schema,
                system_prompt=system_prompt,
                context_text=context_text,
                trust=str(trust),
                source=str(source),
            )
            cached = await get_decision_cache().get(cache_key)
            if cached:
                try:
                    from .domain import new_id

                    restored = Decision.model_validate_json(cached)
                    restored.request_id = new_id("req")
                    restored.trace_id = new_id("trc")
                    restored.timestamp = Decision().timestamp
                    restored.audit_id = None
                    restored.latency_ms = {
                        "total": round((time.perf_counter() - started) * 1000, 2),
                        "cache": "hit",
                    }
                    restored.metadata["cache_hit"] = True
                    return restored
                except Exception:  # noqa: BLE001
                    pass

        findings, detector_latencies, degraded_detectors = await self._run_detectors(runs, ctx)

        eval_result = evaluate(
            policy,
            rail,
            findings,
            text=text,
            detector_context=ctx,
        )

        decision = Decision(
            rail=rail,
            findings=findings,
            policy_id=policy.name,
            policy_name=policy.name,
            policy_version=f"{policy.name}@{policy.sha256[:12]}",
        )
        decision.action = eval_result.action
        decision.severity = eval_result.severity
        decision.risk_score = eval_result.risk_score
        decision.categories = eval_result.categories
        decision.reason = eval_result.reason
        decision.metadata["matched_rules"] = eval_result.matched_rules
        decision.metadata["stream_mode"] = eval_result.stream_mode
        decision.latency_ms = {
            "total": round((time.perf_counter() - started) * 1000, 2),
            "detectors": detector_latencies,
        }
        decision.degraded = bool(degraded_detectors)
        if degraded_detectors:
            decision.metadata["degraded_detectors"] = degraded_detectors
            decision.fail_mode_used = (
                policy.doc.defaults.fail_mode if policy.doc.defaults.fail_mode != "degrade_rules_only" else "degrade_rules_only"
            )

        original_action = decision.action
        block_like = {Action.BLOCK, Action.REQUIRE_APPROVAL, Action.TERMINATE_SESSION}
        if mode == "enforce" and rail in {Rail.INPUT, Rail.OUTPUT} and (extra or {}).get("breaker", True) is not False:
            breaker_result = await get_breaker().record_and_check(tenant_id, decision.action in block_like)
            decision.metadata["breaker"] = {
                "tripped": breaker_result.tripped,
                "block_ratio": breaker_result.block_ratio,
                "requests_in_window": breaker_result.requests_in_window,
            }
            if breaker_result.tripped and decision.action in block_like:
                decision.metadata["breaker_override"] = str(decision.action)
                decision.action = Action.FLAG
                decision.reason = f"[breaker open: {breaker_result.reason}] {decision.reason}"
                original_action = Action.FLAG
        if mode in {"log_only", "shadow"}:
            decision.metadata["shadow_action"] = str(original_action)
            decision.metadata["shadow_risk_score"] = decision.risk_score
            decision.metadata["mode"] = mode
            decision.action = Action.ALLOW if mode == "shadow" else (Action.FLAG if original_action != Action.ALLOW else Action.ALLOW)
            decision.reason = f"[{mode}] would {original_action}: {decision.reason}"
            decision.transformed = {}
        else:
            if decision.action == Action.REDACT and eval_result.redacted_text is not None:
                decision.transformed["redacted_text"] = eval_result.redacted_text
                if rail == Rail.INPUT:
                    decision.transformed["prompt"] = eval_result.redacted_text
                elif rail == Rail.OUTPUT:
                    decision.transformed["clean_response"] = eval_result.redacted_text
            elif decision.action == Action.REPLACE and eval_result.replacement:
                decision.transformed["replacement"] = eval_result.replacement
                if rail == Rail.OUTPUT:
                    decision.transformed["clean_response"] = eval_result.replacement
                elif rail == Rail.INPUT:
                    decision.transformed["prompt"] = eval_result.replacement
            elif decision.action == Action.BLOCK:
                decision.transformed["refusal"] = policy.doc.defaults.refusal_message

        if rail == Rail.INPUT:
            effective = decision.transformed.get("redacted_text") or decision.transformed.get("prompt") or text
            decision.metadata["input_preview"] = str(effective)[:160]
            decision.metadata.setdefault("original_prompt_hash", None)
        elif rail == Rail.OUTPUT:
            effective = decision.transformed.get("redacted_text") or decision.transformed.get("clean_response") or text
            decision.metadata["output_preview"] = str(effective)[:160]
        else:
            decision.metadata["input_preview"] = str(text)[:160]

        decision.metadata["segments"] = len(normalized.segments)
        decision.metadata["policy_name"] = policy.name
        decision.metadata["mode"] = mode
        if (
            cache_key is not None
            and not decision.degraded
            and not decision.metadata.get("breaker_override")
            and decision.action in {Action.ALLOW, Action.FLAG, Action.REDACT, Action.REPLACE}
        ):
            try:
                await get_decision_cache().set(cache_key, decision.model_dump_json())
            except Exception:  # noqa: BLE001
                pass
        return decision

    async def _run_detectors(
        self, runs: list[tuple[str, dict[str, Any]]], ctx: DetectorContext
    ) -> tuple[list[Finding], dict[str, float], list[str]]:
        findings: list[Finding] = []
        latencies: dict[str, float] = {}
        degraded: list[str] = []

        async def run_one(detector_id: str, config: dict[str, Any]) -> tuple[str, list[Finding], float, str | None]:
            detector = get_detector(detector_id)
            if detector is None:
                return detector_id, [], 0.0, "detector not registered"
            start = time.perf_counter()
            timeout = max(0.5, detector.latency_budget_ms / 1000 * 5)
            try:
                result = await asyncio.wait_for(detector.analyze(ctx, config), timeout=timeout)
                elapsed = round((time.perf_counter() - start) * 1000, 2)
                for finding in result:
                    finding.latency_ms = elapsed
                return detector_id, result, elapsed, None
            except TimeoutError:
                elapsed = round((time.perf_counter() - start) * 1000, 2)
                return detector_id, [], elapsed, "timeout"
            except Exception as exc:  # noqa: BLE001 - detector isolation requires catching all
                elapsed = round((time.perf_counter() - start) * 1000, 2)
                return detector_id, [], elapsed, f"error: {str(exc)[:120]}"

        results = await asyncio.gather(*(run_one(detector_id, config) for detector_id, config in runs))
        for detector_id, detector_findings, elapsed, error in results:
            latencies[detector_id] = elapsed
            findings.extend(detector_findings)
            if error:
                degraded.append(f"{detector_id}:{error}")
                findings.append(
                    Finding(
                        detector=detector_id,
                        detector_version="unknown",
                        label="DETECTOR_DEGRADED",
                        category="system",
                        score=0.0,
                        severity=Severity.NONE,
                        detail=f"Detector degraded: {error}",
                        layer="system",
                        degraded=True,
                        latency_ms=elapsed,
                    )
                )
        return findings, latencies, degraded

    async def check_retrieval(
        self,
        chunks: list[dict[str, Any]],
        *,
        tenant_id: str,
        app_id: str,
        policy: CompiledPolicy | None = None,
        query: str = "",
        mode: str = "enforce",
    ) -> dict[str, Any]:
        policy = policy or default_policy()
        results: list[dict[str, Any]] = []
        for index, chunk in enumerate(chunks):
            text = str(chunk.get("text", ""))
            trust = TrustLevel.UNTRUSTED
            source = SourceType.RETRIEVAL
            decision = await self.check(
                Rail.RETRIEVAL,
                text,
                tenant_id=tenant_id,
                app_id=app_id,
                policy=policy,
                trust=trust,
                source=source,
                mode=mode,
                extra={"chunk_id": chunk.get("id", index), "query": query},
            )
            outcome_action = decision.action
            mapped = ACTION_TO_RETRIEVAL.get(outcome_action, "allow")
            if outcome_action in {Action.FLAG}:
                mapped = "allow"
            if outcome_action == Action.REDACT:
                mapped = "redact"
            if mode != "enforce" and outcome_action == Action.ALLOW:
                mapped = "allow"
            safe_text = text
            if mapped == "redact":
                safe_text = decision.transformed.get("redacted_text", text)
            results.append(
                {
                    "index": index,
                    "id": chunk.get("id", index),
                    "action": mapped,
                    "safe_text": safe_text if mapped in {"allow", "redact"} else "",
                    "findings": [f.model_dump() for f in decision.findings],
                    "risk_score": decision.risk_score,
                    "severity": str(decision.severity),
                    "categories": decision.categories,
                    "decision": decision,
                }
            )
        return {
            "query": query,
            "chunks": [
                {k: v for k, v in item.items() if k != "decision"} for item in results
            ],
            "decisions": [item["decision"] for item in results],
        }

    async def check_tool_call(
        self,
        tool_name: str,
        args: dict[str, Any] | list[Any] | str,
        *,
        tenant_id: str,
        app_id: str,
        policy: CompiledPolicy | None = None,
        provenance: list[dict[str, Any]] | None = None,
        allowed_tools: list[str] | None = None,
        source_label: str = "model",
        mode: str = "enforce",
    ) -> Decision:
        policy = policy or default_policy()
        serialized = args if isinstance(args, str) else json.dumps(args, sort_keys=True, default=str)
        combined = f"tool:{tool_name}\nargs:{serialized}"
        decision = await self.check(
            Rail.EXECUTION,
            combined,
            tenant_id=tenant_id,
            app_id=app_id,
            policy=policy,
            mode=mode,
            extra={"tool_name": tool_name, "provenance": provenance or [], "breaker": False},
        )
        if allowed_tools is not None and tool_name not in allowed_tools:
            finding = Finding(
                detector="tool_policy",
                detector_version="1.0.0",
                label="TOOL_NOT_ALLOWED",
                category="tool_policy",
                score=0.95,
                severity=Severity.CRITICAL,
                detail=f"Tool '{tool_name}' is not in the configured allowlist",
                layer="config",
            )
            decision.findings.append(finding)
            decision.categories = sorted(set(decision.categories) | {"tool_policy"})
            decision.action = Action.BLOCK
            decision.severity = Severity.CRITICAL
            decision.risk_score = max(decision.risk_score, 0.95)
            decision.reason = finding.detail
        has_untrusted = any(
            str(p.get("trust", "")).lower() == "untrusted" or "untrusted" in [str(x).lower() for x in p.get("labels", [])]
            for p in (provenance or [])
        )
        if mode == "enforce" and has_untrusted and tool_name.lower() in {"send_email", "http_request", "shell", "execute_sql", "delete_file"}:
            if decision.action not in {Action.BLOCK, Action.REQUIRE_APPROVAL}:
                decision.action = Action.REQUIRE_APPROVAL
                decision.severity = Severity.HIGH
                decision.risk_score = max(decision.risk_score, 0.8)
                decision.reason = "Untrusted content provenance into high-risk tool requires approval"
                decision.metadata["approval_required"] = True
        return decision

    def simulate(self, policy: CompiledPolicy, rail: Rail, text: str, **kwargs: Any) -> Decision:
        # Synchronous convenience for tests/CLI when no running loop exists.
        return asyncio.run(
            self.check(
                rail,
                text,
                tenant_id="simulate",
                app_id="simulate",
                policy=policy,
                **kwargs,
            )
        )
