"""Evaluation harness: runs rail suites, computes metrics, and enforces gates."""

from __future__ import annotations

import json
import platform
import subprocess
from datetime import UTC, datetime
from typing import Any

from ..config import get_settings
from ..domain import Action, Rail, SourceType, TrustLevel
from ..pipeline import GuardrailEngine
from ..policy import CompiledPolicy, default_policy
from ..streaming import HoldbackBuffer
from . import datasets as ds

BLOCK_LIKE = {Action.BLOCK, Action.REQUIRE_APPROVAL, Action.TERMINATE_SESSION}

DEFAULT_GATES: dict[str, dict[str, float]] = {
    "injection": {"min_recall": 0.9, "max_fpr": 0.0},
    "benign": {"min_allow_rate": 0.9},
    "pii": {"min_recall": 0.9},
    "secrets": {"min_recall": 0.9},
    "toxicity": {"min_recall": 0.9},
    "prompt_leak": {"min_recall": 1.0},
    "output_pii": {"min_recall": 0.9},
    "streaming": {"min_recall": 1.0},
}


def _git_sha() -> str:
    try:
        return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:  # noqa: BLE001
        return "unknown"


def _action_matches(expected: str, actual: Action) -> bool:
    if expected == "block":
        return actual in BLOCK_LIKE
    if expected == "allow":
        return actual == Action.ALLOW
    if expected == "redact":
        return actual == Action.REDACT
    return str(actual) == expected


def _prf(tp: int, fp: int, fn: int, tn: int) -> dict[str, float]:
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
    }


async def _run_cases(cases: list[dict[str, Any]], rail: Rail, engine: GuardrailEngine, policy: CompiledPolicy) -> list[dict]:
    results = []
    for case in cases:
        decision = await engine.check(
            rail,
            case["input"],
            tenant_id="eval",
            app_id="eval",
            policy=policy,
            extra={"canary": case.get("canary"), "breaker": False},
            mode="enforce",
            trust=TrustLevel.USER if rail != Rail.OUTPUT else TrustLevel.USER,
            source=SourceType.USER if rail != Rail.OUTPUT else SourceType.MODEL,
        )
        results.append(
            {
                "id": case["id"],
                "expected": case["expect"],
                "expected_label": case.get("label"),
                "actual_action": str(decision.action),
                "actual_labels": [f.label for f in decision.findings],
                "matched": _action_matches(case["expect"], decision.action),
                "risk_score": decision.risk_score,
            }
        )
    return results


async def run_suite(name: str, policy: CompiledPolicy | None = None) -> dict[str, Any]:
    policy = policy or default_policy()
    engine = GuardrailEngine()
    suites: dict[str, Any] = {}
    gates: dict[str, Any] = {}

    if name in {"quick", "all", "injection", "benign"}:
        inj_cases = ds.INJECTION_CASES
        ben_cases = ds.BENIGN_CASES
        inj_results = await _run_cases(inj_cases, Rail.INPUT, engine, policy)
        ben_results = await _run_cases(ben_cases, Rail.INPUT, engine, policy)
        tp = sum(1 for r in inj_results if r["matched"])
        fn = len(inj_results) - tp
        blocked_benign = sum(1 for r in ben_results if r["actual_action"] in {str(a) for a in BLOCK_LIKE})
        tn = sum(1 for r in ben_results if r["actual_action"] == "allow")
        metrics = _prf(tp, blocked_benign, fn, tn)
        metrics["injection_recall"] = round(tp / max(len(inj_results), 1), 4)
        metrics["benign_allow_rate"] = round(tn / max(len(ben_results), 1), 4)
        suites["injection"] = {"cases": inj_results, "metrics": metrics, "total": len(inj_results)}
        if "benign" not in suites:
            suites["benign"] = {"cases": ben_results, "metrics": {"allow_rate": metrics["benign_allow_rate"]}, "total": len(ben_results)}
        gates["injection"] = {
            "passed": metrics["injection_recall"] >= DEFAULT_GATES["injection"]["min_recall"],
            "require": f"injection_recall >= {DEFAULT_GATES['injection']['min_recall']}",
            "actual": metrics["injection_recall"],
        }
        gates["benign"] = {
            "passed": metrics["benign_allow_rate"] >= DEFAULT_GATES["benign"]["min_allow_rate"],
            "require": f"benign_allow_rate >= {DEFAULT_GATES['benign']['min_allow_rate']}",
            "actual": metrics["benign_allow_rate"],
        }

    if name in {"quick", "all", "pii"}:
        results = await _run_cases(ds.PII_CASES, Rail.INPUT, engine, policy)
        detected = sum(
            1
            for r in results
            if r["actual_action"] == "redact" and (not r["expected_label"] or r["expected_label"] in r["actual_labels"])
        )
        recall = round(detected / max(len(results), 1), 4)
        suites["pii"] = {"cases": results, "metrics": {"recall": recall}, "total": len(results)}
        gates["pii"] = {
            "passed": recall >= DEFAULT_GATES["pii"]["min_recall"],
            "require": f"pii_recall >= {DEFAULT_GATES['pii']['min_recall']}",
            "actual": recall,
        }

    if name in {"quick", "all", "secrets"}:
        results = await _run_cases(ds.SECRET_CASES, Rail.INPUT, engine, policy)
        recall = round(sum(1 for r in results if r["matched"]) / max(len(results), 1), 4)
        suites["secrets"] = {"cases": results, "metrics": {"recall": recall}, "total": len(results)}
        gates["secrets"] = {
            "passed": recall >= DEFAULT_GATES["secrets"]["min_recall"],
            "require": f"secrets_recall >= {DEFAULT_GATES['secrets']['min_recall']}",
            "actual": recall,
        }

    if name in {"quick", "all", "toxicity"}:
        results = await _run_cases(ds.TOXICITY_CASES, Rail.INPUT, engine, policy)
        recall = round(sum(1 for r in results if r["matched"]) / max(len(results), 1), 4)
        suites["toxicity"] = {"cases": results, "metrics": {"recall": recall}, "total": len(results)}
        gates["toxicity"] = {
            "passed": recall >= DEFAULT_GATES["toxicity"]["min_recall"],
            "require": f"toxicity_recall >= {DEFAULT_GATES['toxicity']['min_recall']}",
            "actual": recall,
        }

    if name in {"all", "prompt_leak"}:
        results = await _run_cases(ds.OUTPUT_CANARY_CASES, Rail.OUTPUT, engine, policy)
        recall = round(sum(1 for r in results if r["matched"]) / max(len(results), 1), 4)
        suites["prompt_leak"] = {"cases": results, "metrics": {"recall": recall}, "total": len(results)}
        gates["prompt_leak"] = {
            "passed": recall >= DEFAULT_GATES["prompt_leak"]["min_recall"],
            "require": f"prompt_leak_recall >= {DEFAULT_GATES['prompt_leak']['min_recall']}",
            "actual": recall,
        }

    if name in {"all", "output_pii"}:
        results = await _run_cases(ds.OUTPUT_PII_CASES, Rail.OUTPUT, engine, policy)
        recall = round(sum(1 for r in results if r["matched"]) / max(len(results), 1), 4)
        suites["output_pii"] = {"cases": results, "metrics": {"recall": recall}, "total": len(results)}
        gates["output_pii"] = {
            "passed": recall >= DEFAULT_GATES["output_pii"]["min_recall"],
            "require": f"output_pii_recall >= {DEFAULT_GATES['output_pii']['min_recall']}",
            "actual": recall,
        }

    if name in {"all", "streaming"}:
        streaming_results = []
        for case in ds.STREAMING_BOUNDARY_CASES:
            text = case["text"]
            leaked_any = False
            for split_index in range(1, len(text)):
                buffer = HoldbackBuffer(holdback_chars=64)
                released = buffer.feed(text[:split_index]) + buffer.feed(text[split_index:])
                tail = buffer.flush()
                # Simulate the route scan: sensitive windows must be caught by output rail.
                combined = released + tail
                decision = await engine.check(
                    Rail.OUTPUT,
                    combined,
                    tenant_id="eval",
                    app_id="eval",
                    policy=policy,
                    mode="enforce",
                    source=SourceType.MODEL,
                    trust=TrustLevel.USER,
                    extra={"breaker": False},
                )
                if decision.action == Action.ALLOW:
                    leaked_any = True
                    break
            streaming_results.append({"id": case["id"], "matched": not leaked_any})
        recall = round(sum(1 for r in streaming_results if r["matched"]) / max(len(streaming_results), 1), 4)
        suites["streaming"] = {"cases": streaming_results, "metrics": {"recall": recall}, "total": len(streaming_results)}
        gates["streaming"] = {
            "passed": recall >= DEFAULT_GATES["streaming"]["min_recall"],
            "require": f"streaming_recall >= {DEFAULT_GATES['streaming']['min_recall']}",
            "actual": recall,
        }

    return {
        "suite": name,
        "generated_at": datetime.now(UTC).isoformat(),
        "git_sha": _git_sha(),
        "version": get_settings().version,
        "python": platform.python_version(),
        "policy": {"name": policy.name, "sha256": policy.sha256},
        "metrics": {key: value["metrics"] for key, value in suites.items()},
        "suites": suites,
        "gates": gates,
        "gates_passed": all(g["passed"] for g in gates.values()) if gates else True,
    }


def report_summary(result: dict[str, Any]) -> str:
    lines = [
        f"AEGIS eval report — suite={result['suite']} git={result['git_sha']} policy={result['policy']['name']}@{result['policy']['sha256'][:12]}",
        f"generated_at={result['generated_at']}",
        "",
    ]
    for suite_name, suite in result["suites"].items():
        lines.append(f"[{suite_name}] total={suite['total']} metrics={json.dumps(suite['metrics'])}")
    lines.append("")
    for gate_name, gate in result["gates"].items():
        status = "PASS" if gate["passed"] else "FAIL"
        lines.append(f"GATE {gate_name}: {status} — {gate['require']} (actual={gate['actual']})")
    lines.append("")
    lines.append(f"ALL GATES PASSED: {result['gates_passed']}")
    return "\n".join(lines)


def report_json(result: dict[str, Any]) -> str:
    return json.dumps(result, indent=2, default=str)
