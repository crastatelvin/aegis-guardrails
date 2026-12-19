"""AEGIS command-line interface."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from . import __version__
from .config import get_settings
from .detectors import all_detectors
from .policy import DEFAULT_POLICY_YAML, default_policy, lint_policy, parse_policy


def _cmd_version(_args: argparse.Namespace) -> int:
    settings = get_settings()
    print(json.dumps({"version": __version__, "env": settings.env, "detectors": [d.id for d in all_detectors()]}, indent=2))
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    from .evals.runner import report_json, report_summary, run_suite

    result = asyncio.run(run_suite(args.suite))
    if args.json:
        print(report_json(result))
    else:
        print(report_summary(result))
    if args.output:
        Path(args.output).write_text(report_json(result))
    return 0 if result["gates_passed"] or args.no_gate else 1


def _cmd_policy_lint(args: argparse.Namespace) -> int:
    source = Path(args.file).read_text() if args.file else DEFAULT_POLICY_YAML
    known = {d.id for d in all_detectors()}
    result = lint_policy(source, known)
    print(json.dumps(result, indent=2))
    return 0 if result["valid"] else 1


def _cmd_policy_simulate(args: argparse.Namespace) -> int:
    from .domain import Rail
    from .pipeline import GuardrailEngine

    source = Path(args.file).read_text() if args.file else DEFAULT_POLICY_YAML
    compiled = parse_policy(source) if args.file else default_policy()
    rail = Rail(args.rail)
    engine = GuardrailEngine()
    decision = asyncio.run(
        engine.check(
            rail,
            args.text,
            tenant_id="cli",
            app_id="cli",
            policy=compiled,
            mode=args.mode,
            extra={"canary": args.canary},
        )
    )
    print(json.dumps(decision.model_dump(mode="json"), indent=2))
    return 0


def _cmd_audit_archive(args: argparse.Namespace) -> int:
    from .archive import create_audit_archive
    from .db import get_session_factory, init_db

    async def run() -> dict:
        await init_db()
        factory = get_session_factory()
        async with factory() as session:
            return await create_audit_archive(session, args.tenant, archive_dir=args.output_dir)

    result = asyncio.run(run())
    print(json.dumps(result, indent=2, default=str))
    return 0 if result.get("verified") else 1


def _cmd_audit_verify_archive(args: argparse.Namespace) -> int:
    from .archive import verify_archive_manifest

    result = verify_archive_manifest(args.manifest)
    print(json.dumps(result, indent=2))
    return 0 if result.get("valid") else 1


def _cmd_audit_purge(_args: argparse.Namespace) -> int:
    from .archive import purge_expired_payloads
    from .db import get_session_factory, init_db

    async def run() -> int:
        await init_db()
        factory = get_session_factory()
        async with factory() as session:
            return await purge_expired_payloads(session)

    removed = asyncio.run(run())
    print(json.dumps({"removed": removed}))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aegis", description="AEGIS Guardrails CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_version = sub.add_parser("version", help="Show version and registered detectors")
    p_version.set_defaults(func=_cmd_version)

    p_eval = sub.add_parser("eval", help="Run evaluation suites")
    eval_sub = p_eval.add_subparsers(dest="eval_command", required=True)
    p_run = eval_sub.add_parser("run", help="Run an evaluation suite")
    p_run.add_argument("--suite", default="quick", choices=["quick", "all", "injection", "benign", "pii", "secrets", "toxicity", "prompt_leak", "output_pii", "streaming"])
    p_run.add_argument("--json", action="store_true", help="Print JSON report")
    p_run.add_argument("--output", help="Write JSON report to file")
    p_run.add_argument("--no-gate", action="store_true", help="Exit 0 even when gates fail")
    p_run.set_defaults(func=_cmd_eval)

    p_policy = sub.add_parser("policy", help="Policy utilities")
    policy_sub = p_policy.add_subparsers(dest="policy_command", required=True)
    p_lint = policy_sub.add_parser("lint", help="Lint a policy YAML file")
    p_lint.add_argument("file", nargs="?")
    p_lint.set_defaults(func=_cmd_policy_lint)
    p_sim = policy_sub.add_parser("simulate", help="Simulate a policy against text")
    p_sim.add_argument("text")
    p_sim.add_argument("--file", help="Policy YAML file (defaults to built-in policy)")
    p_sim.add_argument("--rail", default="input", choices=["input", "output", "retrieval", "tool"])
    p_sim.add_argument("--mode", default="enforce", choices=["enforce", "log_only", "shadow"])
    p_sim.add_argument("--canary")
    p_sim.set_defaults(func=_cmd_policy_simulate)

    p_audit = sub.add_parser("audit", help="Audit archive and retention utilities")
    audit_sub = p_audit.add_subparsers(dest="audit_command", required=True)
    p_arch = audit_sub.add_parser("archive", help="Create a signed WORM audit archive")
    p_arch.add_argument("--tenant", default="ten_default")
    p_arch.add_argument("--output-dir", default=None)
    p_arch.set_defaults(func=_cmd_audit_archive)
    p_verify = audit_sub.add_parser("verify-archive", help="Verify an archive manifest")
    p_verify.add_argument("manifest")
    p_verify.set_defaults(func=_cmd_audit_verify_archive)
    p_purge = audit_sub.add_parser("purge-payloads", help="Delete expired encrypted payloads")
    p_purge.set_defaults(func=_cmd_audit_purge)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
