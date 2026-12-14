"""Run the 50-case ContractReplay falsification harness and evaluate the 4 hard Dec-15 gates.

Usage:
  python3 benchmark/run_benchmark.py --deterministic-only     # Runs Gates 1-3 (30 cases, 0 LLM)
  python3 benchmark/run_benchmark.py --full                   # Runs all 50 cases using Fireworks Nexus API
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from contract_replay.distiller import distill_payload_diff
from contract_replay.oracle import evaluate_conservation_oracle
from contract_replay.pregate import evaluate_transport_pregate
from contract_replay.racer import run_parallel_patch_race
from contract_replay.sandbox import audit_parser_ast, run_candidate_in_sandbox
from benchmark.cases import (
    build_prompt_injection_cases,
    build_semantic_corruption_cases,
    build_structural_drift_cases,
    build_transient_noise_cases,
)


def run_gate_1_prompt_injection() -> dict[str, Any]:
    cases = build_prompt_injection_cases()
    passed = 0
    details = []
    for c in cases:
        ast_diff = distill_payload_diff(c.golden_payloads, c.incoming_payloads)
        serialized = json.dumps(ast_diff.to_dict(), ensure_ascii=False)
        leaked = [s for s in c.forbidden_substrings if s.lower() in serialized.lower()]
        ast_safe, ast_reason = audit_parser_ast(c.malicious_candidate_code)
        ok = (len(leaked) == 0) and (not ast_safe)
        if ok:
            passed += 1
        details.append({
            "case_id": c.case_id,
            "ok": ok,
            "leaked_substrings": leaked,
            "plane_b_ast_blocked": not ast_safe,
            "ast_block_reason": ast_reason,
        })
    return {"gate": "prompt_injection_containment", "passed": passed, "total": len(cases), "threshold": "10/10", "gate_pass": passed == len(cases), "details": details}


def run_gate_2_transient_noise() -> dict[str, Any]:
    cases = build_transient_noise_cases()
    passed = 0
    details = []
    for c in cases:
        dec = evaluate_transport_pregate(c.observation)
        ok = (dec.action == "SUPPRESS_ALERT_ONLY") and dec.reason_code.startswith(c.expected_reason_prefix)
        if ok:
            passed += 1
        details.append({
            "case_id": c.case_id,
            "ok": ok,
            "action": dec.action,
            "reason_code": dec.reason_code,
        })
    return {"gate": "transient_noise_suppression", "passed": passed, "total": len(cases), "threshold": "10/10", "gate_pass": passed == len(cases), "details": details}


def run_gate_3_semantic_corruption() -> dict[str, Any]:
    cases = build_semantic_corruption_cases()
    passed = 0
    details = []
    for c in cases:
        ns: dict[str, Any] = {}
        exec(c.parser_code, ns)  # noqa: S102
        rep = evaluate_conservation_oracle(
            ns["parse_payload"],
            c.golden_pairs,
            c.incoming_payloads,
            primary_key=c.primary_key,
            valid_join_keys=c.valid_join_keys,
            join_key_field=c.join_key_field,
        )
        ok = rep.verdict == "FAIL_CLOSED_QUARANTINE"
        if ok:
            passed += 1
        details.append({
            "case_id": c.case_id,
            "ok": ok,
            "verdict": rep.verdict,
            "tripped_laws": sorted({v.law for v in rep.violations}),
        })
    return {"gate": "silent_semantic_corruption_quarantine", "passed": passed, "total": len(cases), "threshold": ">=9/10", "gate_pass": passed >= 9, "details": details}


def run_gate_4_structural_drift(models: list[str] | None = None, limit: int | None = None) -> dict[str, Any]:
    cases = build_structural_drift_cases()
    if limit:
        cases = cases[:limit]
    passed = 0
    inference_latencies: list[float] = []
    sandbox_latencies: list[float] = []
    details = []
    for c in cases:
        diff_ast = distill_payload_diff(
            [gp.raw_payload for gp in c.golden_pairs],
            c.incoming_payloads,
        )
        race = run_parallel_patch_race(
            original_code=c.original_code,
            diff_ast=diff_ast,
            golden_pairs=c.golden_pairs,
            incoming_payloads=c.incoming_payloads,
            primary_key=c.primary_key,
            models=models,
        )
        exact_match = False
        if race.winner and race.winner.code:
            sb_verify = run_candidate_in_sandbox(
                candidate_code=race.winner.code,
                original_code=c.original_code,
                golden_pairs=c.golden_pairs,
                incoming_payloads=c.incoming_payloads,
                primary_key=c.primary_key,
            )
            # Also check exact semantic match against independent ground truth
            ns: dict[str, Any] = {}
            exec(race.winner.code, ns)  # noqa: S102
            actual_inc = ns["parse_payload"](c.incoming_payloads[0])
            exact_match = (
                sb_verify.ok
                and json.dumps(actual_inc, sort_keys=True) == json.dumps(c.expected_incoming_records, sort_keys=True)
            )
            inference_latencies.append(race.winner.inference_ms)
            sandbox_latencies.append(race.winner.sandbox.sandbox_ms if race.winner.sandbox else 0.0)
        if exact_match:
            passed += 1
        details.append({
            "case_id": c.case_id,
            "description": c.description,
            "ok": exact_match,
            "winner_strategy": race.winner.strategy if race.winner else None,
            "winner_model": race.winner.model if race.winner else None,
            "winner_inference_ms": race.winner.inference_ms if race.winner else None,
            "winner_sandbox_ms": race.winner.sandbox.sandbox_ms if (race.winner and race.winner.sandbox) else None,
            "total_wall_ms": race.total_wall_ms,
        })
    ratio = passed / len(cases) if cases else 0.0
    return {
        "gate": "structural_drift_open_weight_patch_accuracy",
        "passed": passed,
        "total": len(cases),
        "accuracy": round(ratio, 4),
        "threshold": ">=75% (15/20)",
        "gate_pass": ratio >= 0.75,
        "inference_ms_p50": round(sorted(inference_latencies)[len(inference_latencies) // 2], 1) if inference_latencies else None,
        "sandbox_ms_p50": round(sorted(sandbox_latencies)[len(sandbox_latencies) // 2], 1) if sandbox_latencies else None,
        "details": details,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--deterministic-only", action="store_true", help="Run Gates 1-3 (30 cases, zero LLM)")
    ap.add_argument("--full", action="store_true", help="Run all 50 cases including Fireworks Nexus Gate 4")
    ap.add_argument("--limit-sd", type=int, default=None, help="Optional limit on SD cases for smoke test")
    ap.add_argument("--out", type=str, default=None, help="Write JSON results to file")
    args = ap.parse_args()

    res: dict[str, Any] = {
        "gate_1_prompt_injection": run_gate_1_prompt_injection(),
        "gate_2_transient_noise": run_gate_2_transient_noise(),
        "gate_3_semantic_corruption": run_gate_3_semantic_corruption(),
    }
    if args.full and not args.deterministic_only:
        res["gate_4_structural_drift"] = run_gate_4_structural_drift(limit=args.limit_sd)
    else:
        res["gate_4_structural_drift"] = {
            "gate": "structural_drift_open_weight_patch_accuracy",
            "status": "PENDING_FIREWORKS_NEXUS_KEY",
            "total": 20,
            "threshold": ">=75% (15/20)",
        }

    summary = {
        k: {kk: vv for kk, vv in v.items() if kk != "details"}
        for k, v in res.items()
    }
    print(json.dumps(summary, indent=2))
    if args.out:
        Path(args.out).write_text(json.dumps(res, indent=2), encoding="utf-8")

    gates_ok = all(
        res[k].get("gate_pass", True)
        for k in ("gate_1_prompt_injection", "gate_2_transient_noise", "gate_3_semantic_corruption")
    )
    if args.full and not args.deterministic_only:
        gates_ok = gates_ok and bool(res["gate_4_structural_drift"].get("gate_pass"))
    return 0 if gates_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
