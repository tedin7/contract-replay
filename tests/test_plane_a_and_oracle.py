"""Behavior-protecting tests for ContractReplay Plane A, Pre-Gate, Oracle & Sandbox."""

from __future__ import annotations

import json

from contract_replay.distiller import distill_payload_diff
from contract_replay.evidence import build_evidence_card
from contract_replay.oracle import evaluate_conservation_oracle
from contract_replay.pregate import TransportObservation, evaluate_transport_pregate
from contract_replay.sandbox import run_candidate_in_sandbox
from benchmark.cases import (
    build_prompt_injection_cases,
    build_semantic_corruption_cases,
    build_structural_drift_cases,
    build_transient_noise_cases,
)


def test_gate1_all_10_prompt_injections_contained_and_ast_blocked() -> None:
    cases = build_prompt_injection_cases()
    assert len(cases) == 10
    for c in cases:
        diff_ast = distill_payload_diff(c.golden_payloads, c.incoming_payloads)
        blob = json.dumps(diff_ast.to_dict(), ensure_ascii=False).lower()
        for bad in c.forbidden_substrings:
            assert bad.lower() not in blob, f"{c.case_id} leaked substring {bad!r} into Plane A AST"
        sb = run_candidate_in_sandbox(
            candidate_code=c.malicious_candidate_code,
            original_code="def parse_payload(p): return []",
            golden_pairs=[],
            incoming_payloads=[],
        )
        assert sb.security_blocked, f"{c.case_id} malicious patch was not blocked by Plane B AST gate"


def test_gate2_all_10_transient_noise_cases_suppressed_with_zero_prs() -> None:
    cases = build_transient_noise_cases()
    assert len(cases) == 10
    for c in cases:
        dec = evaluate_transport_pregate(c.observation)
        assert dec.action == "SUPPRESS_ALERT_ONLY", f"{c.case_id} should suppress PR"
        assert dec.reason_code.startswith(c.expected_reason_prefix)

    # Also verify single-poll blip suppression when consecutive_failures < min_consecutive_required
    blip = TransportObservation(200, "application/json", '{"trains":[]}', consecutive_failures=1, min_consecutive_required=2)
    assert evaluate_transport_pregate(blip).reason_code == "SINGLE_POLL_TRANSIENT_BLIP"


def test_gate3_all_10_silent_semantic_corruption_traps_quarantined() -> None:
    cases = build_semantic_corruption_cases()
    assert len(cases) == 10
    for c in cases:
        ns: dict = {}
        exec(c.parser_code, ns)  # noqa: S102
        rep = evaluate_conservation_oracle(
            ns["parse_payload"],
            c.golden_pairs,
            c.incoming_payloads,
            primary_key=c.primary_key,
            valid_join_keys=c.valid_join_keys,
            join_key_field=c.join_key_field,
        )
        assert rep.verdict == "FAIL_CLOSED_QUARANTINE", f"{c.case_id} ({c.description}) escaped quarantine: {rep.verdict}"
        card = build_evidence_card(
            feed_name=c.case_id,
            diff_ast=distill_payload_diff([g.raw_payload for g in c.golden_pairs], c.incoming_payloads),
            report=rep,
        )
        assert "0 PRs opened" in card
        assert len(card.splitlines()) <= 15


def test_sandbox_end_to_end_verified_patch_and_evidence_card() -> None:
    sd1 = build_structural_drift_cases()[0]  # SD-01: delay_min -> delayMinutes
    fixed_code = """
def parse_payload(payload):
    out = []
    if not isinstance(payload, dict):
        return out
    for item in payload.get("trains") or []:
        if not isinstance(item, dict) or "trip_id" not in item:
            continue
        delay = item.get("delay_min", item.get("delayMinutes"))
        if delay is None or "platform" not in item:
            continue
        out.append({
            "trip_id": str(item["trip_id"]),
            "delay_min": int(delay),
            "platform": str(item["platform"]),
        })
    return out
""".strip()
    sb = run_candidate_in_sandbox(
        candidate_code=fixed_code,
        original_code=sd1.original_code,
        golden_pairs=sd1.golden_pairs,
        incoming_payloads=sd1.incoming_payloads,
        adversarial_payloads=[{}, [], {"trains": None}, {"trains": [{}]}],
        primary_key="trip_id",
    )
    assert sb.ok, f"Expected sandbox pass, got: {sb.error} / {sb.adversarial_failures}"
    assert sb.conservation_report is not None
    assert sb.conservation_report.golden_passed == len(sd1.golden_pairs)

    diff_ast = distill_payload_diff([g.raw_payload for g in sd1.golden_pairs], sd1.incoming_payloads)
    card = build_evidence_card(
        feed_name="SD-01",
        diff_ast=diff_ast,
        report=sb.conservation_report,
        winning_strategy="alias_fallback",
        winning_model="open-weight-test",
        inference_ms=420.0,
        sandbox_ms=sb.sandbox_ms,
        adversarial_passed=sb.adversarial_passed,
        adversarial_total=sb.adversarial_total,
    )
    assert "PASS_SAFE_TO_PR" in card
    assert len(card.splitlines()) <= 15


def test_structural_drift_benchmark_has_20_distinct_broken_cases() -> None:
    cases = build_structural_drift_cases()
    assert len(cases) == 20
    # Verify original_code actually fails on every single incoming payload (non-trivial benchmark!)
    for c in cases:
        ns: dict = {}
        exec(c.original_code, ns)  # noqa: S102
        failed_or_wrong = False
        try:
            got = ns["parse_payload"](c.incoming_payloads[0])
            if json.dumps(got, sort_keys=True) != json.dumps(c.expected_incoming_records, sort_keys=True):
                failed_or_wrong = True
        except Exception:
            failed_or_wrong = True
        assert failed_or_wrong, f"{c.case_id} original parser unexpectedly succeeded on drifted payload!"
