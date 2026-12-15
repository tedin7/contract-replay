"""Command-line interface for ContractReplay (pure Python 3.11+ stdlib only)."""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any, Callable

from .distiller import distill_payload_diff
from .evidence import build_evidence_card
from .oracle import ConservationReport, evaluate_conservation_oracle
from .pregate import TransportObservation, evaluate_transport_pregate
from .racer import run_parallel_patch_race
from .store import (
    list_quarantine_entries,
    load_golden_pairs,
    load_quarantine_entry,
    save_golden_pair,
    save_quarantine_entry,
)


def _load_parser_fn(parser_path: str | Path) -> tuple[Callable[[Any], list[dict[str, Any]]], str]:
    path = Path(parser_path)
    if not path.is_file():
        raise FileNotFoundError(f"Parser file not found: {path}")
    source = path.read_text(encoding="utf-8")
    spec = importlib.util.spec_from_file_location(f"_contract_replay_parser_{path.stem}", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load parser module from: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    parse_fn = getattr(module, "parse_payload", None)
    if not callable(parse_fn):
        raise AttributeError(f"Parser {path} does not define callable parse_payload(payload)")
    return parse_fn, source


def _read_input_bytes_and_json(input_path: str | Path) -> tuple[bytes, Any]:
    path = Path(input_path)
    raw_bytes = path.read_bytes()
    payload = json.loads(raw_bytes.decode("utf-8"))
    return raw_bytes, payload


def _build_observation(http_status: int, content_type: str, raw_bytes: bytes) -> TransportObservation:
    try:
        return TransportObservation(
            http_status=http_status,
            content_type=content_type,
            body_bytes=raw_bytes,
        )
    except TypeError:
        return TransportObservation(
            http_status=http_status,
            content_type=content_type,
            body=raw_bytes.decode("utf-8", errors="replace"),
        )


def _is_suppressed(decision: Any) -> bool:
    action = str(getattr(decision, "action", ""))
    return action in {"SUPPRESS_NOISE", "SUPPRESS_ALERT_ONLY"} or action.startswith("SUPPRESS")


def _decision_payload(decision: Any) -> dict[str, Any]:
    return {
        "status": "SUPPRESSED",
        "action": getattr(decision, "action", "SUPPRESS_NOISE"),
        "reason_code": getattr(decision, "reason_code", ""),
        "detail": getattr(decision, "detail", getattr(decision, "reason", "")),
    }


def _cmd_snapshot(args: argparse.Namespace) -> int:
    parse_fn, _ = _load_parser_fn(args.parser)
    _, payload = _read_input_bytes_and_json(args.input)
    records = parse_fn(payload)
    if not isinstance(records, list):
        raise ValueError("parse_payload must return a list of dicts")
    saved_path = save_golden_pair(
        store_dir=args.store_dir,
        feed_name=args.feed,
        raw_payload=payload,
        expected_records=records,
    )
    summary = {
        "status": "SNAPSHOTTED",
        "feed": args.feed,
        "record_count": len(records),
        "store_path": str(saved_path),
    }
    print(json.dumps(summary, ensure_ascii=False))
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    raw_bytes = Path(args.input).read_bytes()
    obs = _build_observation(args.http_status, args.content_type, raw_bytes)
    decision = evaluate_transport_pregate(obs)
    if _is_suppressed(decision):
        info = _decision_payload(decision)
        if args.json:
            print(json.dumps(info, ensure_ascii=False))
        else:
            reason = info["reason_code"] or info["action"]
            detail = f" ({info['detail']})" if info["detail"] else ""
            print(f"SUPPRESS_NOISE: {reason}{detail}")
        return 3

    payload = json.loads(raw_bytes.decode("utf-8"))
    parse_fn, _ = _load_parser_fn(args.parser)
    golden_pairs = load_golden_pairs(args.store_dir, args.feed)
    golden_payloads = [gp.raw_payload for gp in golden_pairs]

    diff_ast = distill_payload_diff(golden_payloads, [payload])
    report = evaluate_conservation_oracle(
        parse_fn,
        golden_pairs,
        [payload],
        primary_key=args.primary_key,
    )

    if report.verdict == "PASS_SAFE_TO_PR":
        if args.json:
            print(
                json.dumps(
                    {
                        "verdict": report.verdict,
                        "feed": args.feed,
                        "golden_passed": report.golden_passed,
                        "golden_total": report.golden_total,
                        "incoming_record_count": report.incoming_record_count,
                        "report": report.to_dict(),
                    },
                    ensure_ascii=False,
                )
            )
        else:
            print(
                f"PASS_SAFE_TO_PR: feed={args.feed} "
                f"golden={report.golden_passed}/{report.golden_total} "
                f"records={report.incoming_record_count}"
            )
        return 0

    preliminary_card = build_evidence_card(
        feed_name=args.feed,
        diff_ast=diff_ast,
        report=report,
    )
    quarantine_id = save_quarantine_entry(
        store_dir=args.store_dir,
        feed_name=args.feed,
        raw_payload=payload,
        verdict=report.verdict,
        violations=report.violations,
        evidence_card=preliminary_card,
    )
    card = build_evidence_card(
        feed_name=args.feed,
        diff_ast=diff_ast,
        report=report,
        quarantine_id=quarantine_id,
    )
    if args.json:
        print(
            json.dumps(
                {
                    "verdict": report.verdict,
                    "feed": args.feed,
                    "quarantine_id": quarantine_id,
                    "evidence_card": card,
                    "report": report.to_dict(),
                },
                ensure_ascii=False,
            )
        )
    else:
        print(card)
    return 2


def _cmd_race(args: argparse.Namespace) -> int:
    raw_bytes = Path(args.input).read_bytes()
    obs = _build_observation(args.http_status, args.content_type, raw_bytes)
    decision = evaluate_transport_pregate(obs)
    if _is_suppressed(decision):
        info = _decision_payload(decision)
        if args.json:
            print(json.dumps(info, ensure_ascii=False))
        else:
            reason = info["reason_code"] or info["action"]
            detail = f" ({info['detail']})" if info["detail"] else ""
            print(f"SUPPRESS_NOISE: {reason}{detail}")
        return 3

    payload = json.loads(raw_bytes.decode("utf-8"))
    parse_fn, original_code = _load_parser_fn(args.parser)
    golden_pairs = load_golden_pairs(args.store_dir, args.feed)
    golden_payloads = [gp.raw_payload for gp in golden_pairs]

    diff_ast = distill_payload_diff(golden_payloads, [payload])
    outcome = run_parallel_patch_race(
        original_code=original_code,
        diff_ast=diff_ast,
        golden_pairs=golden_pairs,
        incoming_payloads=[payload],
        primary_key=args.primary_key,
    )

    if outcome.winner is not None and outcome.winner.code and outcome.winner.sandbox is not None:
        winner = outcome.winner
        sb = winner.sandbox
        report = sb.conservation_report or ConservationReport(
            verdict="PASS_SAFE_TO_PR",
            golden_passed=len(golden_pairs),
            golden_total=len(golden_pairs),
            incoming_record_count=0,
        )
        card = build_evidence_card(
            feed_name=args.feed,
            diff_ast=diff_ast,
            report=report,
            winning_strategy=winner.strategy,
            winning_model=winner.model,
            inference_ms=winner.inference_ms,
            sandbox_ms=getattr(sb, "sandbox_ms", None),
            adversarial_passed=getattr(sb, "adversarial_passed", 0),
            adversarial_total=getattr(sb, "adversarial_total", 0),
        )
        if args.write_patch:
            patch_path = Path(args.write_patch)
            patch_path.parent.mkdir(parents=True, exist_ok=True)
            patch_path.write_text(winner.code.rstrip() + "\n", encoding="utf-8")
        if args.evidence_out:
            ev_path = Path(args.evidence_out)
            ev_path.parent.mkdir(parents=True, exist_ok=True)
            ev_path.write_text(card.rstrip() + "\n", encoding="utf-8")

        if args.json:
            print(
                json.dumps(
                    {
                        "verdict": report.verdict,
                        "feed": args.feed,
                        "winning_strategy": winner.strategy,
                        "winning_model": winner.model,
                        "inference_ms": winner.inference_ms,
                        "sandbox_ms": getattr(sb, "sandbox_ms", None),
                        "adversarial_passed": getattr(sb, "adversarial_passed", 0),
                        "adversarial_total": getattr(sb, "adversarial_total", 0),
                        "evidence_card": card,
                        "write_patch": str(args.write_patch) if args.write_patch else None,
                    },
                    ensure_ascii=False,
                )
            )
        else:
            print(card)
        return 0

    # No candidate won -> fail closed and quarantine incoming batch
    fallback_report = None
    for attempt in outcome.attempts:
        if attempt.sandbox is not None and attempt.sandbox.conservation_report is not None:
            fallback_report = attempt.sandbox.conservation_report
            break
    if fallback_report is None:
        fallback_report = evaluate_conservation_oracle(
            parse_fn,
            golden_pairs,
            [payload],
            primary_key=args.primary_key,
        )
    if fallback_report.verdict == "PASS_SAFE_TO_PR":
        fallback_report = ConservationReport(
            verdict="FAIL_CLOSED_QUARANTINE",
            golden_passed=fallback_report.golden_passed,
            golden_total=fallback_report.golden_total,
            incoming_record_count=fallback_report.incoming_record_count,
            violations=fallback_report.violations,
            numeric_summary=fallback_report.numeric_summary,
        )

    preliminary_card = build_evidence_card(
        feed_name=args.feed,
        diff_ast=diff_ast,
        report=fallback_report,
    )
    quarantine_id = save_quarantine_entry(
        store_dir=args.store_dir,
        feed_name=args.feed,
        raw_payload=payload,
        verdict=fallback_report.verdict,
        violations=fallback_report.violations,
        evidence_card=preliminary_card,
    )
    card = build_evidence_card(
        feed_name=args.feed,
        diff_ast=diff_ast,
        report=fallback_report,
        quarantine_id=quarantine_id,
    )
    if args.evidence_out:
        ev_path = Path(args.evidence_out)
        ev_path.parent.mkdir(parents=True, exist_ok=True)
        ev_path.write_text(card.rstrip() + "\n", encoding="utf-8")

    if args.json:
        print(
            json.dumps(
                {
                    "verdict": fallback_report.verdict,
                    "feed": args.feed,
                    "quarantine_id": quarantine_id,
                    "evidence_card": card,
                    "report": fallback_report.to_dict(),
                },
                ensure_ascii=False,
            )
        )
    else:
        print(card)
    return 2


def _cmd_rollback(args: argparse.Namespace) -> int:
    if args.list or not args.quarantine_id:
        entries = list_quarantine_entries(args.store_dir)
        if args.json:
            print(json.dumps({"entries": entries, "count": len(entries)}, ensure_ascii=False))
        else:
            if not entries:
                print("No quarantined entries found.")
            else:
                for entry in entries:
                    print(
                        f"{entry['quarantine_id']} | feed={entry.get('feed_name')} | "
                        f"verdict={entry.get('verdict')} | violations={entry.get('violation_count', 0)}"
                    )
        return 0

    entry = load_quarantine_entry(args.store_dir, args.quarantine_id)
    if not args.replay_parser:
        if args.json:
            print(json.dumps(entry, ensure_ascii=False))
        else:
            print(f"Quarantine ID: {entry.get('quarantine_id')}")
            print(f"Feed: {entry.get('feed_name')}")
            print(f"Verdict: {entry.get('verdict')}")
            print(f"Created At: {entry.get('created_at')}")
            card = entry.get("evidence_card")
            if card:
                print(card)
        return 0

    parse_fn, _ = _load_parser_fn(args.replay_parser)
    feed_name = str(entry.get("feed_name") or "")
    golden_pairs = load_golden_pairs(args.store_dir, feed_name)
    raw_payload = entry.get("raw_payload")

    report = evaluate_conservation_oracle(
        parse_fn,
        golden_pairs,
        [raw_payload],
    )
    if args.json:
        print(
            json.dumps(
                {
                    "quarantine_id": entry.get("quarantine_id"),
                    "feed": feed_name,
                    "verdict": report.verdict,
                    "report": report.to_dict(),
                },
                ensure_ascii=False,
            )
        )
    else:
        print(
            f"Replay {entry.get('quarantine_id')} ({feed_name}): "
            f"verdict={report.verdict} golden={report.golden_passed}/{report.golden_total} "
            f"records={report.incoming_record_count}"
        )
    return 0 if report.verdict == "PASS_SAFE_TO_PR" else 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="contract-replay",
        description="Fail-closed API contract drift detector, racer, and quarantine ledger.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # snapshot
    p_snap = sub.add_parser("snapshot", help="Record a golden payload/output pair.")
    p_snap.add_argument("--feed", required=True, help="Feed identifier.")
    p_snap.add_argument("--parser", required=True, help="Path to parser module with parse_payload().")
    p_snap.add_argument("--input", required=True, help="Path to golden JSON payload.")
    p_snap.add_argument("--store-dir", default=".contract-replay", help="Store directory.")
    p_snap.set_defaults(func=_cmd_snapshot)

    # check
    p_check = sub.add_parser("check", help="Evaluate transport Pre-Gate and conservation oracle.")
    p_check.add_argument("--feed", required=True, help="Feed identifier.")
    p_check.add_argument("--parser", required=True, help="Path to parser module with parse_payload().")
    p_check.add_argument("--input", required=True, help="Path to incoming JSON payload.")
    p_check.add_argument("--store-dir", default=".contract-replay", help="Store directory.")
    p_check.add_argument("--http-status", type=int, default=200, help="Observed HTTP status code.")
    p_check.add_argument("--content-type", default="application/json", help="Observed Content-Type header.")
    p_check.add_argument("--primary-key", default=None, help="Optional primary key field name.")
    p_check.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_check.set_defaults(func=_cmd_check)

    # race
    p_race = sub.add_parser("race", help="Run parallel open-weight patch race and sandbox verification.")
    p_race.add_argument("--feed", required=True, help="Feed identifier.")
    p_race.add_argument("--parser", required=True, help="Path to parser module with parse_payload().")
    p_race.add_argument("--input", required=True, help="Path to drifted JSON payload.")
    p_race.add_argument("--store-dir", default=".contract-replay", help="Store directory.")
    p_race.add_argument("--http-status", type=int, default=200, help="Observed HTTP status code.")
    p_race.add_argument("--content-type", default="application/json", help="Observed Content-Type header.")
    p_race.add_argument("--primary-key", default=None, help="Optional primary key field name.")
    p_race.add_argument("--write-patch", default=None, help="Destination path for winning parser code.")
    p_race.add_argument("--evidence-out", default=None, help="Destination path for markdown evidence card.")
    p_race.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_race.set_defaults(func=_cmd_race)

    # rollback
    p_rb = sub.add_parser("rollback", help="List, inspect, or replay quarantined payloads.")
    p_rb.add_argument("--store-dir", default=".contract-replay", help="Store directory.")
    p_rb.add_argument("--list", action="store_true", help="List quarantined entries.")
    p_rb.add_argument("--quarantine-id", default=None, help="Specific quarantine ID to inspect or replay.")
    p_rb.add_argument("--replay-parser", default=None, help="Parser path to replay quarantined payload against.")
    p_rb.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_rb.set_defaults(func=_cmd_rollback)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
