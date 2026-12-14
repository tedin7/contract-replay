"""Conservation-Law Differential Oracle (Zero LLM, Fail-Closed).

Verifies four formal conservation invariants over historical golden input/output
pairs plus incoming batch outputs:
  1. Scale-Ratio Conservation (catches x100 cents->euros, x60 sec->min, /1000 shifts)
  2. Column-Permutation Detection (simultaneous opposing shifts across sibling numeric fields)
  3. Referential & Cardinality Conservation (PK uniqueness, join coverage, filter retention -> catches "completed"->"COMPLETED" silent row drops)
  4. Strict Historical Backward Replay (100% byte-identical outputs across all golden snapshots)

Whenever a Scale-Ratio, Column-Permutation, or Referential/Cardinality conservation
law trips on incoming data, the oracle FAILS CLOSED -> QUARANTINE_ISSUE (zero PR).
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field, asdict
from typing import Any, Callable


@dataclass
class GoldenPair:
    snapshot_id: str
    raw_payload: Any
    expected_records: list[dict[str, Any]]


@dataclass
class Violation:
    law: str  # SCALE_RATIO | COLUMN_PERMUTATION | REFERENTIAL_CARDINALITY | BACKWARD_REPLAY | PARSER_EXCEPTION
    field: str
    severity: str  # "QUARANTINE" | "PATCH_FAILED"
    detail: str


@dataclass
class ConservationReport:
    verdict: str  # "PASS_SAFE_TO_PR" | "FAIL_CLOSED_QUARANTINE" | "FAIL_PATCH_REGRESSION"
    golden_passed: int
    golden_total: int
    incoming_record_count: int
    violations: list[Violation] = field(default_factory=list)
    numeric_summary: dict[str, dict[str, float]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _median(vals: list[float]) -> float:
    s = sorted(vals)
    n = len(s)
    if n == 0:
        return 0.0
    mid = n // 2
    if n % 2 == 1:
        return float(s[mid])
    return float((s[mid - 1] + s[mid]) / 2.0)


def _collect_numeric_fields(records: list[dict[str, Any]]) -> dict[str, list[float]]:
    cols: dict[str, list[float]] = {}
    for rec in records:
        if not isinstance(rec, dict):
            continue
        for k, v in rec.items():
            if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v):
                cols.setdefault(k, []).append(float(v))
    return cols


def evaluate_conservation_oracle(
    parser_fn: Callable[[Any], list[dict[str, Any]]],
    golden_pairs: list[GoldenPair],
    incoming_payloads: list[Any],
    *,
    primary_key: str | None = None,
    valid_join_keys: set[str] | None = None,
    join_key_field: str | None = None,
    min_retention_ratio: float = 0.5,
    scale_ratio_bounds: tuple[float, float] = (0.25, 4.0),
    require_backward_replay: bool = True,
) -> ConservationReport:
    """Evaluate a parser function against golden historical pairs and incoming batches."""
    violations: list[Violation] = []
    golden_passed = 0
    golden_total = len(golden_pairs)

    all_golden_records: list[dict[str, Any]] = []
    golden_batch_counts: list[int] = []
    for gp in golden_pairs:
        all_golden_records.extend(gp.expected_records)
        golden_batch_counts.append(len(gp.expected_records))
        if require_backward_replay:
            try:
                actual = parser_fn(gp.raw_payload)
            except Exception as exc:  # noqa: BLE001
                violations.append(
                    Violation(
                        law="BACKWARD_REPLAY",
                        field=gp.snapshot_id,
                        severity="PATCH_FAILED",
                        detail=f"Parser crashed on golden snapshot {gp.snapshot_id}: {type(exc).__name__}: {exc}",
                    )
                )
                continue
            if _canonical_json(actual) == _canonical_json(gp.expected_records):
                golden_passed += 1
            else:
                violations.append(
                    Violation(
                        law="BACKWARD_REPLAY",
                        field=gp.snapshot_id,
                        severity="PATCH_FAILED",
                        detail=f"Output diverged from golden snapshot {gp.snapshot_id} (not byte-identical).",
                    )
                )
        else:
            golden_passed += 1

    incoming_records: list[dict[str, Any]] = []
    incoming_batch_counts: list[int] = []
    for idx, payload in enumerate(incoming_payloads):
        try:
            recs = parser_fn(payload)
        except Exception as exc:  # noqa: BLE001
            violations.append(
                Violation(
                    law="PARSER_EXCEPTION",
                    field=f"incoming[{idx}]",
                    severity="PATCH_FAILED",
                    detail=f"Parser raised {type(exc).__name__}: {exc}",
                )
            )
            return ConservationReport(
                verdict="FAIL_PATCH_REGRESSION",
                golden_passed=golden_passed,
                golden_total=golden_total,
                incoming_record_count=0,
                violations=violations,
            )
        if not isinstance(recs, list):
            violations.append(
                Violation(
                    law="PARSER_EXCEPTION",
                    field=f"incoming[{idx}]",
                    severity="PATCH_FAILED",
                    detail="Parser did not return a list of records.",
                )
            )
            return ConservationReport(
                verdict="FAIL_PATCH_REGRESSION",
                golden_passed=golden_passed,
                golden_total=golden_total,
                incoming_record_count=0,
                violations=violations,
            )
        incoming_records.extend(recs)
        incoming_batch_counts.append(len(recs))

    # Law 3: Cardinality & Referential Conservation
    expected_median_count = _median([float(c) for c in golden_batch_counts]) if golden_batch_counts else 0.0
    incoming_median_count = _median([float(c) for c in incoming_batch_counts]) if incoming_batch_counts else 0.0
    if expected_median_count > 0 and incoming_median_count < expected_median_count * min_retention_ratio:
        violations.append(
            Violation(
                law="REFERENTIAL_CARDINALITY",
                field="record_count",
                severity="QUARANTINE",
                detail=(
                    f"Batch record retention collapsed from golden median {expected_median_count:.1f} "
                    f"to {incoming_median_count:.1f} (< {min_retention_ratio:.0%}; possible silent enum/filter drop)."
                ),
            )
        )

    if primary_key and incoming_records:
        pks = [r.get(primary_key) for r in incoming_records]
        if any(pk is None or pk == "" for pk in pks):
            violations.append(
                Violation(
                    law="REFERENTIAL_CARDINALITY",
                    field=primary_key,
                    severity="QUARANTINE",
                    detail=f"Primary key '{primary_key}' contains null/empty values in incoming batch.",
                )
            )
        elif len(set(pks)) < len(pks):
            dups = len(pks) - len(set(pks))
            violations.append(
                Violation(
                    law="REFERENTIAL_CARDINALITY",
                    field=primary_key,
                    severity="QUARANTINE",
                    detail=f"Primary key '{primary_key}' lost uniqueness ({dups} duplicate/recycled ID collisions).",
                )
            )

    if join_key_field and valid_join_keys is not None and incoming_records:
        keys = [str(r.get(join_key_field)) for r in incoming_records if r.get(join_key_field) is not None]
        matched = sum(1 for k in keys if k in valid_join_keys)
        join_rate = matched / len(incoming_records) if incoming_records else 0.0
        if join_rate < 0.7:
            violations.append(
                Violation(
                    law="REFERENTIAL_CARDINALITY",
                    field=join_key_field,
                    severity="QUARANTINE",
                    detail=(
                        f"Static-to-realtime join coverage on '{join_key_field}' dropped to "
                        f"{join_rate:.1%} (< 70%; possible ID format/prefix mutation)."
                    ),
                )
            )

    # Laws 1 & 2: Scale-Ratio Conservation & Column-Permutation Detection
    golden_nums = _collect_numeric_fields(all_golden_records)
    incoming_nums = _collect_numeric_fields(incoming_records)
    numeric_summary: dict[str, dict[str, float]] = {}

    lo_bound, hi_bound = scale_ratio_bounds
    ratios_by_field: dict[str, float] = {}
    golden_medians: dict[str, float] = {}
    incoming_medians: dict[str, float] = {}

    for col, gvals in golden_nums.items():
        ivals = incoming_nums.get(col)
        if not ivals:
            continue
        gmed = _median(gvals)
        imed = _median(ivals)
        golden_medians[col] = gmed
        incoming_medians[col] = imed
        if abs(gmed) > 1e-9:
            ratio = imed / gmed
        elif abs(imed) > 1e-9:
            ratio = float("inf")
        else:
            ratio = 1.0
        ratios_by_field[col] = ratio
        numeric_summary[col] = {
            "golden_p50": round(gmed, 4),
            "incoming_p50": round(imed, 4),
            "ratio": 999999.0 if ratio == float("inf") else round(ratio, 4),
        }

        # Check sign flip (e.g. negative/positive inversion or epoch/tz shift)
        if gmed > 0 and imed < 0 or gmed < 0 and imed > 0:
            violations.append(
                Violation(
                    law="SCALE_RATIO",
                    field=col,
                    severity="QUARANTINE",
                    detail=f"Sign inversion on '{col}': golden p50={gmed:.3f}, incoming p50={imed:.3f}.",
                )
            )
            continue

        if ratio == float("inf") or ratio > hi_bound or ratio < lo_bound:
            violations.append(
                Violation(
                    law="SCALE_RATIO",
                    field=col,
                    severity="QUARANTINE",
                    detail=(
                        f"Scale-ratio conservation tripped on '{col}': golden p50={gmed:.3f}, "
                        f"incoming p50={imed:.3f} (ratio={ratio:.2f}x outside [{lo_bound}, {hi_bound}])."
                    ),
                )
            )

    # Law 2: Explicit Column-Permutation Detection across sibling numeric fields
    num_cols = sorted(golden_medians.keys())
    for i, c1 in enumerate(num_cols):
        for c2 in num_cols[i + 1 :]:
            g1, g2 = golden_medians[c1], golden_medians[c2]
            i1, i2 = incoming_medians[c1], incoming_medians[c2]
            if abs(g1) < 1e-9 or abs(g2) < 1e-9:
                continue
            # Distinct baseline scales, and incoming c1 matches golden c2 while incoming c2 matches golden c1
            if max(abs(g1 / g2), abs(g2 / g1)) >= 2.0:
                c1_matches_g2 = 0.7 <= (i1 / g2) <= 1.35
                c2_matches_g1 = 0.7 <= (i2 / g1) <= 1.35
                if c1_matches_g2 and c2_matches_g1:
                    violations.append(
                        Violation(
                            law="COLUMN_PERMUTATION",
                            field=f"{c1}<->{c2}",
                            severity="QUARANTINE",
                            detail=(
                                f"Sibling numeric columns appear swapped: '{c1}' shifted {g1:.2f}->{i1:.2f} "
                                f"(matching '{c2}') while '{c2}' shifted {g2:.2f}->{i2:.2f} (matching '{c1}')."
                            ),
                        )
                    )

    if any(v.severity == "QUARANTINE" for v in violations):
        verdict = "FAIL_CLOSED_QUARANTINE"
    elif violations:
        verdict = "FAIL_PATCH_REGRESSION"
    else:
        verdict = "PASS_SAFE_TO_PR"

    return ConservationReport(
        verdict=verdict,
        golden_passed=golden_passed,
        golden_total=golden_total,
        incoming_record_count=len(incoming_records),
        violations=violations,
        numeric_summary=numeric_summary,
    )
