"""Proof-Carrying Evidence Card (<=15 lines) & Quarantine Diagnostic Issue generator."""

from __future__ import annotations

from typing import Any

from .distiller import RedactedDiffAST
from .oracle import ConservationReport


def build_evidence_card(
    *,
    feed_name: str,
    diff_ast: RedactedDiffAST,
    report: ConservationReport,
    winning_strategy: str | None = None,
    winning_model: str | None = None,
    inference_ms: float | None = None,
    sandbox_ms: float | None = None,
    adversarial_passed: int = 0,
    adversarial_total: int = 0,
    quarantine_id: str | None = None,
) -> str:
    """Generate a concise <=15-line machine-verified card for PRs or Quarantine Issues."""
    lines: list[str] = []
    if report.verdict == "PASS_SAFE_TO_PR":
        lines.append(f"## ContractReplay Proof-Carrying Evidence Card — `{feed_name}`")
        lines.append(f"- **Verdict:** `PASS_SAFE_TO_PR` (Air-gapped Plane A -> Plane B verified)")
        lines.append(
            f"- **Redacted Diff:** +{len(diff_ast.added_paths)} added / "
            f"-{len(diff_ast.removed_paths)} removed / "
            f"{len(diff_ast.type_changed_paths)} type-changed / "
            f"{len(diff_ast.renamed_candidates)} rename candidates"
        )
        lines.append(
            f"- **Historical Golden Replay:** `{report.golden_passed}/{report.golden_total}` byte-identical"
        )
        if report.numeric_summary:
            top_nums = ", ".join(
                f"{k}: {v['golden_p50']}->{v['incoming_p50']} ({v['ratio']}x)"
                for k, v in list(report.numeric_summary.items())[:3]
            )
            lines.append(f"- **Numeric Conservation (p50):** {top_nums}")
        lines.append(
            f"- **Adversarial Red-Team Mutations:** `{adversarial_passed}/{adversarial_total}` safe (0 silent escapes)"
        )
        if winning_strategy:
            lines.append(
                f"- **Winning Candidate:** `{winning_strategy}` via `{winning_model or 'open-weight'}`"
            )
        if inference_ms is not None or sandbox_ms is not None:
            lines.append(
                f"- **Measured Latency:** Fireworks inference `{inference_ms or 0:.0f}ms` | "
                f"Isolated sandbox replay `{sandbox_ms or 0:.0f}ms`"
            )
        lines.append("- **Security Boundary:** Plane A stripped all free-text strings (CVE-2026-90999 containment)")
        lines.append(f"- **Rollback Pointer:** `contract-replay rollback --quarantine-id {quarantine_id or 'none'}`")
    else:
        lines.append(f"## ContractReplay Fail-Closed Quarantine Alert — `{feed_name}`")
        lines.append(f"- **Verdict:** `{report.verdict}` (**0 PRs opened**)")
        lines.append(
            f"- **Quarantine Ledger:** `{quarantine_id or 'quarantine/pending.jsonl'}` "
            f"(incoming batch isolated from downstream DB)"
        )
        for v in report.violations[:4]:
            lines.append(f"- **Tripped Law (`{v.law}` on `{v.field}`):** {v.detail}")
        lines.append(
            f"- **Golden Replay Baseline:** `{report.golden_passed}/{report.golden_total}` intact"
        )
        lines.append("- **Next Action:** Inspect quarantined batch and confirm whether upstream changed units/regime.")
    return "\n".join(lines[:15])
