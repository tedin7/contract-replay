"""Unit tests for contract_replay.github_controller."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from contract_replay.github_controller import (
    build_pr_payload,
    build_quarantine_issue_payload,
    main,
    validate_allowlisted_path,
)


class TestValidateAllowlistedPath:
    def test_allows_matching_parser_path(self) -> None:
        assert validate_allowlisted_path("parsers/sbb_rail.py", ["parsers/*.py"]) is True

    @pytest.mark.parametrize(
        "blocked_path",
        [
            "pyproject.toml",
            "requirements.txt",
            "requirements-dev.txt",
            "package.json",
            "package-lock.json",
            "poetry.lock",
            "Cargo.toml",
            ".github/workflows/ci.yml",
            "Dockerfile",
            "setup.py",
        ],
    )
    def test_blocks_manifests_and_ci_even_with_wildcard_allowlist(self, blocked_path: str) -> None:
        assert validate_allowlisted_path(blocked_path, ["*", "**/*", "*.toml", "*.yml", "*.py"]) is False

    @pytest.mark.parametrize(
        "traversal_path",
        [
            "../escape.py",
            "parsers/../../escape.py",
            "/etc/passwd",
            "/parsers/sbb_rail.py",
            "parsers\\sbb_rail.py",
            "",
        ],
    )
    def test_blocks_path_traversal_and_absolute_paths(self, traversal_path: str) -> None:
        assert validate_allowlisted_path(traversal_path, ["*", "parsers/*.py"]) is False

    def test_rejects_path_outside_allowlist(self) -> None:
        assert validate_allowlisted_path("src/other.py", ["parsers/*.py"]) is False
        assert validate_allowlisted_path("parsers/sbb_rail.py", []) is False


class TestPayloadBuilders:
    def test_build_pr_payload_truncates_evidence_to_15_lines(self) -> None:
        long_evidence = "\n".join(f"Line {idx}: diagnostic detail" for idx in range(1, 26))
        payload = build_pr_payload(
            feed_name="sbb_gtfs_rt",
            parser_path="parsers/sbb_rail.py",
            candidate_code="def parse(raw):\n    return raw\n",
            evidence_card=long_evidence,
        )
        assert payload["branch"] == "contract-replay/fix/sbb_gtfs_rt"
        assert "sbb_gtfs_rt" in payload["title"]
        assert "parsers/sbb_rail.py" in payload["title"]
        assert len(payload["body"].splitlines()) <= 15
        assert payload["body"].splitlines()[0] == "Line 1: diagnostic detail"
        assert payload["body"].splitlines()[-1] == "Line 15: diagnostic detail"
        assert payload["files"] == [
            {
                "path": "parsers/sbb_rail.py",
                "content": "def parse(raw):\n    return raw\n",
            }
        ]

    def test_build_quarantine_issue_payload(self) -> None:
        payload = build_quarantine_issue_payload(
            feed_name="trenitalia_viaggiatreno",
            quarantine_id="Q-2026-042",
            evidence_card="## Drift Detected\nUnexpected schema field `ritardoNuovo`.",
        )
        assert "trenitalia_viaggiatreno" in payload["title"]
        assert "Q-2026-042" in payload["title"]
        assert "Unexpected schema field" in payload["body"]
        assert payload["labels"] == ["contract-replay", "quarantine"]


class TestCliDryRun:
    def test_cli_pr_dry_run_success(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        evidence = tmp_path / "evidence.md"
        evidence.write_text("\n".join(f"Row {i}" for i in range(20)), encoding="utf-8")
        patch = tmp_path / "candidate.py"
        patch.write_text("def parse(msg):\n    return {}\n", encoding="utf-8")

        rc = main(
            [
                "--mode",
                "pr",
                "--feed",
                "sbb_rail",
                "--parser",
                "parsers/sbb_rail.py",
                "--allowlist",
                "parsers/*.py,adapters/*.py",
                "--evidence",
                str(evidence),
                "--patch-file",
                str(patch),
                "--dry-run",
            ]
        )
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["branch"] == "contract-replay/fix/sbb_rail"
        assert len(out["body"].splitlines()) == 15
        assert out["files"][0]["path"] == "parsers/sbb_rail.py"

    def test_cli_pr_rejects_disallowed_path_with_exit_2(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        evidence = tmp_path / "evidence.md"
        evidence.write_text("Drift evidence", encoding="utf-8")
        patch = tmp_path / "candidate.py"
        patch.write_text("print('hi')\n", encoding="utf-8")

        rc = main(
            [
                "--mode",
                "pr",
                "--feed",
                "sbb_rail",
                "--parser",
                "../escape.py",
                "--allowlist",
                "parsers/*.py",
                "--evidence",
                str(evidence),
                "--patch-file",
                str(patch),
                "--dry-run",
            ]
        )
        assert rc == 2
        assert capsys.readouterr().out == ""

    def test_cli_quarantine_issue_dry_run_success(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        evidence = tmp_path / "evidence.md"
        evidence.write_text("Quarantine evidence summary", encoding="utf-8")

        rc = main(
            [
                "--mode",
                "quarantine-issue",
                "--feed",
                "sbb_rail",
                "--evidence",
                str(evidence),
                "--quarantine-id",
                "Q-99",
                "--dry-run",
            ]
        )
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["labels"] == ["contract-replay", "quarantine"]
        assert "Q-99" in out["title"]
