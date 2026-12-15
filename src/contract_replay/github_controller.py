"""Allowlisted GitHub PR and quarantine issue payload controller."""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
from pathlib import Path, PurePosixPath
from typing import Sequence

BLOCKED_BASENAME_PATTERNS: tuple[str, ...] = (
    "pyproject.toml",
    "requirements*.txt",
    "package*.json",
    "poetry.lock",
    "Cargo.toml",
    "Dockerfile",
    "setup.py",
)

BLOCKED_PATH_PATTERNS: tuple[str, ...] = (
    ".github/*",
    ".github/**",
)


def _normalize_rel_posix(raw_path: str) -> str | None:
    """Validate and normalize a relative POSIX path, rejecting traversal or absolutes."""
    if not raw_path or "\x00" in raw_path or "\\" in raw_path:
        return None
    if raw_path.startswith("/"):
        return None

    pure = PurePosixPath(raw_path)
    if pure.is_absolute():
        return None

    parts = pure.parts
    if not parts or any(part in ("..", ".") for part in parts):
        return None

    return "/".join(parts)


def validate_allowlisted_path(parser_path: str, allowlist: list[str]) -> bool:
    """Return True iff parser_path is a safe relative path matching allowlist and not blocked."""
    normalized = _normalize_rel_posix(parser_path)
    if normalized is None or not allowlist:
        return False

    pure = PurePosixPath(normalized)
    basename = pure.name

    for pattern in BLOCKED_BASENAME_PATTERNS:
        if fnmatch.fnmatch(basename, pattern):
            return False

    if pure.parts[0] == ".github":
        return False

    for pattern in BLOCKED_PATH_PATTERNS:
        if fnmatch.fnmatch(normalized, pattern):
            return False

    for pattern in allowlist:
        norm_pattern = pattern.strip()
        if not norm_pattern:
            continue
        if fnmatch.fnmatch(normalized, norm_pattern):
            return True

    return False


def _truncate_evidence_lines(evidence_card: str, max_lines: int = 15) -> str:
    """Truncate evidence_card to at most max_lines lines."""
    lines = evidence_card.splitlines()
    if len(lines) <= max_lines:
        return "\n".join(lines)
    return "\n".join(lines[:max_lines])


def _slugify_feed(feed_name: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", feed_name.strip()).strip("-").lower()
    return slug or "feed"


def build_pr_payload(
    feed_name: str,
    parser_path: str,
    candidate_code: str,
    evidence_card: str,
    branch_prefix: str = "contract-replay/fix",
) -> dict:
    """Build a structured PR payload with a <=15-line evidence body."""
    prefix = branch_prefix.rstrip("/")
    branch = f"{prefix}/{_slugify_feed(feed_name)}"
    title = f"fix({feed_name}): update parser {parser_path}"
    body = _truncate_evidence_lines(evidence_card, max_lines=15)
    return {
        "branch": branch,
        "title": title,
        "body": body,
        "files": [
            {
                "path": parser_path,
                "content": candidate_code,
            }
        ],
    }


def build_quarantine_issue_payload(
    feed_name: str,
    quarantine_id: str,
    evidence_card: str,
) -> dict:
    """Build a GitHub issue payload for a quarantined feed failure."""
    title = f"[contract-replay] Quarantine {feed_name} ({quarantine_id})"
    body = evidence_card.strip()
    return {
        "title": title,
        "body": body,
        "labels": ["contract-replay", "quarantine"],
    }


def _parse_allowlist(raw_values: list[str] | None) -> list[str]:
    if not raw_values:
        return []
    patterns: list[str] = []
    for entry in raw_values:
        for item in entry.split(","):
            stripped = item.strip()
            if stripped:
                patterns.append(stripped)
    return patterns


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="contract-replay-gh-ctrl",
        description="Generate allowlisted GitHub PR or quarantine issue payloads.",
    )
    parser.add_argument(
        "--mode",
        choices=("pr", "quarantine-issue"),
        required=True,
        help="Payload mode: 'pr' or 'quarantine-issue'.",
    )
    parser.add_argument("--feed", required=True, help="Feed identifier.")
    parser.add_argument("--parser", help="Target parser file path (required for pr mode).")
    parser.add_argument(
        "--allowlist",
        action="append",
        default=[],
        help="Comma-separated or repeatable fnmatch allowlist patterns.",
    )
    parser.add_argument("--evidence", required=True, help="Path to evidence markdown file.")
    parser.add_argument("--patch-file", help="Path to candidate parser Python file.")
    parser.add_argument("--quarantine-id", help="Quarantine identifier (required for quarantine-issue mode).")
    parser.add_argument(
        "--branch-prefix",
        default="contract-replay/fix",
        help="Branch prefix for PR mode (default: contract-replay/fix).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print JSON payload to stdout and exit 0 without remote mutations.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    evidence_text = Path(args.evidence).read_text(encoding="utf-8")

    if args.mode == "pr":
        if not args.parser:
            parser.error("--parser is required when --mode pr")
        allowlist = _parse_allowlist(args.allowlist)
        if not validate_allowlisted_path(args.parser, allowlist):
            print(
                f"Refused non-allowlisted or unsafe parser path: {args.parser}",
                file=sys.stderr,
            )
            return 2
        if not args.patch_file:
            parser.error("--patch-file is required when --mode pr")
        candidate_code = Path(args.patch_file).read_text(encoding="utf-8")
        payload = build_pr_payload(
            feed_name=args.feed,
            parser_path=args.parser,
            candidate_code=candidate_code,
            evidence_card=evidence_text,
            branch_prefix=args.branch_prefix,
        )
    else:
        if not args.quarantine_id:
            parser.error("--quarantine-id is required when --mode quarantine-issue")
        payload = build_quarantine_issue_payload(
            feed_name=args.feed,
            quarantine_id=args.quarantine_id,
            evidence_card=evidence_text,
        )

    if args.dry_run:
        print(json.dumps(payload, indent=2))
        return 0

    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
