"""Persistent JSONL golden-pair store and quarantine artifact store (stdlib only)."""

from __future__ import annotations

import json
import os
import re
import secrets
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .oracle import GoldenPair

_SAFE_SEGMENT_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _sanitize_name(value: str) -> str:
    cleaned = _SAFE_SEGMENT_RE.sub("_", value.strip()).strip("._-")
    if not cleaned:
        raise ValueError(f"Invalid identifier: {value!r}")
    return cleaned


def _to_jsonable(obj: Any) -> Any:
    if is_dataclass(obj) and not isinstance(obj, type):
        return asdict(obj)
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, dict):
        return {str(k): _to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_to_jsonable(v) for v in obj]
    return obj


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")


def save_golden_pair(
    store_dir: str | os.PathLike[str],
    feed_name: str,
    raw_payload: Any,
    expected_records: list[dict[str, Any]],
) -> Path:
    """Append a golden input/output snapshot line to <store_dir>/snapshots/<feed_name>.jsonl."""
    base = Path(store_dir)
    snapshots_dir = base / "snapshots"
    snapshots_dir.mkdir(parents=True, exist_ok=True)

    safe_feed = _sanitize_name(feed_name)
    target = snapshots_dir / f"{safe_feed}.jsonl"
    snapshot_id = f"{safe_feed}-{_utc_stamp()}-{secrets.token_hex(3)}"

    entry = {
        "snapshot_id": snapshot_id,
        "feed_name": feed_name,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "raw_payload": _to_jsonable(raw_payload),
        "expected_records": _to_jsonable(expected_records),
    }
    line = json.dumps(entry, separators=(",", ":"), ensure_ascii=False) + "\n"
    with target.open("a", encoding="utf-8") as fh:
        fh.write(line)
    return target


def load_golden_pairs(
    store_dir: str | os.PathLike[str],
    feed_name: str,
    max_pairs: int = 200,
) -> list[GoldenPair]:
    """Load up to `max_pairs` most recent GoldenPair items for `feed_name`."""
    if max_pairs <= 0:
        return []

    safe_feed = _sanitize_name(feed_name)
    target = Path(store_dir) / "snapshots" / f"{safe_feed}.jsonl"
    if not target.exists():
        return []

    pairs: list[GoldenPair] = []
    with target.open("r", encoding="utf-8") as fh:
        for idx, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line:
                continue
            data = json.loads(line)
            snapshot_id = str(data.get("snapshot_id") or f"{safe_feed}-{idx}")
            pairs.append(
                GoldenPair(
                    snapshot_id=snapshot_id,
                    raw_payload=data.get("raw_payload"),
                    expected_records=list(data.get("expected_records") or []),
                )
            )

    if len(pairs) > max_pairs:
        return pairs[-max_pairs:]
    return pairs


def save_quarantine_entry(
    store_dir: str | os.PathLike[str],
    feed_name: str,
    raw_payload: Any,
    verdict: str,
    violations: list[Any],
    evidence_card: Any,
) -> str:
    """Persist a quarantine bundle to <store_dir>/quarantine/<quarantine_id>.json."""
    base = Path(store_dir)
    quarantine_dir = base / "quarantine"
    quarantine_dir.mkdir(parents=True, exist_ok=True)

    safe_feed = _sanitize_name(feed_name)
    stamp = _utc_stamp()
    quarantine_id = f"q-{safe_feed}-{stamp}-{secrets.token_hex(3)}"
    created_at = datetime.now(timezone.utc).isoformat()

    payload = {
        "quarantine_id": quarantine_id,
        "feed_name": feed_name,
        "created_at": created_at,
        "verdict": verdict,
        "violations": _to_jsonable(violations),
        "evidence_card": _to_jsonable(evidence_card),
        "raw_payload": _to_jsonable(raw_payload),
    }

    target = quarantine_dir / f"{quarantine_id}.json"
    tmp_target = quarantine_dir / f".{quarantine_id}.{os.getpid()}.tmp"
    with tmp_target.open("w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.replace(tmp_target, target)
    return quarantine_id


def list_quarantine_entries(
    store_dir: str | os.PathLike[str],
    feed_name: str | None = None,
) -> list[dict[str, Any]]:
    """Return metadata dicts for quarantined entries, sorted newest first."""
    quarantine_dir = Path(store_dir) / "quarantine"
    if not quarantine_dir.exists():
        return []

    safe_filter = _sanitize_name(feed_name) if feed_name is not None else None
    results: list[tuple[str, float, dict[str, Any]]] = []

    for path in quarantine_dir.glob("q-*.json"):
        try:
            with path.open("r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, json.JSONDecodeError):
            continue

        entry_feed = data.get("feed_name")
        if feed_name is not None:
            if entry_feed != feed_name and (
                not isinstance(entry_feed, str) or _sanitize_name(entry_feed) != safe_filter
            ):
                continue

        qid = str(data.get("quarantine_id") or path.stem)
        created_at = str(data.get("created_at") or "")
        violations = data.get("violations") or []
        try:
            mtime = path.stat().st_mtime
        except OSError:
            mtime = 0.0

        meta = {
            "quarantine_id": qid,
            "feed_name": entry_feed,
            "created_at": created_at,
            "verdict": data.get("verdict"),
            "violation_count": len(violations) if isinstance(violations, list) else 0,
            "path": str(path),
        }
        results.append((created_at, mtime, meta))

    results.sort(key=lambda item: (item[0], item[1], item[2]["quarantine_id"]), reverse=True)
    return [item[2] for item in results]


def load_quarantine_entry(
    store_dir: str | os.PathLike[str],
    quarantine_id: str,
) -> dict[str, Any]:
    """Load a full quarantine entry JSON dict by its `quarantine_id`."""
    safe_id = _sanitize_name(quarantine_id)
    target = Path(store_dir) / "quarantine" / f"{safe_id}.json"
    if not target.exists():
        raise FileNotFoundError(f"Quarantine entry not found: {quarantine_id}")
    with target.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Invalid quarantine payload in {target}")
    return data
