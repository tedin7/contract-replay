"""End-to-end tests for ContractReplay CLI and JSONL/quarantine store."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import contract_replay.racer as racer_mod
from contract_replay.cli import main
from contract_replay.store import list_quarantine_entries, load_golden_pairs


BASELINE_PARSER = '''
def parse_payload(payload):
    if not isinstance(payload, dict):
        return []
    items = payload.get("trips")
    if not isinstance(items, list):
        return []
    out = []
    for row in items:
        if not isinstance(row, dict):
            continue
        if "trip_id" not in row or "duration_sec" not in row:
            continue
        out.append({
            "trip_id": str(row["trip_id"]),
            "duration_sec": float(row["duration_sec"]),
        })
    return out
'''.lstrip()


FIXED_DRIFT_PARSER = '''
def parse_payload(payload):
    if not isinstance(payload, dict):
        return []
    items = payload.get("trips")
    if not isinstance(items, list):
        items = payload.get("journeys")
    if not isinstance(items, list):
        return []
    out = []
    for row in items:
        if not isinstance(row, dict):
            continue
        tid = row.get("trip_id") if "trip_id" in row else row.get("journey_id")
        dur = row.get("duration_sec") if "duration_sec" in row else row.get("elapsed_sec")
        if tid is None or dur is None:
            continue
        if isinstance(dur, bool) or not isinstance(dur, (int, float)):
            continue
        out.append({
            "trip_id": str(tid),
            "duration_sec": float(dur),
        })
    return out
'''.lstrip()


def _write_json(path: Path, data: object) -> Path:
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def _seed_feed(tmp_path: Path) -> tuple[Path, Path]:
    store_dir = tmp_path / ".contract-replay"
    parser_path = tmp_path / "parser.py"
    parser_path.write_text(BASELINE_PARSER, encoding="utf-8")

    golden_payload = {
        "trips": [
            {"trip_id": "T-101", "duration_sec": 300},
            {"trip_id": "T-102", "duration_sec": 420},
            {"trip_id": "T-103", "duration_sec": 360},
        ]
    }
    golden_file = _write_json(tmp_path / "golden.json", golden_payload)
    rc = main(
        [
            "snapshot",
            "--feed",
            "metro_trips",
            "--parser",
            str(parser_path),
            "--input",
            str(golden_file),
            "--store-dir",
            str(store_dir),
        ]
    )
    assert rc == 0
    return store_dir, parser_path


def test_snapshot_persists_golden_pair(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    store_dir, _ = _seed_feed(tmp_path)
    out = capsys.readouterr().out.strip()
    summary = json.loads(out)
    assert summary["feed"] == "metro_trips"
    assert summary["record_count"] == 3

    pairs = load_golden_pairs(store_dir, "metro_trips")
    assert len(pairs) == 1
    assert len(pairs[0].expected_records) == 3
    assert pairs[0].expected_records[0] == {"trip_id": "T-101", "duration_sec": 300.0}


def test_check_pass_429_suppress_and_unit_scale_quarantine(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    store_dir, parser_path = _seed_feed(tmp_path)
    capsys.readouterr()

    # 1. Healthy incoming payload -> exit 0
    healthy_file = _write_json(
        tmp_path / "healthy.json",
        {
            "trips": [
                {"trip_id": "T-201", "duration_sec": 310},
                {"trip_id": "T-202", "duration_sec": 390},
            ]
        },
    )
    rc_ok = main(
        [
            "check",
            "--feed",
            "metro_trips",
            "--parser",
            str(parser_path),
            "--input",
            str(healthy_file),
            "--store-dir",
            str(store_dir),
            "--primary-key",
            "trip_id",
            "--json",
        ]
    )
    assert rc_ok == 0
    ok_json = json.loads(capsys.readouterr().out)
    assert ok_json["verdict"] == "PASS_SAFE_TO_PR"

    # 2. HTTP 429 rate-limit noise -> exit 3 (Pre-Gate suppression)
    noise_file = _write_json(tmp_path / "rate_limit.json", {"error": "too many requests"})
    rc_noise = main(
        [
            "check",
            "--feed",
            "metro_trips",
            "--parser",
            str(parser_path),
            "--input",
            str(noise_file),
            "--store-dir",
            str(store_dir),
            "--http-status",
            "429",
            "--json",
        ]
    )
    assert rc_noise == 3
    noise_json = json.loads(capsys.readouterr().out)
    assert "429" in noise_json["reason_code"]

    # 3. Silent x60 unit-scale corruption (minutes sent in duration_sec) -> exit 2 + quarantine
    corrupt_file = _write_json(
        tmp_path / "corrupt_x60.json",
        {
            "trips": [
                {"trip_id": "T-301", "duration_sec": 5},
                {"trip_id": "T-302", "duration_sec": 7},
                {"trip_id": "T-303", "duration_sec": 6},
            ]
        },
    )
    rc_quarantine = main(
        [
            "check",
            "--feed",
            "metro_trips",
            "--parser",
            str(parser_path),
            "--input",
            str(corrupt_file),
            "--store-dir",
            str(store_dir),
            "--primary-key",
            "trip_id",
            "--json",
        ]
    )
    assert rc_quarantine == 2
    q_json = json.loads(capsys.readouterr().out)
    assert q_json["verdict"] == "FAIL_CLOSED_QUARANTINE"
    assert q_json["quarantine_id"].startswith("q-metro_trips-")
    card_lines = q_json["evidence_card"].splitlines()
    assert len(card_lines) <= 15
    assert "SCALE_RATIO" in q_json["evidence_card"]


def test_rollback_list_inspect_and_replay_recovery(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    store_dir, parser_path = _seed_feed(tmp_path)
    capsys.readouterr()

    # Trigger quarantine via silent x60 unit shift (seconds -> minutes)
    corrupt_file = _write_json(
        tmp_path / "corrupt_minutes.json",
        {
            "trips": [
                {"trip_id": "T-401", "duration_sec": 5},
                {"trip_id": "T-402", "duration_sec": 7},
                {"trip_id": "T-403", "duration_sec": 6},
            ]
        },
    )
    rc_q = main(
        [
            "check",
            "--feed",
            "metro_trips",
            "--parser",
            str(parser_path),
            "--input",
            str(corrupt_file),
            "--store-dir",
            str(store_dir),
        ]
    )
    assert rc_q == 2
    capsys.readouterr()

    # 1. List quarantined entries
    rc_list = main(
        [
            "rollback",
            "--store-dir",
            str(store_dir),
            "--list",
            "--json",
        ]
    )
    assert rc_list == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["count"] == 1
    qid = listed["entries"][0]["quarantine_id"]

    # 2. Inspect specific quarantine entry
    rc_inspect = main(
        [
            "rollback",
            "--store-dir",
            str(store_dir),
            "--quarantine-id",
            qid,
            "--json",
        ]
    )
    assert rc_inspect == 0
    inspected = json.loads(capsys.readouterr().out)
    assert inspected["quarantine_id"] == qid
    assert inspected["feed_name"] == "metro_trips"

    # 3. Replay with old unpatched parser -> still fails (exit 2)
    rc_replay_fail = main(
        [
            "rollback",
            "--store-dir",
            str(store_dir),
            "--quarantine-id",
            qid,
            "--replay-parser",
            str(parser_path),
            "--json",
        ]
    )
    assert rc_replay_fail == 2
    capsys.readouterr()

    # 4. Replay with unit-aware recovery parser (handles both golden seconds and minute-regime inputs) -> exit 0
    recovery_parser = tmp_path / "recovery_parser.py"
    recovery_parser.write_text(
        '''
def parse_payload(payload):
    if not isinstance(payload, dict):
        return []
    items = payload.get("trips")
    if not isinstance(items, list):
        return []
    out = []
    for row in items:
        if not isinstance(row, dict) or "trip_id" not in row or "duration_sec" not in row:
            continue
        dur = float(row["duration_sec"])
        # Convert confirmed minute-regime values (< 60) back to canonical seconds
        if dur < 60:
            dur = dur * 60.0
        out.append({"trip_id": str(row["trip_id"]), "duration_sec": dur})
    return out
'''.lstrip(),
        encoding="utf-8",
    )
    rc_replay_ok = main(
        [
            "rollback",
            "--store-dir",
            str(store_dir),
            "--quarantine-id",
            qid,
            "--replay-parser",
            str(recovery_parser),
            "--json",
        ]
    )
    assert rc_replay_ok == 0
    replay_json = json.loads(capsys.readouterr().out)
    assert replay_json["verdict"] == "PASS_SAFE_TO_PR"


def test_race_with_mocked_nexus_and_real_sandbox(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    store_dir, parser_path = _seed_feed(tmp_path)
    capsys.readouterr()

    drifted_file = _write_json(
        tmp_path / "drifted.json",
        {
            "journeys": [
                {"journey_id": "T-501", "elapsed_sec": 305},
                {"journey_id": "T-502", "elapsed_sec": 415},
                {"journey_id": "T-503", "elapsed_sec": 355},
            ]
        },
    )
    patch_out = tmp_path / "patched_parser.py"
    evidence_out = tmp_path / "evidence.md"

    monkeypatch.setenv("FIREWORKS_API_KEY", "fw_test_dummy_key")

    def fake_nexus_chat(
        *,
        api_key: str,
        base_url: str,
        model: str,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.1,
        max_tokens: int = 4096,
        timeout_sec: float = 60.0,
    ) -> tuple[str, str, float]:
        if "red-teamer" in system_prompt.lower():
            adv = [
                {"journeys": []},
                {"journeys": None},
                {"journeys": [{"journey_id": None, "elapsed_sec": "bad"}]},
            ]
            return json.dumps(adv), "accounts/fireworks/models/qwen2p5-coder-32b-instruct", 45.0
        return (
            f"```python\n{FIXED_DRIFT_PARSER}```",
            "accounts/fireworks/models/deepseek-v3",
            120.0,
        )

    monkeypatch.setattr(racer_mod, "_call_nexus_chat", fake_nexus_chat)

    rc = main(
        [
            "race",
            "--feed",
            "metro_trips",
            "--parser",
            str(parser_path),
            "--input",
            str(drifted_file),
            "--store-dir",
            str(store_dir),
            "--primary-key",
            "trip_id",
            "--write-patch",
            str(patch_out),
            "--evidence-out",
            str(evidence_out),
        ]
    )
    assert rc == 0

    stdout_card = capsys.readouterr().out.strip()
    assert "PASS_SAFE_TO_PR" in stdout_card
    assert len(stdout_card.splitlines()) <= 15

    assert patch_out.is_file()
    written_code = patch_out.read_text(encoding="utf-8")
    assert "def parse_payload" in written_code
    assert "journeys" in written_code

    assert evidence_out.is_file()
    saved_card = evidence_out.read_text(encoding="utf-8").strip()
    assert len(saved_card.splitlines()) <= 15
    assert "PASS_SAFE_TO_PR" in saved_card
    assert list_quarantine_entries(store_dir) == []
