"""Plane B — Speculative Parallel Open-Weight Patch Racing + Independent Red-Teamer.

Calls Fireworks Nexus OpenAI-compatible API (`https://api.fireworks.ai/inference/v1`)
with Open-Weight Only routing (`model="auto"` or explicit open-weight models) in
parallel across 3 structurally distinct patch strategies + 1 independent adversarial
mutation red-teamer that NEVER sees the generator reasoning.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from typing import Any

from .distiller import RedactedDiffAST
from .oracle import GoldenPair
from .sandbox import SandboxResult, run_candidate_in_sandbox


DEFAULT_NEXUS_BASE_URL = "https://api.fireworks.ai/inference/v1"
DEFAULT_STRATEGIES = [
    (
        "alias_fallback",
        "Write the smallest backward-compatible alias/key-fallback adapter in parse_payload(payload) "
        "so BOTH historical golden payloads and the new structural signature parse cleanly.",
    ),
    (
        "version_branched",
        "Write an explicit schema-version-branched adapter inside parse_payload(payload) that detects "
        "old vs new payload shape cleanly and maps both to the exact historical output dict schema.",
    ),
    (
        "defensive_deadletter",
        "Write a strict defensive parser inside parse_payload(payload) that handles partial GraphQL "
        "errors, nullable/widened types, or nested wrappers safely while skipping malformed sub-items "
        "without crashing and preserving 100% identical output on all historical payloads.",
    ),
]


@dataclass
class CandidateAttempt:
    strategy: str
    model: str
    inference_ms: float
    code: str | None
    sandbox: SandboxResult | None
    error: str | None = None


@dataclass
class RaceOutcome:
    winner: CandidateAttempt | None
    attempts: list[CandidateAttempt] = field(default_factory=list)
    redteam_model: str = ""
    redteam_inference_ms: float = 0.0
    adversarial_payloads_generated: int = 0
    total_wall_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _extract_python_code(text: str) -> str:
    m = re.search(r"```(?:python)?\s*\n(.*?)```", text, re.DOTALL | re.IGNORECASE)
    if m:
        return m.group(1).strip()
    return text.strip()


def _extract_json_array(text: str) -> list[Any]:
    m = re.search(r"```(?:json)?\s*\n(.*?)```", text, re.DOTALL | re.IGNORECASE)
    raw = m.group(1).strip() if m else text.strip()
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else []
    except json.JSONDecodeError:
        start = raw.find("[")
        end = raw.rfind("]")
        if start != -1 and end > start:
            try:
                parsed = json.loads(raw[start : end + 1])
                return parsed if isinstance(parsed, list) else []
            except json.JSONDecodeError:
                return []
    return []


def _call_nexus_chat(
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
    """Call Fireworks Nexus OpenAI-compatible chat completions endpoint."""
    t0 = time.perf_counter()
    url = f"{base_url.rstrip('/')}/chat/completions"
    body = json.dumps(
        {
            "model": model,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    actual_model = str(data.get("model") or model)
    msg = data["choices"][0]["message"]
    content = msg.get("content") or msg.get("reasoning_content") or ""
    return content, actual_model, elapsed_ms


def _generate_deterministic_mutations(safe_fixture: Any) -> list[Any]:
    """Always include baseline deterministic edge mutations alongside LLM red-team payloads."""
    muts: list[Any] = [
        {},
        [],
        {"items": [], "data": [], "records": []},
        {"data": None, "errors": [{"message": "partial_upstream_error"}]},
    ]
    if isinstance(safe_fixture, dict):
        # Drop each top-level key one at a time
        for k in list(safe_fixture.keys())[:4]:
            clone = dict(safe_fixture)
            clone[k] = None
            muts.append(clone)
    return muts


def run_parallel_patch_race(
    *,
    original_code: str,
    diff_ast: RedactedDiffAST,
    golden_pairs: list[GoldenPair],
    incoming_payloads: list[Any],
    primary_key: str | None = None,
    valid_join_keys: set[str] | None = None,
    join_key_field: str | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
    models: list[str] | None = None,
    redteam_model: str | None = None,
) -> RaceOutcome:
    """Dispatch 3 parallel patch strategies + 1 independent red-team agent on Fireworks Nexus."""
    t_wall0 = time.perf_counter()
    key = api_key or os.environ.get("FIREWORKS_API_KEY", "").strip()
    if not key:
        raise RuntimeError(
            "Missing FIREWORKS_API_KEY (run `nexus login` or export FIREWORKS_API_KEY='fw_...')."
        )
    endpoint = base_url or os.environ.get("FIREWORKS_BASE_URL", DEFAULT_NEXUS_BASE_URL)
    race_models = models or ["auto", "auto", "auto"]
    rt_model = redteam_model or "auto"

    # Security invariant: Plane B prompt receives ONLY RedactedDiffAST + synthetic safe fixture
    # (ZERO raw third-party strings!) and expected output schema from golden records.
    sample_expected = golden_pairs[0].expected_records[:2] if golden_pairs else []
    diff_summary = {
        "added_paths": diff_ast.added_paths,
        "removed_paths": diff_ast.removed_paths,
        "type_changed_paths": diff_ast.type_changed_paths,
        "renamed_candidates": diff_ast.renamed_candidates,
        "enum_shifts": diff_ast.enum_shifts,
        "graphql_partial_errors_present": diff_ast.graphql_partial_errors_present,
        "synthetic_safe_fixture": diff_ast.synthetic_safe_fixture,
    }

    patch_sys = (
        "You are a pure Python data-contract patch engineer running inside an air-gapped sandbox. "
        "Return ONLY valid Python code inside one ```python ... ``` block defining parse_payload(payload). "
        "Use ONLY Python standard library safe modules (math, re, datetime, decimal, collections, typing, itertools). "
        "NEVER import os, sys, subprocess, socket, urllib, requests, pathlib, or call eval/exec/open. "
        "Defensive boundary contract: parse_payload(payload) MUST NEVER raise an exception on non-dict, None, "
        "empty, or malformed payloads (such as None, [], {}, missing keys, None containers, GraphQL partial "
        "errors, or non-dict list elements). On invalid or empty input return [] and skip malformed items "
        "cleanly while preserving 100% byte-identical output on all valid historical and new payloads."
    )

    redteam_sys = (
        "You are an independent adversarial QA red-teamer. You NEVER see patch generator code or reasoning. "
        "Given a redacted JSON schema diff and safe fixture, output ONLY a JSON array of 12 boundary/edge "
        "JSON payloads (null fields, empty arrays, missing optional keys, GraphQL partial errors, extreme ints) "
        "that valid defensive parsers must handle without crashing."
    )
    redteam_user = (
        "Generate 12 adversarial boundary JSON payloads as a JSON array for this redacted feed signature:\n"
        + json.dumps(diff_summary, indent=2)
    )

    def _run_patch_gen(idx: int, strategy_name: str, strategy_hint: str) -> tuple[str, str, float, str | None, str | None]:
        model = race_models[idx % len(race_models)]
        user_prompt = (
            f"Strategy: {strategy_hint}\n\n"
            f"Existing parser (`parse_payload`):\n```python\n{original_code}\n```\n\n"
            f"Redacted Plane-A Structural Diff AST (all untrusted strings stripped):\n"
            f"```json\n{json.dumps(diff_summary, indent=2)}\n```\n\n"
            f"Expected output record format (must remain 100% byte-identical on historical payloads):\n"
            f"```json\n{json.dumps(sample_expected, indent=2)}\n```\n\n"
            "Defensive boundary requirements: `parse_payload(payload)` MUST NEVER raise an exception on "
            "non-dict, `None`, empty, or malformed payloads (`None`, `[]`, `{}`, missing keys, `None` containers, "
            "GraphQL partial errors, non-dict list elements). Return `[]` on invalid/empty input and skip "
            "malformed items cleanly while preserving 100% byte-identical output on all valid historical and new payloads.\n\n"
            "Output the complete updated Python module with `def parse_payload(payload):`."
        )
        try:
            content, actual_model, inf_ms = _call_nexus_chat(
                api_key=key,
                base_url=endpoint,
                model=model,
                system_prompt=patch_sys,
                user_prompt=user_prompt,
                temperature=0.1 + idx * 0.1,
            )
            return strategy_name, actual_model, inf_ms, _extract_python_code(content), None
        except Exception as exc:  # noqa: BLE001
            return strategy_name, model, 0.0, None, f"{type(exc).__name__}: {exc}"

    def _run_redteam() -> tuple[list[Any], str, float]:
        try:
            content, actual_model, inf_ms = _call_nexus_chat(
                api_key=key,
                base_url=endpoint,
                model=rt_model,
                system_prompt=redteam_sys,
                user_prompt=redteam_user,
                temperature=0.3,
                max_tokens=2400,
            )
            return _extract_json_array(content)[:16], actual_model, inf_ms
        except Exception:  # noqa: BLE001
            return [], rt_model, 0.0

    raw_candidates: list[tuple[str, str, float, str | None, str | None]] = []
    llm_adv_payloads: list[Any] = []
    actual_rt_model = rt_model
    rt_ms = 0.0

    with ThreadPoolExecutor(max_workers=4) as pool:
        patch_futs = [
            pool.submit(_run_patch_gen, idx, name, hint)
            for idx, (name, hint) in enumerate(DEFAULT_STRATEGIES)
        ]
        rt_fut = pool.submit(_run_redteam)
        for fut in as_completed(patch_futs):
            raw_candidates.append(fut.result())
        llm_adv_payloads, actual_rt_model, rt_ms = rt_fut.result()

    all_adv = _generate_deterministic_mutations(diff_ast.synthetic_safe_fixture) + llm_adv_payloads

    attempts: list[CandidateAttempt] = []
    for strategy_name, actual_model, inf_ms, code, err in raw_candidates:
        if err or not code:
            attempts.append(
                CandidateAttempt(
                    strategy=strategy_name,
                    model=actual_model,
                    inference_ms=inf_ms,
                    code=code,
                    sandbox=None,
                    error=err or "Empty candidate code",
                )
            )
            continue
        sb = run_candidate_in_sandbox(
            candidate_code=code,
            original_code=original_code,
            golden_pairs=golden_pairs,
            incoming_payloads=incoming_payloads,
            adversarial_payloads=all_adv,
            primary_key=primary_key,
            valid_join_keys=valid_join_keys,
            join_key_field=join_key_field,
        )
        attempts.append(
            CandidateAttempt(
                strategy=strategy_name,
                model=actual_model,
                inference_ms=inf_ms,
                code=code,
                sandbox=sb,
                error=sb.error,
            )
        )

    passing = [a for a in attempts if a.sandbox and a.sandbox.ok]
    winner = min(passing, key=lambda a: (a.sandbox.diff_lines, a.inference_ms)) if passing else None

    return RaceOutcome(
        winner=winner,
        attempts=attempts,
        redteam_model=actual_rt_model,
        redteam_inference_ms=rt_ms,
        adversarial_payloads_generated=len(all_adv),
        total_wall_ms=round((time.perf_counter() - t_wall0) * 1000.0, 2),
    )
