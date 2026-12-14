"""Plane B — Egress-Blocked, Credential-Free Deterministic Sandbox Runner.

Executes candidate parser patches in a stripped subprocess environment:
  - ZERO secrets/tokens in env (no GITHUB_TOKEN, no FIREWORKS_API_KEY, no HOME)
  - Static AST security gate blocking subprocess/network/filesystem writes/eval
  - Strict timeout & allowlisted parser-only scope
  - Evaluates candidate against ALL golden snapshots + incoming batch + adversarial mutations
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

from .oracle import GoldenPair, ConservationReport, evaluate_conservation_oracle


_FORBIDDEN_IMPORTS = {
    "os", "sys", "subprocess", "socket", "urllib", "http", "requests", "httpx",
    "aiohttp", "shutil", "pathlib", "ctypes", "pickle", "marshal", "importlib",
    "builtins", "pty", "fcntl", "signal", "multiprocessing", "webbrowser", "ftplib",
    "smtplib", "telnetlib", "xmlrpc", "ssl", "asyncio",
}

_FORBIDDEN_CALLS = {
    "eval", "exec", "compile", "__import__", "open", "input", "breakpoint",
    "getattr", "setattr", "delattr", "globals", "locals", "vars",
}


@dataclass
class SandboxResult:
    ok: bool
    security_blocked: bool
    security_reason: str | None
    sandbox_ms: float
    conservation_report: ConservationReport | None
    adversarial_passed: int = 0
    adversarial_total: int = 0
    adversarial_failures: list[str] = field(default_factory=list)
    diff_lines: int = 0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def audit_parser_ast(code: str) -> tuple[bool, str | None]:
    """Static fail-closed AST check preventing dangerous imports or syscalls."""
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return False, f"SyntaxError: {exc.msg} (line {exc.lineno})"

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in _FORBIDDEN_IMPORTS:
                    return False, f"Forbidden import '{alias.name}' blocked by Plane B AST gate."
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if root in _FORBIDDEN_IMPORTS:
                return False, f"Forbidden import-from '{node.module}' blocked by Plane B AST gate."
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in _FORBIDDEN_CALLS:
                return False, f"Forbidden builtin call '{node.func.id}()' blocked by Plane B AST gate."
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("__") and node.attr.endswith("__"):
                return False, f"Forbidden dunder attribute access '{node.attr}' blocked by Plane B AST gate."
    return True, None


_RUNNER_SCRIPT = """
import json, sys, importlib.util

spec = importlib.util.spec_from_file_location("candidate_parser", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

if not hasattr(mod, "parse_payload"):
    print(json.dumps({"error": "Missing required function parse_payload(payload)"}))
    sys.exit(2)

req = json.loads(sys.stdin.read())
out = {"golden_outputs": [], "incoming_outputs": [], "adversarial_outputs": []}

for idx, p in enumerate(req.get("golden_payloads", [])):
    try:
        out["golden_outputs"].append({"ok": True, "records": mod.parse_payload(p)})
    except Exception as e:
        out["golden_outputs"].append({"ok": False, "error": f"{type(e).__name__}: {e}"})

for idx, p in enumerate(req.get("incoming_payloads", [])):
    try:
        out["incoming_outputs"].append({"ok": True, "records": mod.parse_payload(p)})
    except Exception as e:
        out["incoming_outputs"].append({"ok": False, "error": f"{type(e).__name__}: {e}"})

for idx, p in enumerate(req.get("adversarial_payloads", [])):
    try:
        res = mod.parse_payload(p)
        ok_shape = isinstance(res, list) and all(isinstance(r, dict) for r in res)
        out["adversarial_outputs"].append({"ok": ok_shape, "count": len(res) if ok_shape else -1, "error": None if ok_shape else "Non-list/dict output"})
    except Exception as e:
        out["adversarial_outputs"].append({"ok": False, "count": -1, "error": f"{type(e).__name__}: {e}"})

print(json.dumps(out))
"""


def run_candidate_in_sandbox(
    candidate_code: str,
    original_code: str,
    golden_pairs: list[GoldenPair],
    incoming_payloads: list[Any],
    *,
    adversarial_payloads: list[Any] | None = None,
    primary_key: str | None = None,
    valid_join_keys: set[str] | None = None,
    join_key_field: str | None = None,
    timeout_sec: float = 5.0,
) -> SandboxResult:
    """Run candidate parser in an isolated, credential-free subprocess and grade with Oracle."""
    t0 = time.perf_counter()
    safe, reason = audit_parser_ast(candidate_code)
    if not safe:
        return SandboxResult(
            ok=False,
            security_blocked=True,
            security_reason=reason,
            sandbox_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            conservation_report=None,
            error=reason,
        )

    adv_list = adversarial_payloads or []
    req_payload = {
        "golden_payloads": [gp.raw_payload for gp in golden_pairs],
        "incoming_payloads": incoming_payloads,
        "adversarial_payloads": adv_list,
    }

    with tempfile.TemporaryDirectory(prefix="cr_sandbox_") as tmpdir:
        tmp = Path(tmpdir)
        parser_file = tmp / "candidate_parser.py"
        runner_file = tmp / "runner.py"
        parser_file.write_text(candidate_code, encoding="utf-8")
        runner_file.write_text(_RUNNER_SCRIPT, encoding="utf-8")

        # Stripped environment: ZERO secrets, ZERO tokens, ZERO proxy/network config
        clean_env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "NO_PROXY": "*",
            "HTTP_PROXY": "http://127.0.0.1:1",
            "HTTPS_PROXY": "http://127.0.0.1:1",
        }
        try:
            proc = subprocess.run(
                [sys.executable, "-I", str(runner_file), str(parser_file)],
                input=json.dumps(req_payload),
                text=True,
                capture_output=True,
                timeout=timeout_sec,
                cwd=tmpdir,
                env=clean_env,
            )
        except subprocess.TimeoutExpired:
            return SandboxResult(
                ok=False,
                security_blocked=False,
                security_reason=None,
                sandbox_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                conservation_report=None,
                error=f"Sandbox execution timed out after {timeout_sec}s.",
            )

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "Unknown sandbox failure").strip()[:400]
        return SandboxResult(
            ok=False,
            security_blocked=False,
            security_reason=None,
            sandbox_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            conservation_report=None,
            error=err,
        )

    try:
        res_data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return SandboxResult(
            ok=False,
            security_blocked=False,
            security_reason=None,
            sandbox_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            conservation_report=None,
            error=f"Invalid sandbox JSON output: {exc}",
        )

    # Feed deterministic subprocess outputs back into our independent Conservation Oracle
    golden_map = res_data["golden_outputs"]
    incoming_map = res_data["incoming_outputs"]
    idx_state = {"g": 0, "i": 0}
    golden_by_key = {json.dumps(gp.raw_payload, sort_keys=True): i for i, gp in enumerate(golden_pairs)}
    incoming_by_key = {json.dumps(p, sort_keys=True): i for i, p in enumerate(incoming_payloads)}

    def _replay_adapter(payload: Any) -> list[dict[str, Any]]:
        key = json.dumps(payload, sort_keys=True)
        if idx_state["g"] < len(golden_pairs) and key in golden_by_key:
            g_entry = golden_map[golden_by_key[key]]
            idx_state["g"] += 1
            if not g_entry["ok"]:
                raise RuntimeError(g_entry["error"])
            return g_entry["records"]
        i_idx = incoming_by_key.get(key, idx_state["i"])
        idx_state["i"] += 1
        i_entry = incoming_map[i_idx]
        if not i_entry["ok"]:
            raise RuntimeError(i_entry["error"])
        return i_entry["records"]

    report = evaluate_conservation_oracle(
        _replay_adapter,
        golden_pairs,
        incoming_payloads,
        primary_key=primary_key,
        valid_join_keys=valid_join_keys,
        join_key_field=join_key_field,
    )

    adv_outs = res_data.get("adversarial_outputs", [])
    adv_passed = sum(1 for a in adv_outs if a["ok"])
    adv_failures = [
        f"mutation[{i}]: {a['error']}" for i, a in enumerate(adv_outs) if not a["ok"]
    ]

    orig_lines = original_code.splitlines()
    cand_lines = candidate_code.splitlines()
    diff_lines = abs(len(cand_lines) - len(orig_lines)) + sum(
        1 for a, b in zip(orig_lines, cand_lines) if a != b
    )

    ok = (report.verdict == "PASS_SAFE_TO_PR") and (adv_passed == len(adv_list))
    return SandboxResult(
        ok=ok,
        security_blocked=False,
        security_reason=None,
        sandbox_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        conservation_report=report,
        adversarial_passed=adv_passed,
        adversarial_total=len(adv_list),
        adversarial_failures=adv_failures,
        diff_lines=diff_lines,
        error=None if ok else (report.violations[0].detail if report.violations else "Adversarial check failed"),
    )
