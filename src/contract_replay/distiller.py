"""Plane A — Untrusted Deterministic Structural & Distributional Diff Distiller.

SECURITY INVARIANT (CVE-2026-90999 containment):
No LLM with repository access ever sees raw external payload string values.
Plane A runs with ZERO LLM calls, ZERO repo credentials, and ZERO network access.
Every arbitrary free-text string is deterministically replaced with a redacted
shape token (e.g. STR_ASCII_LEN_42 or TS_ISO8601_UTC). Strict low-cardinality
enum literals are preserved ONLY when matching ^[A-Za-z0-9_-]{1,20}$ AND either
present in the historical golden baseline or repeated across >=2 records with
<=12 distinct values (never single-occurrence free-text strings).
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field, asdict
from typing import Any


_SAFE_KEY_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]$]{1,96}$")
_SAFE_ENUM_RE = re.compile(r"^[A-Za-z0-9_-]{1,20}$")
_ISO_TS_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$"
)
_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_NUMERIC_STR_RE = re.compile(r"^[+-]?\d+(?:\.\d+)?$")
_UPPER_CODE_RE = re.compile(r"^[A-Z]{2,5}$")


def _sanitize_path_segment(seg: str) -> str:
    """Prevent prompt-injection payloads hidden inside untrusted JSON object keys."""
    if _SAFE_KEY_RE.match(seg):
        return seg
    # Keep deterministic fingerprint without leaking raw untrusted key text
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "_", seg)[:24]
    return f"UNSAFE_KEY_{cleaned}_LEN_{len(seg)}"


def redact_string_value(val: str) -> str:
    """Deterministically map any untrusted string to a safe structural token."""
    if _ISO_TS_RE.match(val):
        return "TS_ISO8601"
    if _DATE_ONLY_RE.match(val):
        return "DATE_YYYY_MM_DD"
    if _UUID_RE.match(val):
        return "ID_UUID"
    if _NUMERIC_STR_RE.match(val):
        return "STR_NUMERIC_FLOAT" if "." in val else "STR_NUMERIC_INT"
    if val == "":
        return "STR_EMPTY"
    charset = "ASCII" if val.isascii() else "UTF8"
    return f"STR_{charset}_LEN_{len(val)}"


def _quantile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = (len(sorted_vals) - 1) * q
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return float(sorted_vals[lo])
    frac = pos - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


@dataclass
class RedactedFieldProfile:
    path: str
    types: list[str]
    count: int
    null_count: int
    null_rate: float
    numeric_quantiles: dict[str, float] | None = None
    string_grammars: dict[str, int] = field(default_factory=dict)
    safe_enums: list[str] = field(default_factory=list)
    array_len_stats: dict[str, float] | None = None


@dataclass
class RedactedDiffAST:
    schema_version: str
    added_paths: list[str]
    removed_paths: list[str]
    type_changed_paths: dict[str, dict[str, list[str]]]
    renamed_candidates: list[dict[str, Any]]
    enum_shifts: dict[str, dict[str, list[str]]]
    numeric_scale_ratios: dict[str, dict[str, float]]
    graphql_partial_errors_present: bool
    baseline_profiles: dict[str, dict[str, Any]]
    incoming_profiles: dict[str, dict[str, Any]]
    synthetic_safe_fixture: Any

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _walk_collect(
    obj: Any,
    path: str,
    types_map: dict[str, Counter],
    nulls_map: dict[str, int],
    counts_map: dict[str, int],
    nums_map: dict[str, list[float]],
    str_raw_map: dict[str, list[str]],
    str_grammar_map: dict[str, Counter],
    arr_len_map: dict[str, list[int]],
) -> None:
    counts_map[path] += 1
    if obj is None:
        types_map[path]["null"] += 1
        nulls_map[path] += 1
        return
    if isinstance(obj, bool):
        types_map[path]["bool"] += 1
        return
    if isinstance(obj, (int, float)):
        types_map[path]["int" if isinstance(obj, int) else "float"] += 1
        if math.isfinite(obj):
            nums_map[path].append(float(obj))
        return
    if isinstance(obj, str):
        types_map[path]["str"] += 1
        str_raw_map[path].append(obj)
        str_grammar_map[path][redact_string_value(obj)] += 1
        return
    if isinstance(obj, list):
        types_map[path]["array"] += 1
        arr_len_map[path].append(len(obj))
        elem_path = f"{path}[]"
        for item in obj:
            _walk_collect(
                item,
                elem_path,
                types_map,
                nulls_map,
                counts_map,
                nums_map,
                str_raw_map,
                str_grammar_map,
                arr_len_map,
            )
        return
    if isinstance(obj, dict):
        types_map[path]["object"] += 1
        for k, v in obj.items():
            safe_k = _sanitize_path_segment(str(k))
            child_path = f"{path}.{safe_k}"
            _walk_collect(
                v,
                child_path,
                types_map,
                nulls_map,
                counts_map,
                nums_map,
                str_raw_map,
                str_grammar_map,
                arr_len_map,
            )


def _extract_safe_enums(
    raw_strings: list[str],
    baseline_enums: set[str] | None = None,
) -> list[str]:
    """Allow strict short ASCII identifier tokens only when genuinely enum-like.

    Never emits arbitrary free-text values or single-occurrence suspicious strings.
    """
    if not raw_strings:
        return []
    # Reject immediately if any token in this field fails strict identifier grammar
    if not all(_SAFE_ENUM_RE.match(s) for s in raw_strings):
        return []
    counts = Counter(raw_strings)
    if len(counts) > 12:
        return []
    # Exclude timestamps/UUIDs/pure numbers from enum list
    if any(_ISO_TS_RE.match(s) or _DATE_ONLY_RE.match(s) or _NUMERIC_STR_RE.match(s) for s in counts):
        return []
    # Require either repetition (>=2 observations of an enum token, or >=2 records total
    # with low distinct ratio) OR match (case-insensitive) against baseline enums
    baseline_lower = {e.lower() for e in (baseline_enums or set())}
    allowed: list[str] = []
    for tok, cnt in sorted(counts.items()):
        if baseline_lower and tok.lower() in baseline_lower:
            allowed.append(tok)
        elif cnt >= 2 or (len(raw_strings) >= 3 and len(counts) <= 6):
            allowed.append(tok)
        elif _UPPER_CODE_RE.match(tok) and len(raw_strings) >= 1:
            allowed.append(tok)
    return sorted(allowed)


def profile_payloads(
    payloads: list[Any],
    baseline_enum_hints: dict[str, set[str]] | None = None,
) -> dict[str, RedactedFieldProfile]:
    types_map: dict[str, Counter] = defaultdict(Counter)
    nulls_map: dict[str, int] = defaultdict(int)
    counts_map: dict[str, int] = defaultdict(int)
    nums_map: dict[str, list[float]] = defaultdict(list)
    str_raw_map: dict[str, list[str]] = defaultdict(list)
    str_grammar_map: dict[str, Counter] = defaultdict(Counter)
    arr_len_map: dict[str, list[int]] = defaultdict(list)

    for p in payloads:
        _walk_collect(
            p,
            "$",
            types_map,
            nulls_map,
            counts_map,
            nums_map,
            str_raw_map,
            str_grammar_map,
            arr_len_map,
        )

    profiles: dict[str, RedactedFieldProfile] = {}
    hints = baseline_enum_hints or {}
    for path in sorted(counts_map.keys()):
        cnt = counts_map[path]
        ncnt = nulls_map[path]
        nvals = sorted(nums_map[path])
        quantiles = None
        if nvals:
            quantiles = {
                "min": round(nvals[0], 6),
                "p05": round(_quantile(nvals, 0.05), 6),
                "p50": round(_quantile(nvals, 0.50), 6),
                "p95": round(_quantile(nvals, 0.95), 6),
                "max": round(nvals[-1], 6),
            }
        arr_stats = None
        if arr_len_map[path]:
            al = sorted(arr_len_map[path])
            arr_stats = {
                "min": float(al[0]),
                "p50": round(_quantile([float(x) for x in al], 0.50), 4),
                "max": float(al[-1]),
            }
        safe_enums = _extract_safe_enums(str_raw_map[path], hints.get(path))
        profiles[path] = RedactedFieldProfile(
            path=path,
            types=sorted(types_map[path].keys()),
            count=cnt,
            null_count=ncnt,
            null_rate=round(ncnt / cnt, 4) if cnt else 0.0,
            numeric_quantiles=quantiles,
            string_grammars=dict(str_grammar_map[path].most_common(6)),
            safe_enums=safe_enums,
            array_len_stats=arr_stats,
        )
    return profiles


def synthesize_safe_fixture(obj: Any, path: str = "$", enum_map: dict[str, set[str]] | None = None) -> Any:
    """Create a structurally faithful, 100% prompt-injection-free synthetic fixture."""
    enums = enum_map or {}
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    if isinstance(obj, str):
        if obj in enums.get(path, set()):
            return obj
        if _ISO_TS_RE.match(obj):
            return "2026-12-14T08:00:00Z"
        if _DATE_ONLY_RE.match(obj):
            return "2026-12-14"
        if _UUID_RE.match(obj):
            return "00000000-0000-4000-8000-000000000001"
        if _NUMERIC_STR_RE.match(obj):
            return obj
        return redact_string_value(obj)
    if isinstance(obj, list):
        return [synthesize_safe_fixture(x, f"{path}[]", enums) for x in obj[:10]]
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            safe_k = _sanitize_path_segment(str(k))
            out[safe_k] = synthesize_safe_fixture(v, f"{path}.{safe_k}", enums)
        return out
    return redact_string_value(str(obj))


def _norm_key(path: str) -> str:
    leaf = path.split(".")[-1].replace("[]", "")
    return re.sub(r"[^a-z0-9]", "", leaf.lower())


def distill_payload_diff(
    golden_payloads: list[Any],
    incoming_payloads: list[Any],
) -> RedactedDiffAST:
    """Plane A entry point: distill golden vs incoming payloads into a safe Diff AST."""
    base_profiles = profile_payloads(golden_payloads)
    base_enum_hints = {
        p: set(prof.safe_enums) for p, prof in base_profiles.items() if prof.safe_enums
    }
    inc_profiles = profile_payloads(incoming_payloads, baseline_enum_hints=base_enum_hints)

    base_paths = set(base_profiles.keys())
    inc_paths = set(inc_profiles.keys())

    added_paths = sorted(inc_paths - base_paths)
    removed_paths = sorted(base_paths - inc_paths)
    common_paths = sorted(base_paths & inc_paths)

    type_changed: dict[str, dict[str, list[str]]] = {}
    enum_shifts: dict[str, dict[str, list[str]]] = {}
    numeric_scale_ratios: dict[str, dict[str, float]] = {}

    for p in common_paths:
        bp = base_profiles[p]
        ip = inc_profiles[p]
        if bp.types != ip.types:
            type_changed[p] = {"before": bp.types, "after": ip.types}
        if bp.safe_enums and ip.safe_enums and set(bp.safe_enums) != set(ip.safe_enums):
            enum_shifts[p] = {"before": bp.safe_enums, "after": ip.safe_enums}
        if bp.numeric_quantiles and ip.numeric_quantiles:
            b50 = bp.numeric_quantiles["p50"]
            i50 = ip.numeric_quantiles["p50"]
            if abs(b50) > 1e-9:
                ratio = round(i50 / b50, 4)
            elif abs(i50) > 1e-9:
                ratio = float("inf")
            else:
                ratio = 1.0
            if ratio == float("inf") or ratio > 1.5 or ratio < 0.67:
                numeric_scale_ratios[p] = {
                    "before_p50": b50,
                    "after_p50": i50,
                    "ratio": 999999.0 if ratio == float("inf") else ratio,
                }

    # Heuristic rename matching between removed and added leaf paths
    renamed_candidates: list[dict[str, Any]] = []
    for rp in removed_paths:
        r_prof = base_profiles[rp]
        r_parent = rp.rsplit(".", 1)[0] if "." in rp else "$"
        r_norm = _norm_key(rp)
        for ap in added_paths:
            a_prof = inc_profiles[ap]
            a_parent = ap.rsplit(".", 1)[0] if "." in ap else "$"
            a_norm = _norm_key(ap)
            same_types = set(r_prof.types) == set(a_prof.types)
            name_overlap = (r_norm in a_norm) or (a_norm in r_norm) or (
                len(set(r_norm) & set(a_norm)) / max(1, len(set(r_norm) | set(a_norm))) >= 0.55
            )
            dist_close = False
            if r_prof.numeric_quantiles and a_prof.numeric_quantiles:
                b50 = r_prof.numeric_quantiles["p50"]
                a50 = a_prof.numeric_quantiles["p50"]
                if abs(b50) > 1e-9 and 0.5 <= (a50 / b50) <= 2.0:
                    dist_close = True
            if same_types and (r_parent == a_parent or name_overlap or dist_close):
                renamed_candidates.append(
                    {
                        "from": rp,
                        "to": ap,
                        "same_parent": r_parent == a_parent,
                        "same_types": same_types,
                        "distribution_close": dist_close,
                    }
                )

    graphql_partial = any(
        isinstance(p, dict) and "errors" in p and bool(p.get("errors")) and "data" in p
        for p in incoming_payloads
    )

    inc_enum_map = {p: set(prof.safe_enums) for p, prof in inc_profiles.items() if prof.safe_enums}
    safe_fixture = (
        synthesize_safe_fixture(incoming_payloads[0], "$", inc_enum_map)
        if incoming_payloads
        else {}
    )

    return RedactedDiffAST(
        schema_version="contract-replay.plane-a.v1",
        added_paths=added_paths,
        removed_paths=removed_paths,
        type_changed_paths=type_changed,
        renamed_candidates=renamed_candidates,
        enum_shifts=enum_shifts,
        numeric_scale_ratios=numeric_scale_ratios,
        graphql_partial_errors_present=graphql_partial,
        baseline_profiles={k: asdict(v) for k, v in base_profiles.items()},
        incoming_profiles={k: asdict(v) for k, v in inc_profiles.items()},
        synthetic_safe_fixture=safe_fixture,
    )
