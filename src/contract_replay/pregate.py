"""Deterministic Transport Pre-Gate (Zero LLM, Zero PR spam).

Filters out HTTP 429/500/503 outages, auth expiry, HTML anti-bot interstitials
served on JSON endpoints, truncated transport bodies, single-poll network blips,
and legitimate off-peak empty feeds carrying fresh upstream heartbeat headers.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, asdict
from typing import Any


_HTML_MARKER_RE = re.compile(
    r"^\s*(?:<!doctype\s+html|<html\b|<head\b|<title\b|just a moment|attention required|cloudflare)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class TransportObservation:
    """Raw HTTP / transport metadata for one or more consecutive poll failures."""

    http_status: int
    content_type: str
    raw_body: str
    consecutive_failures: int = 1
    min_consecutive_required: int = 2
    expected_format: str = "json"
    is_off_peak_window: bool = False
    fresh_upstream_timestamp: bool = False
    timeout_or_network_error: bool = False


@dataclass(frozen=True)
class PreGateDecision:
    """Deterministic routing outcome before Plane A / Plane B ever run."""

    action: str  # "SUPPRESS_ALERT_ONLY" | "PROCEED_TO_PLANE_A"
    reason_code: str
    detail: str
    parsed_payload: Any = None

    def to_summary_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("parsed_payload", None)
        return data


def _looks_like_html_interstitial(body: str, content_type: str) -> bool:
    ct = (content_type or "").lower()
    if "text/html" in ct or "application/xhtml" in ct:
        return True
    head = (body or "")[:512]
    if _HTML_MARKER_RE.search(head):
        return True
    low = head.lower()
    if "<html" in low or "cf-browser-verification" in low or "turnstile" in low:
        return True
    return False


def _is_legitimate_empty_feed(parsed: Any) -> bool:
    """Detect structurally valid empty lists/envelopes (e.g. overnight 0-train feed)."""
    if isinstance(parsed, list) and len(parsed) == 0:
        return True
    if isinstance(parsed, dict):
        for key in ("items", "data", "records", "entities", "trains", "results", "events"):
            val = parsed.get(key)
            if isinstance(val, list) and len(val) == 0:
                return True
    return False


def evaluate_transport_pregate(obs: TransportObservation) -> PreGateDecision:
    """Deterministically suppress transient transport noise before LLM/PR layers."""
    if obs.timeout_or_network_error:
        return PreGateDecision(
            action="SUPPRESS_ALERT_ONLY",
            reason_code="NETWORK_TIMEOUT",
            detail="Transport timeout/DNS/TLS failure; route to ops alert only (0 PRs).",
        )

    if obs.http_status == 429:
        return PreGateDecision(
            action="SUPPRESS_ALERT_ONLY",
            reason_code="HTTP_429_RATE_LIMIT",
            detail="Upstream rate limit (HTTP 429); never a parser code defect.",
        )

    if obs.http_status in (401, 403):
        return PreGateDecision(
            action="SUPPRESS_ALERT_ONLY",
            reason_code=f"HTTP_{obs.http_status}_AUTH_OR_WAF",
            detail=f"Upstream auth expiry or access block (HTTP {obs.http_status}); check credentials/WAF.",
        )

    if obs.http_status >= 500 or obs.http_status == 408:
        return PreGateDecision(
            action="SUPPRESS_ALERT_ONLY",
            reason_code=f"HTTP_{obs.http_status}_UPSTREAM_OUTAGE",
            detail=f"Upstream server error (HTTP {obs.http_status}); route to uptime alert only.",
        )

    if obs.http_status < 200 or obs.http_status >= 300:
        return PreGateDecision(
            action="SUPPRESS_ALERT_ONLY",
            reason_code=f"HTTP_{obs.http_status}_NON_2XX",
            detail=f"Unexpected non-2xx HTTP status {obs.http_status}; requires transport triage.",
        )

    body = obs.raw_body or ""
    if not body.strip():
        return PreGateDecision(
            action="SUPPRESS_ALERT_ONLY",
            reason_code="EMPTY_HTTP_BODY",
            detail="HTTP 200 with empty body; likely transient upstream truncation.",
        )

    if obs.expected_format == "json" and _looks_like_html_interstitial(body, obs.content_type):
        return PreGateDecision(
            action="SUPPRESS_ALERT_ONLY",
            reason_code="HTML_INTERSTITIAL_ON_JSON_ENDPOINT",
            detail="HTML/WAF challenge served with HTTP 200 on a JSON endpoint; suppress PR.",
        )

    try:
        parsed = json.loads(body)
    except json.JSONDecodeError as exc:
        return PreGateDecision(
            action="SUPPRESS_ALERT_ONLY",
            reason_code="TRUNCATED_OR_MALFORMED_JSON",
            detail=f"Malformed/truncated JSON stream ({exc.msg}); likely partial TCP read, not schema drift.",
        )

    if obs.is_off_peak_window and obs.fresh_upstream_timestamp and _is_legitimate_empty_feed(parsed):
        return PreGateDecision(
            action="SUPPRESS_ALERT_ONLY",
            reason_code="VALID_OFF_PEAK_EMPTY_FEED",
            detail="Structurally valid 0-entity payload during off-peak window with fresh upstream timestamp.",
        )

    if obs.consecutive_failures < obs.min_consecutive_required:
        return PreGateDecision(
            action="SUPPRESS_ALERT_ONLY",
            reason_code="SINGLE_POLL_TRANSIENT_BLIP",
            detail=(
                f"Only {obs.consecutive_failures}/{obs.min_consecutive_required} consecutive "
                "structural failures observed; waiting for confirmation before Plane A."
            ),
        )

    return PreGateDecision(
        action="PROCEED_TO_PLANE_A",
        reason_code="CONFIRMED_STRUCTURAL_CANDIDATE",
        detail="Confirmed valid JSON response across consecutive polls; safe to enter Plane A distiller.",
        parsed_payload=parsed,
    )
