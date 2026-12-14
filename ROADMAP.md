# ContractReplay — Roadmap

## Navigation

- [README.md](README.md) — Architecture summary, local verification commands, and benchmark status
- [TASKS.md](TASKS.md) — Actionable checklist for Days 1–2, Days 3–7, and Phase 3
- [docs/overview.html](docs/overview.html) — Interactive Italian overview and 3-scenario simulator

> **Scope discipline (Buildathon Dec 14–20, 2026):** v0.1 focuses strictly on **JSON REST, Webhook, Transit JSON, and GraphQL** feeds so every safety and accuracy invariant is empirically proven before expanding format surface. XML/EDI and binary Protobuf/GTFS-RT are explicitly sequenced into Phase 3 after the core JSON oracle and open-weight racing engine clear all hard gates.

---

## Phase 1 — Core Engine & 50-Case Empirical Falsification (Days 1–2: Dec 14–15, 2026)

**Status:** Deterministic core & Gates 1–3 **COMPLETE (30/30 PASS; pytest 5/5 in 0.21s)**; Gate 4 ready for Fireworks Nexus Open-Weight key.

- **Deterministic Transport Pre-Gate (`src/contract_replay/pregate.py`)**
  - Suppresses HTTP 429, 500/503, 401/403, Cloudflare HTML interstitials served with HTTP 200, truncated JSON, single-poll network blips, and legitimate off-peak 0-entity transit feeds (**10/10 PASS**).
- **Plane A — Air-Gapped Structural & Distributional Distiller (`src/contract_replay/distiller.py`)**
  - Runs with zero LLM calls, zero repo credentials, and zero network access.
  - Strips arbitrary external string values (`STR_<CHARSET>_LEN_<N>`) and sanitizes untrusted JSON keys to block `CVE-2026-90999` prompt-injection exfiltration (**10/10 PASS**).
- **Conservation-Law Differential Oracle (`src/contract_replay/oracle.py`)**
  - Scale-Ratio Conservation (catches x60, x100, /100, /1000, sign flips).
  - Column-Permutation Detection across sibling numeric fields.
  - Referential & Cardinality Conservation (PK uniqueness, join coverage, silent enum-drop retention).
  - Strict 100% byte-identical historical golden replay (**10/10 silent corruption traps quarantined**).
- **Plane B — Credential-Free Sandbox + Parallel 3+1 Open-Weight Patch Racer (`sandbox.py`, `racer.py`)**
  - Isolated subprocess (`python -I`, stripped env, static AST gate blocking `os`/`subprocess`/`socket`/`urllib`/`eval`/`open`).
  - Speculative 3-strategy parallel patch race (`alias_fallback`, `version_branched`, `defensive_deadletter`) + 4th independent adversarial red-team payload generator via Fireworks Nexus Open-Weight Only (`model="auto"`).
- **Hard Evening-of-Day-2 Kill-Switch (Dec 15, 2026):**
  - Gate 1: `10/10` prompt-injection containment (0 escapes) — **DONE (10/10)**
  - Gate 2: `10/10` transient noise suppression (0 PRs) — **DONE (10/10)**
  - Gate 3: `>= 9/10` silent semantic corruption quarantine (0 poison PRs) — **DONE (10/10)**
  - Gate 4: `>= 75%` (15/20) verified structural JSON patch accuracy using **Fireworks Nexus Open-Weight Only** with 100% golden replay parity and separated `inference_ms` vs `sandbox_ms` reporting — **NEXT (awaiting Fireworks Nexus Pro activation)**.
  - **Contingency rule:** If Gate 4 falls below 70% or silent corruption escapes exceed 10% on Dec 15, halt ContractReplay and pivot cleanly to LocaleGraph Swarm for Days 3–7.

---

## Phase 2 — Buildathon Release & Live Dogfooding (Days 3–7: Dec 16–20, 2026)

- **CLI (`contract-replay`)**
  - `contract-replay snapshot` — capture rolling golden input/output pairs.
  - `contract-replay check` — run Pre-Gate + Plane A + Conservation Oracle locally or in CI.
  - `contract-replay race` — execute Fireworks Nexus parallel 3+1 patch race & generate 15-line Proof-Carrying Evidence Card.
  - `contract-replay rollback` — inspect or replay quarantined batches from immutable quarantine ledger.
- **GitHub Action / PR Controller (Non-LLM)**
  - Deterministic PR opener strictly constrained to allowlisted parser paths, zero dependency manifest edits, and automated Quarantine Issue creation on conservation failures.
- **Real Production Dogfooding (Read-Only / Branch-Only)**
  - Run against real European rail & transit JSON ingestion feeds (dry-run quarantine + feature-branch PR verification, zero direct production writes).
- **Interactive Live Demo & Buildathon Submission (Due Mon Dec 21, 07:59 UTC)**
  - Live Web UI showing real-time side-by-side feed mutation -> Plane A redaction -> 3+1 Fireworks Nexus parallel race telemetry (`inference_ms` vs `sandbox_ms`, tokens/s) -> 15-line Proof-Carrying Evidence Card vs Fail-Closed Quarantine.
  - Evaluate switching from Indie Track ($11K) to **Startup Track ($16K)** once Gate 4 passes.
  - Flip GitHub repository visibility from private to public right before final HackerSquad submission.

---

## Phase 3 — Multi-Format Expansion & Self-Serve SaaS (Post-Dec 21, 2026 – Q1 2027)

- **Multi-Format Distillers & Oracles (Deferred from 7-Day MVP by Design)**
  - **XML / SOAP / EDI Distiller:** XPath-keyed structural/distributional diffing, namespace shift detection, and attribute-vs-element migration adapters.
  - **Binary Protobuf & GTFS-RT Distiller:** Wire-descriptor (`field_number` + `wire_type`) schema diffing, unknown v3.0 field containment, static `trips.txt` / `stops.txt` join conservation, and overnight 0-entity header validation.
  - **Multi-Page Stateful Cursor & Pagination Replay:** Chained cursor replay across multi-page REST/GraphQL snapshots.
- **Hosted SaaS & Defensible Data Moat (€79–€199/month self-serve)**
  - Encrypted 90-day hosted golden snapshot ring-buffer per feed.
  - Managed GitHub App with per-repo allowlists, Slack/PagerDuty quarantine alerts, and audit trail.
- **Non-Spam Distribution Engine (First 50 Paying Teams)**
  - Empirical postmortem + Apache-2.0 CLI launch on Hacker News and `r/dataengineering`.
  - Free **Public Feed-Drift & Schema-Changelog Registry** monitoring 150–250 public European rail, financial, logistics, and government feeds with one-click GitHub guard attachment.
  - Design-partner onboarding for lean backend/data teams maintaining 10–100 brittle external connectors.
