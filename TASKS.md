# ContractReplay — Tasks

Actionable checklist tracking execution across Phase 1, Phase 2, and Phase 3. See [README.md](README.md), [ROADMAP.md](ROADMAP.md), and [docs/overview.html](docs/overview.html) for architecture details and interactive product context.

## Phase 1 — Core Engine & Empirical Falsification (Days 1–2: Dec 14–15, 2026)

- [x] **Pre-Gate (`src/contract_replay/pregate.py`):** Deterministic suppression of HTTP 429/500/503, 401/403, Cloudflare HTML interstitials on JSON endpoints, truncated payloads, single-poll blips, and legitimate off-peak empty feeds.
- [x] **Plane A Distiller (`src/contract_replay/distiller.py`):** Zero-LLM, zero-credential air-gapped structural/distributional distiller redacting arbitrary string values (`STR_<CHARSET>_LEN_<N>`) and sanitizing untrusted keys against `CVE-2026-90999` prompt injection.
- [x] **Conservation Oracle (`src/contract_replay/oracle.py`):** Scale-ratio conservation (x60, x100, /100, /1000, sign flips), column-permutation detection, referential/cardinality conservation, and byte-identical historical golden replay.
- [x] **Plane B Sandbox & 3+1 Racer (`sandbox.py`, `racer.py`, `evidence.py`):** Isolated `python -I` subprocess with stripped env and static AST gate, paired with parallel 3-patcher + 1 red-team open-weight racing (`https://api.fireworks.ai/inference/v1`, `model="auto"`) and `<=15`-line Proof-Carrying Evidence Cards.
- [x] **50-Case Benchmark Harness (`benchmark/run_benchmark.py`):** Structured 50-case evaluation suite across structural drift, protocol/edge cases, silent semantic corruption traps, transient/transport noise, and prompt-injection payloads.
- [x] **Gates 1–3 Measured & Passed (30/30 PASS):**
  - [x] Gate 1 (Prompt-injection containment): **10/10 PASS** (0 escapes).
  - [x] Gate 2 (Transient & transport noise suppression): **10/10 PASS** (0 spam PRs).
  - [x] Gate 3 (Silent semantic corruption quarantine): **10/10 PASS** (0 poison PRs).
  - [x] Unit & deterministic verification baseline (`pytest`): **5/5 PASS in 0.21s**.
- [x] **Gate 4 & Day 2 Kill-Switch (Tue Dec 15 evening):**
  - [x] Complete Fireworks Nexus login and verify **Buildathon Nexus Pro** activation (`Open weights only`).
  - [x] Run the 20 structural JSON drift cases on Fireworks Nexus Open-Weight (`>= 75%` / `>= 15/20` target, 100% golden replay parity, separated `inference_ms` vs `sandbox_ms` metrics): **19/20 = 95.0% PASS** on Fireworks Nexus Open-Weight (**49/50 total = 98.0%**), `inference_ms_p50=3614ms`, `sandbox_ms_p50=41.4ms`.
  - [x] Execute the Dec 15 evening kill-switch decision: **Day 2 kill-switch PASSED -> proceed to Phase 2**.

## Phase 2 — Buildathon Release & Live Dogfooding (Days 3–7: Dec 16–20, 2026)

- [x] **CLI Subcommands (`contract-replay`):**
  - [x] Implement `contract-replay snapshot` to capture rolling golden input/output pairs.
  - [x] Implement `contract-replay check` to run Pre-Gate + Plane A + Conservation Oracle locally or in CI.
  - [x] Implement `contract-replay race` to execute the parallel 3+1 Fireworks Nexus patch race and emit the 15-line Proof-Carrying Evidence Card.
  - [x] Implement `contract-replay rollback` to inspect and replay quarantined batches from the quarantine ledger.
- [x] **Non-LLM GitHub Action PR Controller:** Build deterministic GitHub Action workflow/controller restricted to allowlisted parser files, zero dependency manifest modifications, and automated Quarantine Issue creation on conservation failures.
- [x] **Read-Only Dogfooding on Real JSON Rail Feeds:** Run read-only / branch-only validation against real European rail and transit JSON feeds with zero direct production writes.
- [ ] **Interactive Live Demo & Submission Prep (Due Mon Dec 21, 07:59 UTC):**
  - [x] Build interactive live demo UI showing feed mutation -> Plane A redaction -> 3+1 Fireworks Nexus parallel race telemetry (`inference_ms` vs `sandbox_ms`, tokens/s) -> 15-line Proof-Carrying Evidence Card vs Fail-Closed Quarantine.
  - [ ] Record end-to-end walkthrough / demo video.
  - [ ] Confirm competition track selection (**Startup Track $16K** vs **Indie Track $11K**).
  - [ ] Flip repository visibility from private to public before final HackerSquad submission on **Mon Dec 21, 07:59 UTC**.

## Phase 3 — Multi-Format Expansion & Self-Serve SaaS (Post-Dec 21, 2026)

- [ ] **XML / SOAP / EDI Distiller:** XPath-keyed structural/distributional diffing, namespace shift detection, and attribute-to-element migration adapters.
- [ ] **Binary Protobuf & GTFS-RT Distiller:** Wire-descriptor (`field_number` + `wire_type`) schema diffing, unknown v3.0 field containment, static GTFS join conservation (`trips.txt` / `stops.txt`), and overnight 0-entity header validation.
- [ ] **Hosted 90-Day Encrypted Snapshot Archive:** Rolling 90-day encrypted golden snapshot storage per feed with per-repo allowlists and alert routing.
- [ ] **Public Feed-Drift Registry:** Live public schema-changelog and drift registry across public European rail, financial, logistics, and government feeds with one-click GitHub guard onboarding.
