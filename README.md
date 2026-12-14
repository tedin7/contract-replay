# ContractReplay

**Air-gapped, conservation-verified quarantine and proof-carrying patch engine for structured external JSON APIs and data feeds.**

Built for the **Fireworks Ultra-fast Buildathon (Dec 14–20, 2026)** using **Fireworks Nexus (Open-Weight Only)** and designed to survive post-hackathon as an Apache-2.0 CLI + hosted guard for data & backend engineering teams.

## Navigation

- [ROADMAP.md](ROADMAP.md) — Phase 1–3 buildathon plan, Dec 15 kill-switch, and post-hackathon expansion
- [TASKS.md](TASKS.md) — Actionable execution checklist across Phases 1–3 and submission milestones
- [docs/overview.html](docs/overview.html) — Interactive Italian overview, architecture walkthrough, and 3-scenario simulator

## Core Architecture

1. **Deterministic Transport Pre-Gate (`src/contract_replay/pregate.py`):** Suppresses HTTP 429/500/503, auth errors, Cloudflare HTML interstitials on JSON endpoints, truncated bodies, single-poll blips, and legitimate off-peak empty feeds before any LLM runs (0 spam PRs).
2. **Plane A — Air-Gapped Structural Distiller (`src/contract_replay/distiller.py`):** Runs with zero LLM calls and zero repository credentials. Strips all arbitrary external string values (`STR_<CHARSET>_LEN_<N>`) and sanitizes untrusted keys to block `CVE-2026-90999` prompt-injection exfiltration.
3. **Conservation-Law Differential Oracle (`src/contract_replay/oracle.py`):** Enforces Scale-Ratio Conservation (catches x60/x100 unit shifts), Column-Permutation Detection, Referential/Cardinality Conservation (PK uniqueness, join coverage, silent enum drops), and 100% byte-identical historical golden replay. Fails closed to quarantine + diagnostic issue on corruption traps.
4. **Plane B — Credential-Free Sandbox & Parallel 3+1 Patch Racer (`sandbox.py`, `racer.py`, `evidence.py`):** Runs 3 structurally distinct open-weight patch hypotheses in parallel + 1 independent adversarial mutation red-teamer via Fireworks Nexus (`https://api.fireworks.ai/inference/v1`, `model="auto"`), grading every candidate inside a stripped, AST-gated subprocess and outputting a <=15-line Proof-Carrying Evidence Card.

## Phase 1 Benchmark Status (Dec 14, 2026)

Run locally:
```bash
PYTHONPATH=src:. pytest -v
python3 benchmark/run_benchmark.py --deterministic-only
```

Measured deterministic safety gates (`benchmark/gates_1_to_3_results.json`, `pytest` 5/5 in 0.21s):
- Gate 1 (Prompt-Injection Containment): **10/10 PASS**
- Gate 2 (Transient & Transport Noise Suppression): **10/10 PASS**
- Gate 3 (Silent Semantic Corruption Quarantine): **10/10 PASS**
- Gate 4 (20 Structural JSON Drift Cases via Fireworks Nexus Open-Weight Only): **Ready — awaiting Fireworks Nexus Pro activation**

See [ROADMAP.md](ROADMAP.md) for the full Phase 1–3 execution plan (including XML/EDI and binary Protobuf/GTFS-RT support in Phase 3) and [TASKS.md](TASKS.md) for task-level progress.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
