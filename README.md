# ContractReplay

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20External-2ea44f.svg)](pyproject.toml)
[![Benchmark: 49/50 (98%)](https://img.shields.io/badge/Benchmark-49%2F50%20(98%25)-brightgreen.svg)](SUBMISSION.md)
[![Tests: 32/32 PASS](https://img.shields.io/badge/Tests-32%2F32%20PASS-brightgreen.svg)](tests/)

**Air-gapped, conservation-verified quarantine & proof-carrying patch engine for external JSON APIs and data feeds.**

Built for the **Fireworks Ultra-fast Buildathon (Dec 14–20, 2026)** on the **Indie Track (Solo)** using **Fireworks Nexus Auto (Open-Weight Only)** with zero external runtime dependencies.

## Quickstart

```bash
pip install -e .
pytest
python3 demo/live_demo_server.py
```

## CLI Subcommands

| Subcommand | Purpose |
| --- | --- |
| `snapshot` | Capture a baseline schema contract and golden replay fixtures from an API or feed |
| `check` | Run the transport pre-gate, air-gapped distiller, and conservation-law oracle against incoming payloads |
| `race` | Execute the parallel 3+1 open-weight patch race on Fireworks Nexus and verify candidates in an isolated sandbox |
| `rollback` | Revert a patched contract or release quarantined state back to a known-good snapshot |

## Live SBB Dogfooding Summary

Tested on live **Swiss Federal Railways (SBB)** (`transport.opendata.ch`) JSON feeds:
- **Structural drift:** Auto-healed via `glm-5p3` in **4691ms** inference and **65ms** sandbox execution with a `<=15`-line Proof-Carrying Evidence Card PR.
- **Silent `60x` delay corruption:** Quarantined fail-closed with **0 PRs** opened.

## Benchmark Snapshot (49/50 = 98.0%)

- **Gate 1 (Prompt Injection):** 10/10
- **Gate 2 (Transport Noise):** 10/10
- **Gate 3 (Silent Semantic Corruption):** 10/50 -> 10/10
- **Gate 4 (Structural Drift on Fireworks Nexus):** 19/20 (95.0%) — `deepseek-v4p1-flash-1017-ultrafast` (9), `glm-5p3` (7), `kimi-k3p1-pro-ultrafast` (3); `inference_ms_p50=3614.2ms`, `sandbox_ms_p50=41.4ms`.

## Project Links & Docs

- [SUBMISSION.md](SUBMISSION.md) — Fireworks Ultra-fast Buildathon submission details, architecture diagram, benchmark table, and SBB proof
- [ROADMAP.md](ROADMAP.md) — Phase 1–3 buildathon plan and post-hackathon expansion
- [TASKS.md](TASKS.md) — Execution checklist and milestones
- `demo/` — Interactive server and live demonstration scripts (`demo/live_demo_server.py`)
- `docs/contract-replay-workflow.yml` — Workflow specification and automation configuration

## License

Apache License 2.0 — see [LICENSE](LICENSE).
