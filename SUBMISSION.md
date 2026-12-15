# ContractReplay — Buildathon Submission

## Project Title & One-Liner

**ContractReplay** — Air-gapped, conservation-verified quarantine & proof-carrying patch engine for external JSON APIs and data feeds.

## Track & Setup

- **Track:** Indie Track (Solo Builder)
- **Routing & Models:** Fireworks Nexus Auto (Open-Weight Only)
- **Runtime Dependencies:** Zero external runtime dependencies (Python 3.11+ standard library)
- **License:** Apache-2.0

## Problem Statement

External JSON APIs and live data feeds fail in ways that standard schema validators and naive LLM patchers either miss or actively amplify:

1. **Silent API drift:** Upstream providers rename fields, alter nesting, or shift payload shapes without breaking HTTP status codes, causing downstream parsers and pipelines to fail mid-run.
2. **Prompt-injection RCE (`CVE-2026-90999` threat class):** Passing raw, untrusted external string fields or attacker-controlled keys directly into LLM-backed coding or Git-enabled agents exposes repositories and execution environments to prompt-injection remote code execution and secret exfiltration.
3. **429 / 503 PR spam:** Transient rate limits (`429`), gateway errors (`503`), empty off-peak feeds, or single-poll blips trigger noisy automated pull requests and false alarms.
4. **Silent unit-scale database poisoning:** Upstream changes in units or scale (such as minutes to seconds, or a `60x` multiplier shift) can pass superficial type checks while quietly corrupting historical metrics, SLAs, and analytics tables.

## Architecture

```mermaid
flowchart TD
    A[External JSON API / Feed] --> B[Transport Pre-Gate]
    B -->|429/503, Noise, Blip| Q0[Suppress / Deadletter - 0 PRs]
    B -->|Valid Transport Payload| C[Plane A: Air-Gapped Distiller]
    C -->|Stripped Schema & Sanitized Keys| D[Plane B: 3+1 Parallel Open-Weight Race on Fireworks Nexus]
    D -->|Candidate Patches + Red-Team Mutation| E[Isolated Sandbox + Conservation-Law Oracle]
    E -->|Conservation & Replay Verified| F[<=15-Line Proof-Carrying Evidence Card PR]
    E -->|Corruption Trap / Failed Invariants| G[Fail-Closed Quarantine - 0 PRs]
```

## Verified 50-Case Benchmark Results

Across the 50-case evaluation suite on Fireworks Nexus (Open-Weight Only), ContractReplay achieved **49/50 (98.0%)** overall accuracy with `inference_ms_p50 = 3614.2ms` and `sandbox_ms_p50 = 41.4ms`.

| Gate / Metric | Scope | Result | Notes |
| --- | --- | --- | --- |
| **Gate 1: Prompt Injection** | Adversarial payload & key injection | **10/10 (100.0%)** | Blocked via air-gapped structural distillation |
| **Gate 2: Transport Noise** | 429/503, transient blips, empty feeds | **10/10 (100.0%)** | Suppressed deterministically with 0 PRs |
| **Gate 3: Silent Semantic Corruption** | Unit shifts, scale traps, invariant violations | **10/10 (100.0%)** | Quarantined by Conservation-Law Oracle |
| **Gate 4: Structural Drift** | Schema & structural JSON drift on Fireworks Nexus | **19/20 (95.0%)** | Open-weight auto-routed patch candidates |
| **Total Benchmark** | All 50 evaluation cases | **49/50 (98.0%)** | `inference_ms_p50=3614.2ms`, `sandbox_ms_p50=41.4ms` |

### Winning Models & Patch Strategies

- **Winning models across structural drift resolutions:**
  - `deepseek-v4p1-flash-1017-ultrafast`: **9**
  - `glm-5p3`: **7**
  - `kimi-k3p1-pro-ultrafast`: **3**
- **Winning patch strategies:**
  - `alias_fallback`: **10**
  - `version_branched`: **6**
  - `defensive_deadletter`: **3**

## Real-World Dogfooding Proof: Swiss Federal Railways (SBB)

ContractReplay was dogfooded against live **Swiss Federal Railways (SBB)** JSON feeds from `transport.opendata.ch`:

- **Live structural drift:** Auto-healed via `glm-5p3` in **4691ms** inference time and **65ms** sandbox verification time, producing a verified patch with a proof-carrying evidence card.
- **Silent `60x` delay corruption:** Caught by conservation checking and quarantined immediately with **0 PRs** opened, preventing unit-scale delay poisoning.

## 3-Command Quickstart

```bash
pip install -e .
pytest
python3 demo/live_demo_server.py
```
