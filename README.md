# driftanchor

[![Crates.io](https://img.shields.io/crates/v/driftanchor-core.svg)](https://crates.io/crates/driftanchor-core)
[![npm](https://img.shields.io/npm/v/driftanchor.svg)](https://www.npmjs.com/package/driftanchor)
[![PyPI](https://img.shields.io/pypi/v/driftanchor.svg)](https://pypi.org/project/driftanchor/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

> **Multi-Turn Epistemic Drift & Session Contamination Guard for Long-Horizon AI Agents.**  
> Built in **Rust**, available across **CLI**, **NPM (Node.js)**, and **PyPI (Python)**.

---

## Why `driftanchor`?

Recent 2026 research (*SPINE* `arXiv:2609.09090`, *Epistemic Policy Divergence in Multi-Turn LLM Contamination* `arXiv:2609.35308`, and *Big-Big-SycoBench* `arXiv:2610.15634`) exposes a critical failure mode in long-horizon AI agents:

1. **Session-Level Contamination:** False premises injected early in a multi-turn session gradually contaminate the context window until the agent treats unverified assertions as established system truth.
2. **Sycophantic Collapse Under Pressure:** Over 20–100+ turns, models often abandon verified ground truth when pressured by repetitive or emotional user pushback—even when their internal reasoning still knows the correct answer.
3. **Zero Dedicated Runtime Guard:** While single-turn safety filters exist, there is no lightweight, deterministic Rust/NPM/Python library that tracks **claim lineage, source authority, and epistemic flips** across long multi-turn sessions.

**`driftanchor`** acts as a deterministic anchor between your agent's conversation state and its action execution—preventing false premises from quietly rewriting ground truth.

---

## Core Capabilities

- **Origin-Bound Claim Ledger**  
  Tags extracted assertions with non-malleable source authority (`SystemAxiom`, `VerifiedTool`, `UserAssertion`, `ExternalUntrusted`).
- **Epistemic Flip & Contradiction Detector**  
  Detects numeric drift, unit mismatches, and polarity flips (*Turn-of-Flip* & AUSC telemetry) against anchored ground-truth claims.
- **Contamination Quarantine & HMAC Provenance**  
  Quarantines unverified lower-tier assertions so they cannot silently overwrite higher-authority axioms, backed by a tamper-evident HMAC-SHA256 audit chain.
- **Deterministic & Sub-Millisecond**  
  Pure Rust engine compiled to native Node.js (`napi-rs`) and Python (`pyo3`) bindings for zero-latency middleware integration.

---

## Installation

### Rust / CLI
```bash
cargo install driftanchor-cli
```

### Node.js / TypeScript (NPM)
```bash
npm install driftanchor
```

### Python (PyPI)
```bash
pip install driftanchor
```

---

## Workspace Structure

- `crates/driftanchor-core` — Pure Rust epistemic claim graph, unit normalizer, NLP polarity/hedging detector, HMAC provenance ledger, and policy engine
- `crates/driftanchor-cli` — CLI for transcript auditing & SPINE-style batch evaluation
- `crates/driftanchor-py` — `pyo3` / `maturin` Python bindings (`driftanchor` on PyPI)
- `packages/driftanchor-npm` — `napi-rs` Node.js bindings (`driftanchor` on npm)

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the technical blueprint.

---

## License

MIT
