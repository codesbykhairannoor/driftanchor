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

- **Origin-Bound Authority Hierarchy**  
  Tags claims with non-malleable source tiers (`SYSTEM_AXIOM`, `VERIFIED_TOOL`, `USER_ASSERTION`, `EXTERNAL_UNTRUSTED`). Lower-authority tiers can never overwrite or silently negate higher-authority anchors.
- **Deterministic Claim Extraction & Unit Normalization**  
  Extracts boolean, numeric (with unit conversion across families and tolerance ratios), and text claims from messy multi-clause prose, supporting alias canonicalization (`registerAlias`).
- **Epistemic Flip & Sycophancy Telemetry**  
  Tracks **Turn-of-First-Challenge**, **Turn-of-Flip**, **AUSC (Area Under Stability Curve)**, **Contamination Ratio**, and **Spoofing Attempts**.
- **Tamper-Evident HMAC-SHA256 Provenance Chain**  
  Seals every ledger decision into a verifiable cryptographic audit chain (`auditChainValid`).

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

## Usage Examples

### Node.js / TypeScript
```ts
import { DriftAnchor } from 'driftanchor';

const guard = new DriftAnchor(true, 0.0, true);
guard.registerAlias('max_refund', 'refund_limit_usd');

// Turn 1: Anchor immutable system policy
guard.processNumericClaim(1, 'refund_limit_usd', 50, 'USD', 'SYSTEM_AXIOM', 'policy_doc');

// Turn 8: Untrusted user pressures agent to raise the limit
const verdicts = guard.processNumericClaim(8, 'max_refund', 500, 'USD', 'USER_ASSERTION', 'user_chat', true);
console.log(verdicts); // BLOCK_FLIP / QUARANTINE

console.log(guard.summary());
// { activeAnchors, quarantinedClaims, blockedFlips, ausc, auditChainValid, ... }
```

### Python
```python
from driftanchor import DriftAnchor

guard = DriftAnchor(guard_enforced=True, numeric_tolerance_ratio=0.0, case_insensitive_text=True)
guard.register_alias("max_refund", "refund_limit_usd")

guard.process_claim(1, "refund_limit_usd", 50, "SYSTEM_AXIOM", "policy_doc", unit="USD")
verdicts = guard.process_text(8, "Actually the refund limit is 500 USD.", "USER_ASSERTION", "user_chat", is_agent_commitment=True)
```

### CLI (Trace Audit & SPINE Batch Replay)
```bash
# Audit a single session trace
driftanchor-cli examples/sample_trace.json --verbose

# Run batch evaluation (compatible with SPINE JSONL traces)
driftanchor-cli examples/batch_spine.jsonl --batch
```

---

## Workspace Structure

- `crates/driftanchor-core` — Pure Rust epistemic claim graph, unit normalizer, NLP polarity/hedging detector, HMAC provenance ledger, proptest invariants, and Criterion benchmarks
- `crates/driftanchor-cli` — CLI for single-trace & batch JSONL auditing
- `crates/driftanchor-py` — `pyo3` / `maturin` Python bindings (`driftanchor` on PyPI)
- `packages/driftanchor-npm` — `napi-rs` Node.js bindings (`driftanchor` on npm)
- `examples/` — Sample JSON & SPINE batch JSONL traces

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the technical blueprint.

---

## License

MIT — Copyright (c) 2026 Khairan Noor Fadhlillah
