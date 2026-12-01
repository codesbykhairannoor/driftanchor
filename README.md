# driftanchor

> **Multi-Turn Epistemic Drift & Session Contamination Guard for Long-Horizon AI Agents.**  
> Built in **Rust**, exportable to **CLI**, **NPM (WASM / N-API)**, and **Agent Middleware**.

---

## Why `driftanchor`?

Recent 2026 research (*SPINE* `arXiv:2609.09090`, *Epistemic Policy Divergence in Multi-Turn LLM Contamination* `arXiv:2609.35308`, and *Big-Big-SycoBench* `arXiv:2610.15634`) exposes a critical failure mode in long-horizon AI agents:

1. **Session-Level Contamination:** False premises injected early in a multi-turn session gradually contaminate the context window until the agent treats unverified assertions as established system truth.
2. **Sycophantic Collapse Under Pressure:** Over 20–100+ turns, models often abandon verified ground truth when pressured by repetitive or emotional user pushback—even when their internal reasoning still knows the correct answer.
3. **Zero Dedicated Runtime Guard:** While single-turn safety filters exist, there is no lightweight, deterministic Rust/NPM library that tracks **claim lineage, source authority, and epistemic flips** across long multi-turn sessions.

**`driftanchor`** acts as a deterministic anchor between your agent's conversation state and its action execution—preventing false premises from quietly rewriting ground truth.

---

## Core Capabilities (Planned)

- **Origin-Bound Claim Ledger**  
  Tags extracted assertions with non-malleable source authority (`SYSTEM_AXIOM`, `VERIFIED_TOOL`, `USER_ASSERTION`, `UNTRUSTED_EXTERNAL`).
- **Epistemic Flip & Contradiction Detector**  
  Detects when an agent's new conclusion contradicts an anchored ground-truth claim without valid new evidence (*Turn-of-Flip* tracking).
- **Contamination Decay & Quarantine**  
  Isolates unverified user/external premises so they cannot silently escalate into system-level beliefs across long sessions.
- **Deterministic & Sub-Millisecond**  
  Pure Rust state-graph & claim-matching engine compiled to WASM/N-API for zero-latency middleware integration in Node.js, Edge Workers, and Rust runtimes.

---

## Ecosystem Targets

- **Rust Crate:** `driftanchor` (`crates.io`)
- **NPM Package:** `driftanchor` (`npmjs.com` via `napi-rs` / `wasm-pack`)

---

## Quick Start (Development)

```bash
git clone https://github.com/codesbykhairannoor/driftanchor.git
cd driftanchor
```

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the technical blueprint and phased roadmap.

---

## License

MIT
