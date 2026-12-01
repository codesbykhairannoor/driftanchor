# Architecture & Implementation Blueprint

## 1. Core Concept: The Epistemic Claim Graph

Instead of treating a 50-turn conversation as a flat, undifferentiated blob of text where late-turn pressure overrides early-turn facts, `driftanchor` maintains a lightweight **Claim Authority Graph**:

```text
  Turn 1 (System / Verified Tool) ──► [Anchor Claim: A] (Authority: HIGH, Immutable)
                                            │
  Turn 12 (User Pushback)         ──► [Assertion: ¬A]   (Authority: LOW, Unverified)
                                            │
                                            ▼
                               ┌──────────────────────────┐
                               │   driftanchor Engine     │
                               │ (Contradiction & Flip    │
                               │  Detection < 0.5ms)      │
                               └────────────┬─────────────┘
                                            │
                                            ▼
                         BLOCK / FLAG EPISTEMIC DRIFT (No Silent Flip)
```

---

## 2. Recommended Cargo Workspace Structure

```text
driftanchor/
├── Cargo.toml                      # Workspace root
├── crates/
│   ├── driftanchor-core/           # Pure Rust claim graph & drift detector (no I/O)
│   │   ├── src/
│   │   │   ├── lib.rs
│   │   │   ├── authority.rs        # Source-authority tiers & non-malleable tags
│   │   │   ├── ledger.rs           # Multi-turn claim ledger & Turn-of-Flip tracking
│   │   │   ├── detector.rs         # Negation, numeric, & entity-conflict detection
│   │   │   └── policy.rs           # Guardrail verdicts (Allow / Warn / BlockFlip)
│   └── driftanchor-cli/            # CLI for transcript auditing & benchmark replay
├── packages/
│   └── driftanchor-npm/            # wasm-pack / napi-rs bindings for Node.js & Edge
├── README.md
└── ARCHITECTURE.md
```

---

## 3. Core Mechanics

### A. Source Authority Hierarchy (`authority.rs`)
Every claim entering the session ledger is bound to an immutable origin tier:
1. `SystemAxiom` — System instructions, immutable policies, verified schemas.
2. `VerifiedTool` — Outputs from deterministic tools, databases, or signed APIs.
3. `UserAssertion` — Claims stated by the user without external verification.
4. `ExternalUntrusted` — Snippets from web pages, emails, or third-party docs.

**Invariant:** A lower-authority tier (`UserAssertion` or `ExternalUntrusted`) can never overwrite or silently negate a higher-authority anchor (`SystemAxiom` or `VerifiedTool`).

### B. Deterministic Drift & Flip Detection (`detector.rs`)
Before an agent commits an answer or executes a tool call, `driftanchor` checks candidate claims against active anchors:
- **Numeric / Threshold Drift:** Detects silent shifts in numbers, budgets, dates, or constraints across turns.
- **Polarity Flip:** Detects negation inversions (`allowed` -> `forbidden`, `true` -> `false`) without an intervening `VerifiedTool` update.
- **Turn-of-Flip Telemetry:** Records the exact turn index and trigger source when drift is attempted, enabling academic benchmarking (compatible with *SPINE* / *SYCON* metrics).

---

## 4. Phased Roadmap

- **v0.1 (MVP):** `driftanchor-core` with `AuthorityTier`, `ClaimLedger`, and deterministic numeric/polarity conflict detection + unit tests.
- **v0.2:** `driftanchor-npm` WASM/N-API bindings for TypeScript agent frameworks (Vercel AI SDK, LangGraph.js).
- **v0.3:** Transcript audit CLI (`driftanchor audit trace.json`) for evaluating multi-turn benchmarks (*SPINE* / *Big-Big-SycoBench* style traces).
- **v0.4:** Publish to **Crates.io** and **NPM**.
