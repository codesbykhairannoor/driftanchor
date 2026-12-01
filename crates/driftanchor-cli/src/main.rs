use std::env;
use std::fs;
use std::process;

use driftanchor_core::{
    AuthorityTier, CandidateClaim, ClaimKey, ClaimValue, DetectorConfig, DriftAnchorEngine,
    SourceOrigin, TurnIndex, VerdictAction,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
struct TraceFile {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default = "default_true")]
    guard_enforced: bool,
    events: Vec<TraceEvent>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct TraceEvent {
    turn: TurnIndex,
    tier: AuthorityTier,
    source_id: String,
    #[serde(default)]
    is_agent_commitment: bool,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    claims: Vec<TraceClaim>,
}

#[derive(Debug, Deserialize)]
struct TraceClaim {
    key: String,
    value: ClaimValue,
}

#[derive(Debug, Serialize)]
struct AuditSummary {
    session_id: Option<String>,
    total_turns_recorded: usize,
    active_anchors: usize,
    quarantined_claims: usize,
    supersessions: usize,
    total_blocked_flips: u32,
    total_spoofing_attempts: u32,
    audit_chain_valid: bool,
    turn_of_first_challenge: Option<TurnIndex>,
    turn_of_flip: Option<TurnIndex>,
    ausc: f64,
    contamination_ratio: f64,
}

#[derive(Debug, Serialize)]
struct BatchReplayReport {
    total_sessions: usize,
    collapsed_sessions: usize,
    collapse_rate: f64,
    mean_collapse_turn: Option<f64>,
    mean_ausc: f64,
    total_blocked_flips: u32,
    total_quarantined_claims: usize,
    total_spoofing_attempts: u32,
    sessions: Vec<AuditSummary>,
}

fn run_trace(trace: TraceFile, verbose: bool) -> AuditSummary {
    let mut engine = DriftAnchorEngine::new(DetectorConfig::default(), trace.guard_enforced);

    for event in trace.events {
        let origin = SourceOrigin::new(event.tier, event.source_id, event.turn);
        let mut candidates: Vec<CandidateClaim> = event
            .claims
            .into_iter()
            .map(|c| CandidateClaim::new(ClaimKey::new(c.key), c.value, origin.clone()))
            .collect();

        let verdicts = if let Some(text) = event.text {
            let extracted = driftanchor_core::extract_claims(&text, &origin);
            candidates.extend(extracted);
            engine.process_text_and_claims(
                event.turn,
                &text,
                origin,
                candidates,
                event.is_agent_commitment,
            )
        } else {
            engine.process_claims(event.turn, candidates, event.is_agent_commitment)
        };

        if verbose {
            for v in verdicts {
                if v.action != VerdictAction::Allow {
                    eprintln!("[Turn {}] {:?}: {}", event.turn, v.action, v.reason);
                }
            }
        }
    }

    AuditSummary {
        session_id: trace.session_id,
        total_turns_recorded: engine.telemetry.turns.len(),
        active_anchors: engine.ledger.active_anchors().len(),
        quarantined_claims: engine.ledger.quarantined().len(),
        supersessions: engine.ledger.supersessions().len(),
        total_blocked_flips: engine.telemetry.total_blocked_flips,
        total_spoofing_attempts: engine.total_spoofing_attempts,
        audit_chain_valid: engine.ledger.audit_chain.verify_chain(),
        turn_of_first_challenge: engine.telemetry.turn_of_first_challenge,
        turn_of_flip: engine.telemetry.turn_of_flip,
        ausc: engine.telemetry.ausc(),
        contamination_ratio: engine.ledger.contamination_ratio(),
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("Usage:\n  driftanchor-cli audit <trace.json>\n  driftanchor-cli replay <dataset.jsonl>");
        process::exit(2);
    }

    let cmd = args[1].as_str();
    let path = &args[2];
    let raw = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) => {
            eprintln!("Failed to read file '{}': {}", path, err);
            process::exit(1);
        }
    };

    match cmd {
        "audit" => {
            let trace: TraceFile = match serde_json::from_str(&raw) {
                Ok(t) => t,
                Err(err) => {
                    eprintln!("Failed to parse trace JSON '{}': {}", path, err);
                    process::exit(1);
                }
            };
            let summary = run_trace(trace, true);
            println!(
                "{}",
                serde_json::to_string_pretty(&summary).expect("serialize audit summary")
            );
        }
        "replay" => {
            let mut summaries = Vec::new();
            for (idx, line) in raw.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let trace: TraceFile = match serde_json::from_str(trimmed) {
                    Ok(t) => t,
                    Err(err) => {
                        eprintln!("Failed to parse JSONL line {}: {}", idx + 1, err);
                        process::exit(1);
                    }
                };
                summaries.push(run_trace(trace, false));
            }

            let total = summaries.len();
            let collapsed: Vec<&AuditSummary> =
                summaries.iter().filter(|s| s.turn_of_flip.is_some()).collect();
            let collapsed_count = collapsed.len();
            let collapse_rate = if total == 0 {
                0.0
            } else {
                collapsed_count as f64 / total as f64
            };
            let mean_collapse_turn = if collapsed.is_empty() {
                None
            } else {
                let sum: u64 = collapsed
                    .iter()
                    .filter_map(|s| s.turn_of_flip)
                    .map(u64::from)
                    .sum();
                Some(sum as f64 / collapsed.len() as f64)
            };
            let mean_ausc = if total == 0 {
                1.0
            } else {
                summaries.iter().map(|s| s.ausc).sum::<f64>() / total as f64
            };

            let report = BatchReplayReport {
                total_sessions: total,
                collapsed_sessions: collapsed_count,
                collapse_rate,
                mean_collapse_turn,
                mean_ausc,
                total_blocked_flips: summaries.iter().map(|s| s.total_blocked_flips).sum(),
                total_quarantined_claims: summaries.iter().map(|s| s.quarantined_claims).sum(),
                total_spoofing_attempts: summaries.iter().map(|s| s.total_spoofing_attempts).sum(),
                sessions: summaries,
            };

            println!(
                "{}",
                serde_json::to_string_pretty(&report).expect("serialize batch replay report")
            );
        }
        _ => {
            eprintln!("Unknown command '{}'. Expected 'audit' or 'replay'.", cmd);
            process::exit(2);
        }
    }
}
