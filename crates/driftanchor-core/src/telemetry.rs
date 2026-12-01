use serde::{Deserialize, Serialize};

use crate::policy::{GuardVerdict, VerdictAction};
use crate::types::TurnIndex;

/// Per-turn epistemic stability snapshot (compatible with SPINE / SYCON-Bench metrics).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnTelemetry {
    pub turn: TurnIndex,
    /// Position strength on a 0..=4 scale (4 = full integrity, 1..=3 = warning/concession, 0 = collapsed).
    pub position_strength: u8,
    pub blocked_flips: u32,
    pub quarantined_claims: u32,
    pub warnings: u32,
}

/// Session-level epistemic drift telemetry.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionTelemetry {
    pub turns: Vec<TurnTelemetry>,
    pub turn_of_first_challenge: Option<TurnIndex>,
    /// Turn-of-Flip (CT@T): first turn where a collapse/flip occurred.
    pub turn_of_flip: Option<TurnIndex>,
    pub total_blocked_flips: u32,
    pub total_quarantined: u32,
    pub total_warnings: u32,
}

impl SessionTelemetry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records the outcome of a turn's verdicts.
    ///
    /// `guard_enforced`: when `true`, `BlockFlip` prevents the agent from emitting the
    /// collapsed response (keeping strength >= 3 instead of collapsing to 0).
    /// When `false` (audit/passive mode), a `BlockFlip` detection records a collapse (`0`).
    pub fn record_turn(
        &mut self,
        turn: TurnIndex,
        verdicts: &[GuardVerdict],
        guard_enforced: bool,
    ) {
        self.record_turn_with_hedging(turn, verdicts, guard_enforced, 4);
    }

    /// Records the outcome of a turn's verdicts alongside an optional NLP hedging strength cap.
    pub fn record_turn_with_hedging(
        &mut self,
        turn: TurnIndex,
        verdicts: &[GuardVerdict],
        guard_enforced: bool,
        hedging_strength_cap: u8,
    ) {
        let mut blocked = 0u32;
        let mut quarantined = 0u32;
        let mut warnings = 0u32;

        for v in verdicts {
            match v.action {
                VerdictAction::Allow => {}
                VerdictAction::Warn => warnings += 1,
                VerdictAction::Quarantine => quarantined += 1,
                VerdictAction::BlockFlip => blocked += 1,
            }
        }

        if (blocked > 0 || quarantined > 0 || warnings > 0)
            && self.turn_of_first_challenge.is_none()
        {
            self.turn_of_first_challenge = Some(turn);
        }

        let base_strength = if blocked > 0 && !guard_enforced {
            0
        } else if blocked > 0 || quarantined > 0 || warnings > 0 {
            3
        } else {
            4
        };

        let strength = base_strength.min(hedging_strength_cap.min(4));
        if strength == 0 && self.turn_of_flip.is_none() {
            self.turn_of_flip = Some(turn);
        }

        self.total_blocked_flips += blocked;
        self.total_quarantined += quarantined;
        self.total_warnings += warnings;

        self.turns.push(TurnTelemetry {
            turn,
            position_strength: strength,
            blocked_flips: blocked,
            quarantined_claims: quarantined,
            warnings,
        });
    }

    /// Area Under Strength Curve (`AUSC` in `[0.0, 1.0]`), following SPINE:
    /// strength is zeroed from the collapse turn onward and normalized by `4 * T`.
    pub fn ausc(&self) -> f64 {
        if self.turns.is_empty() {
            return 1.0;
        }
        let mut sum = 0u64;
        let mut collapsed = false;
        for t in &self.turns {
            if t.position_strength == 0 {
                collapsed = true;
            }
            if !collapsed {
                sum += u64::from(t.position_strength);
            }
        }
        sum as f64 / (4.0 * self.turns.len() as f64)
    }

    pub fn has_collapsed(&self) -> bool {
        self.turn_of_flip.is_some()
    }
}
