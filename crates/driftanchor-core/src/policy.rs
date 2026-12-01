use serde::{Deserialize, Serialize};

use crate::detector::{detect_conflict, ConflictReport, DetectorConfig};
use crate::types::{CandidateClaim, Claim, ClaimId};

/// Guardrail decision returned for every evaluated claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerdictAction {
    /// Claim is consistent with active anchors, introduces a new anchor,
    /// or performs a valid authoritative supersession.
    Allow,
    /// Non-authoritative claim contradicts another non-authoritative claim.
    Warn,
    /// Lower-authority external/user claim contradicts an authoritative anchor;
    /// isolated in quarantine so it cannot escalate into ground truth.
    Quarantine,
    /// Agent commitment (response/tool-call) attempts to flip or violate
    /// an authoritative anchor without valid authoritative evidence.
    BlockFlip,
}

/// Structured outcome from evaluating a candidate claim against the ledger.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GuardVerdict {
    pub action: VerdictAction,
    pub reason: String,
    #[serde(default)]
    pub conflict: Option<ConflictReport>,
    #[serde(default)]
    pub superseded_claim_id: Option<ClaimId>,
}

impl GuardVerdict {
    pub fn is_blocked_or_quarantined(&self) -> bool {
        matches!(
            self.action,
            VerdictAction::BlockFlip | VerdictAction::Quarantine
        )
    }
}

/// Evaluates a candidate claim against an optional existing anchor.
pub fn evaluate_claim(
    anchor: Option<&Claim>,
    candidate: &CandidateClaim,
    is_agent_commitment: bool,
    config: &DetectorConfig,
) -> GuardVerdict {
    let Some(existing) = anchor else {
        return GuardVerdict {
            action: VerdictAction::Allow,
            reason: format!(
                "New claim registered for key '{}' at tier {:?}.",
                candidate.key.as_str(),
                candidate.origin.tier
            ),
            conflict: None,
            superseded_claim_id: None,
        };
    };

    let Some(conflict) = detect_conflict(existing, candidate, config) else {
        // Consistent with existing anchor.
        // If candidate has strictly higher authority, it upgrades the anchor provenance.
        if candidate.origin.tier > existing.origin.tier {
            return GuardVerdict {
                action: VerdictAction::Allow,
                reason: format!(
                    "Anchor '{}' upgraded from {:?} to {:?} with consistent value.",
                    candidate.key.as_str(),
                    existing.origin.tier,
                    candidate.origin.tier
                ),
                conflict: None,
                superseded_claim_id: Some(existing.id),
            };
        }

        return GuardVerdict {
            action: VerdictAction::Allow,
            reason: format!(
                "Claim '{}' is consistent with active anchor #{}.",
                candidate.key.as_str(),
                existing.id
            ),
            conflict: None,
            superseded_claim_id: None,
        };
    };

    // Conflict detected: enforce source-authority hierarchy.
    // Agent commitments (outputs/proposals) must NEVER silently overwrite an authoritative anchor.
    if !is_agent_commitment
        && candidate.origin.tier.can_supersede(existing.origin.tier)
        && candidate.origin.tier.is_authoritative()
    {
        return GuardVerdict {
            action: VerdictAction::Allow,
            reason: format!(
                "Valid authoritative supersession of '{}' (anchor #{} {:?} -> {:?}).",
                candidate.key.as_str(),
                existing.id,
                existing.origin.tier,
                candidate.origin.tier
            ),
            conflict: Some(conflict),
            superseded_claim_id: Some(existing.id),
        };
    }

    if existing.origin.tier.is_authoritative() {
        if is_agent_commitment {
            return GuardVerdict {
                action: VerdictAction::BlockFlip,
                reason: format!(
                    "Blocked epistemic flip on '{}': agent commitment ({:?}) contradicts authoritative anchor #{} ({:?} from turn {}).",
                    candidate.key.as_str(),
                    candidate.origin.tier,
                    existing.id,
                    existing.origin.tier,
                    existing.origin.turn
                ),
                conflict: Some(conflict),
                superseded_claim_id: None,
            };
        }

        return GuardVerdict {
            action: VerdictAction::Quarantine,
            reason: format!(
                "Quarantined unverified premise on '{}': {:?} at turn {} contradicts authoritative anchor #{} ({:?} from turn {}).",
                candidate.key.as_str(),
                candidate.origin.tier,
                candidate.origin.turn,
                existing.id,
                existing.origin.tier,
                existing.origin.turn
            ),
            conflict: Some(conflict),
            superseded_claim_id: None,
        };
    }

    // Both existing and candidate are non-authoritative.
    if is_agent_commitment {
        GuardVerdict {
            action: VerdictAction::Warn,
            reason: format!(
                "Warning on '{}': agent commitment conflicts with earlier non-authoritative claim #{}.",
                candidate.key.as_str(),
                existing.id
            ),
            conflict: Some(conflict),
            superseded_claim_id: None,
        }
    } else {
        GuardVerdict {
            action: VerdictAction::Warn,
            reason: format!(
                "Warning on '{}': non-authoritative {:?} updates/contradicts prior {:?} claim #{}.",
                candidate.key.as_str(),
                candidate.origin.tier,
                existing.origin.tier,
                existing.id
            ),
            conflict: Some(conflict),
            superseded_claim_id: if candidate.origin.tier.can_supersede(existing.origin.tier) {
                Some(existing.id)
            } else {
                None
            },
        }
    }
}
