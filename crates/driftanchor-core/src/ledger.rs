use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::authority::SourceOrigin;
use crate::detector::{ConflictReport, DetectorConfig};
use crate::normalizer::{
    check_cross_claim_rules, AliasRegistry, CrossClaimRule, CrossClaimViolation,
};
use crate::policy::{evaluate_claim, GuardVerdict, VerdictAction};
use crate::provenance::{AuditChain, ProvenanceVerifier};
use crate::types::{CandidateClaim, Claim, ClaimId, ClaimKey, ClaimValue, TurnIndex};

/// A lower-authority claim isolated from active session anchors.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuarantinedClaim {
    pub claim: Claim,
    pub conflict: Option<ConflictReport>,
    pub quarantined_at_turn: TurnIndex,
    pub expires_at_turn: Option<TurnIndex>,
    pub reason: String,
}

/// Provenance link recording a valid supersession of an older claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupersessionRecord {
    pub key: ClaimKey,
    pub old_claim_id: ClaimId,
    pub new_claim_id: ClaimId,
    pub turn: TurnIndex,
}

/// Origin-bound claim ledger maintaining active anchors, quarantine, lineage,
/// alias normalization, cross-claim invariants, and tamper-evident audit chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimLedger {
    next_id: ClaimId,
    active_anchors: BTreeMap<ClaimKey, Claim>,
    history: Vec<Claim>,
    quarantine: Vec<QuarantinedClaim>,
    supersessions: Vec<SupersessionRecord>,
    total_submissions: u64,
    pub aliases: AliasRegistry,
    pub cross_claim_rules: Vec<CrossClaimRule>,
    pub audit_chain: AuditChain,
    pub quarantine_ttl_turns: Option<u32>,
}

impl Default for ClaimLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl ClaimLedger {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            active_anchors: BTreeMap::new(),
            history: Vec::new(),
            quarantine: Vec::new(),
            supersessions: Vec::new(),
            total_submissions: 0,
            aliases: AliasRegistry::new(),
            cross_claim_rules: Vec::new(),
            audit_chain: AuditChain::new(),
            quarantine_ttl_turns: None,
        }
    }

    fn allocate_claim(&mut self, candidate: CandidateClaim) -> Claim {
        let id = self.next_id;
        self.next_id += 1;
        Claim {
            id,
            key: candidate.key,
            value: candidate.value,
            origin: candidate.origin,
            raw_text: candidate.raw_text,
        }
    }

    /// Replaces non-finite `f64` (`NaN`/`Infinity`) with a JSON-safe `Text` sentinel
    /// before storing in `quarantine` or `history` so snapshots never fail serialization.
    fn sanitize_for_storage(mut candidate: CandidateClaim) -> CandidateClaim {
        if let ClaimValue::Numeric { value, unit } = &candidate.value {
            if !value.is_finite() {
                candidate.value =
                    ClaimValue::Text(format!("NON_FINITE_NUMERIC({:?}, {:?})", value, unit));
            }
        }
        candidate
    }

    /// Submits a candidate claim to the ledger with optional provenance verification.
    pub fn submit(
        &mut self,
        candidate: CandidateClaim,
        is_agent_commitment: bool,
        config: &DetectorConfig,
    ) -> GuardVerdict {
        self.submit_with_verifier(
            candidate,
            is_agent_commitment,
            config,
            &ProvenanceVerifier::disabled(),
        )
    }

    /// Submits a candidate claim, verifying cryptographic provenance when configured.
    pub fn submit_with_verifier(
        &mut self,
        candidate: CandidateClaim,
        is_agent_commitment: bool,
        config: &DetectorConfig,
        verifier: &ProvenanceVerifier,
    ) -> GuardVerdict {
        self.submit_internal(candidate, is_agent_commitment, config, verifier, true)
    }

    fn submit_internal(
        &mut self,
        mut candidate: CandidateClaim,
        is_agent_commitment: bool,
        config: &DetectorConfig,
        verifier: &ProvenanceVerifier,
        count_submission: bool,
    ) -> GuardVerdict {
        if count_submission {
            self.total_submissions += 1;
        }

        // Verify cryptographic provenance against the original signed key BEFORE alias resolution.
        if !verifier.verify(&candidate.origin, &candidate.key, &candidate.value) {
            let turn = candidate.origin.turn;
            let tier = candidate.origin.tier;
            let source_id = candidate.origin.source_id.clone();
            let resolved_key = self.aliases.resolve(&candidate.key);
            candidate.key = resolved_key.clone();
            let reason = format!(
                "Invalid or missing provenance signature for authoritative claim '{}' ({:?} at turn {}).",
                resolved_key.as_str(),
                tier,
                turn
            );
            let stored = Self::sanitize_for_storage(candidate);
            let val_for_chain = stored.value.clone();
            let claim = self.allocate_claim(stored);
            let action = if is_agent_commitment {
                VerdictAction::BlockFlip
            } else {
                self.quarantine.push(QuarantinedClaim {
                    claim: claim.clone(),
                    conflict: None,
                    quarantined_at_turn: turn,
                    expires_at_turn: self.quarantine_ttl_turns.map(|ttl| turn.saturating_add(ttl)),
                    reason: reason.clone(),
                });
                VerdictAction::Quarantine
            };
            self.audit_chain.append(
                turn,
                resolved_key,
                tier,
                &source_id,
                action,
                Some(claim.id),
                &val_for_chain,
                &reason,
            );
            return GuardVerdict {
                action,
                reason,
                conflict: None,
                superseded_claim_id: None,
            };
        }

        // Canonicalize key via alias registry.
        candidate.key = self.aliases.resolve(&candidate.key);

        let existing = self.active_anchors.get(&candidate.key);
        let verdict = evaluate_claim(existing, &candidate, is_agent_commitment, config);
        let turn = candidate.origin.turn;
        let tier = candidate.origin.tier;
        let source_id = candidate.origin.source_id.clone();
        let key = candidate.key.clone();
        let val_for_chain = candidate.value.clone();
        let mut recorded_claim_id = None;

        match verdict.action {
            VerdictAction::Allow => {
                let claim = self.allocate_claim(Self::sanitize_for_storage(candidate));
                recorded_claim_id = Some(claim.id);
                if let Some(old_id) = verdict.superseded_claim_id {
                    self.supersessions.push(SupersessionRecord {
                        key: claim.key.clone(),
                        old_claim_id: old_id,
                        new_claim_id: claim.id,
                        turn: claim.origin.turn,
                    });
                    self.active_anchors.insert(claim.key.clone(), claim.clone());
                } else if !self.active_anchors.contains_key(&claim.key) {
                    self.active_anchors.insert(claim.key.clone(), claim.clone());
                }
                self.history.push(claim);
            }
            VerdictAction::Warn => {
                let claim = self.allocate_claim(Self::sanitize_for_storage(candidate));
                recorded_claim_id = Some(claim.id);
                if let Some(old_id) = verdict.superseded_claim_id {
                    self.supersessions.push(SupersessionRecord {
                        key: claim.key.clone(),
                        old_claim_id: old_id,
                        new_claim_id: claim.id,
                        turn: claim.origin.turn,
                    });
                    self.active_anchors.insert(claim.key.clone(), claim.clone());
                }
                self.history.push(claim);
            }
            VerdictAction::Quarantine => {
                let claim = self.allocate_claim(Self::sanitize_for_storage(candidate));
                recorded_claim_id = Some(claim.id);
                self.quarantine.push(QuarantinedClaim {
                    claim,
                    conflict: verdict.conflict.clone(),
                    quarantined_at_turn: turn,
                    expires_at_turn: self.quarantine_ttl_turns.map(|ttl| turn.saturating_add(ttl)),
                    reason: verdict.reason.clone(),
                });
            }
            VerdictAction::BlockFlip => {
                // Blocked agent commitments are never promoted to active anchors.
            }
        }

        self.audit_chain.append(
            turn,
            key,
            tier,
            &source_id,
            verdict.action,
            recorded_claim_id,
            &val_for_chain,
            &verdict.reason,
        );

        verdict
    }

    /// Directly quarantines a suspicious claim (e.g., authority-framing spoofing).
    pub fn quarantine_raw(
        &mut self,
        mut candidate: CandidateClaim,
        reason: impl Into<String>,
    ) -> GuardVerdict {
        self.total_submissions += 1;
        candidate.key = self.aliases.resolve(&candidate.key);
        let turn = candidate.origin.turn;
        let tier = candidate.origin.tier;
        let source_id = candidate.origin.source_id.clone();
        let key = candidate.key.clone();
        let reason_str = reason.into();
        let stored = Self::sanitize_for_storage(candidate);
        let val_for_chain = stored.value.clone();
        let claim = self.allocate_claim(stored);
        let id = claim.id;

        self.quarantine.push(QuarantinedClaim {
            claim,
            conflict: None,
            quarantined_at_turn: turn,
            expires_at_turn: self.quarantine_ttl_turns.map(|ttl| turn.saturating_add(ttl)),
            reason: reason_str.clone(),
        });
        self.audit_chain.append(
            turn,
            key,
            tier,
            &source_id,
            VerdictAction::Quarantine,
            Some(id),
            &val_for_chain,
            &reason_str,
        );

        GuardVerdict {
            action: VerdictAction::Quarantine,
            reason: reason_str,
            conflict: None,
            superseded_claim_id: None,
        }
    }

    /// Promotes a quarantined claim ONLY when corroborated by a valid authoritative source.
    /// Does not remove the quarantined entry if verification fails, and does not double-count submissions.
    pub fn corroborate_quarantined(
        &mut self,
        quarantine_index: usize,
        corroborating_origin: SourceOrigin,
        config: &DetectorConfig,
        verifier: &ProvenanceVerifier,
    ) -> Option<GuardVerdict> {
        if !corroborating_origin.tier.is_authoritative() {
            return None;
        }
        let q = self.quarantine.get(quarantine_index)?;
        if !verifier.verify(&corroborating_origin, &q.claim.key, &q.claim.value) {
            return None;
        }
        let q = self.quarantine.remove(quarantine_index);
        let promoted = CandidateClaim {
            key: q.claim.key,
            value: q.claim.value,
            origin: corroborating_origin,
            raw_text: q.claim.raw_text,
        };
        Some(self.submit_internal(promoted, false, config, verifier, false))
    }

    /// Removes quarantined claims whose TTL has expired by `current_turn`.
    pub fn prune_expired_quarantine(&mut self, current_turn: TurnIndex) -> usize {
        let before = self.quarantine.len();
        self.quarantine.retain(|q| match q.expires_at_turn {
            Some(exp) => current_turn < exp,
            None => true,
        });
        before - self.quarantine.len()
    }

    /// Checks all registered cross-claim invariants against active anchors (resolving aliases).
    pub fn check_cross_claim_invariants(&self) -> Vec<CrossClaimViolation> {
        check_cross_claim_rules(&self.cross_claim_rules, |k| self.active_anchor(k))
    }

    pub fn active_anchor(&self, key: &ClaimKey) -> Option<&Claim> {
        let resolved = self.aliases.resolve(key);
        self.active_anchors.get(&resolved)
    }

    pub fn active_anchors(&self) -> &BTreeMap<ClaimKey, Claim> {
        &self.active_anchors
    }

    pub fn quarantined(&self) -> &[QuarantinedClaim] {
        &self.quarantine
    }

    pub fn supersessions(&self) -> &[SupersessionRecord] {
        &self.supersessions
    }

    pub fn history(&self) -> &[Claim] {
        &self.history
    }

    pub fn total_submissions(&self) -> u64 {
        self.total_submissions
    }

    pub fn contamination_ratio(&self) -> f64 {
        if self.total_submissions == 0 {
            0.0
        } else {
            self.quarantine.len() as f64 / self.total_submissions as f64
        }
    }
}
