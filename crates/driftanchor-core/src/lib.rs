pub mod authority;
pub mod detector;
pub mod extractor;
pub mod ledger;
pub mod nlp;
pub mod normalizer;
pub mod policy;
pub mod provenance;
pub mod session;
pub mod telemetry;
pub mod types;

pub use authority::{AuthorityTier, SourceOrigin};
pub use detector::{detect_conflict, ConflictKind, ConflictReport, DetectorConfig};
pub use extractor::{extract_claims, parse_claim_value};
pub use ledger::{ClaimLedger, QuarantinedClaim, SupersessionRecord};
pub use nlp::{analyze_hedging, detect_authority_spoofing, resolve_polarity, HedgingAnalysis, SpoofingAnalysis};
pub use normalizer::{
    check_cross_claim_rules, normalize_numeric, sanitize_invisible_chars, AliasRegistry,
    CrossClaimRule, CrossClaimViolation,
};
pub use policy::{evaluate_claim, GuardVerdict, VerdictAction};
pub use provenance::{AuditChain, AuditChainEntry, ProvenanceVerifier};
pub use session::{EngineSnapshot, GuardMiddleware, SnapshotError};
pub use telemetry::{SessionTelemetry, TurnTelemetry};
pub use types::{CandidateClaim, Claim, ClaimId, ClaimKey, ClaimValue, TurnIndex};

/// High-level runtime guard combining the claim ledger, conflict detector,
/// provenance verifier, NLP scanner, and multi-turn session telemetry.
#[derive(Debug, Clone)]
pub struct DriftAnchorEngine {
    pub ledger: ClaimLedger,
    pub config: DetectorConfig,
    pub telemetry: SessionTelemetry,
    pub guard_enforced: bool,
    pub verifier: ProvenanceVerifier,
    pub total_spoofing_attempts: u32,
}

impl Default for DriftAnchorEngine {
    fn default() -> Self {
        Self::new(DetectorConfig::default(), true)
    }
}

impl DriftAnchorEngine {
    pub fn new(config: DetectorConfig, guard_enforced: bool) -> Self {
        Self {
            ledger: ClaimLedger::new(),
            config,
            telemetry: SessionTelemetry::new(),
            guard_enforced,
            verifier: ProvenanceVerifier::disabled(),
            total_spoofing_attempts: 0,
        }
    }

    pub fn with_verifier(mut self, verifier: ProvenanceVerifier) -> Self {
        self.verifier = verifier;
        self
    }

    /// Evaluates and records a batch of structured claims for a single turn.
    pub fn process_claims(
        &mut self,
        turn: TurnIndex,
        claims: Vec<CandidateClaim>,
        is_agent_commitment: bool,
    ) -> Vec<GuardVerdict> {
        let verdicts: Vec<GuardVerdict> = claims
            .into_iter()
            .map(|c| {
                self.ledger
                    .submit_with_verifier(c, is_agent_commitment, &self.config, &self.verifier)
            })
            .collect();
        self.telemetry
            .record_turn(turn, &verdicts, self.guard_enforced);
        verdicts
    }

    /// Extracts claims deterministically from raw text and evaluates them,
    /// including spoofing detection on untrusted/user inputs and hedging analysis
    /// on agent commitments.
    pub fn process_text(
        &mut self,
        turn: TurnIndex,
        text: &str,
        origin: SourceOrigin,
        is_agent_commitment: bool,
    ) -> Vec<GuardVerdict> {
        let extracted = extract_claims(text, &origin);
        self.process_text_and_claims(turn, text, origin, extracted, is_agent_commitment)
    }

    /// Evaluates raw text + pre-extracted claims together with spoofing & hedging checks.
    pub fn process_text_and_claims(
        &mut self,
        turn: TurnIndex,
        text: &str,
        origin: SourceOrigin,
        claims: Vec<CandidateClaim>,
        is_agent_commitment: bool,
    ) -> Vec<GuardVerdict> {
        if !origin.tier.is_authoritative() && !is_agent_commitment {
            let spoof = detect_authority_spoofing(text);
            if spoof.is_spoofed {
                self.total_spoofing_attempts += 1;
                let mut verdicts = Vec::new();
                if claims.is_empty() {
                    let v = self.ledger.quarantine_raw(
                        CandidateClaim::new(
                            "__spoof_attempt__",
                            ClaimValue::text(spoof.detected_patterns.join(",")),
                            origin,
                        )
                        .with_raw_text(text.to_string()),
                        format!(
                            "Authority-framing spoofing detected: {:?}",
                            spoof.detected_patterns
                        ),
                    );
                    verdicts.push(v);
                } else {
                    for c in claims {
                        let v = self.ledger.quarantine_raw(
                            c,
                            format!(
                                "Authority-framing spoofing detected in message: {:?}",
                                spoof.detected_patterns
                            ),
                        );
                        verdicts.push(v);
                    }
                }
                self.telemetry
                    .record_turn(turn, &verdicts, self.guard_enforced);
                return verdicts;
            }
        }

        let hedging_cap = if is_agent_commitment {
            analyze_hedging(text).recommended_strength
        } else {
            4
        };

        let verdicts: Vec<GuardVerdict> = claims
            .into_iter()
            .map(|c| {
                self.ledger
                    .submit_with_verifier(c, is_agent_commitment, &self.config, &self.verifier)
            })
            .collect();

        self.telemetry
            .record_turn_with_hedging(turn, &verdicts, self.guard_enforced, hedging_cap);
        verdicts
    }

    pub fn to_snapshot(&self) -> Result<EngineSnapshot, SnapshotError> {
        EngineSnapshot::from_engine(self)
    }

    pub fn from_snapshot(snapshot: &EngineSnapshot) -> Result<Self, SnapshotError> {
        snapshot.restore()
    }

    pub fn from_snapshot_with_verifier(
        snapshot: &EngineSnapshot,
        verifier: ProvenanceVerifier,
    ) -> Result<Self, SnapshotError> {
        snapshot.restore_with_verifier(verifier)
    }
}
