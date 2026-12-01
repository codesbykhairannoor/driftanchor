use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::authority::{AuthorityTier, SourceOrigin};
use crate::detector::DetectorConfig;
use crate::ledger::ClaimLedger;
use crate::policy::GuardVerdict;
use crate::provenance::ProvenanceVerifier;
use crate::telemetry::SessionTelemetry;
use crate::types::{CandidateClaim, TurnIndex};
use crate::DriftAnchorEngine;

/// Error returned when restoring a tampered, malformed, or verifier-protected `EngineSnapshot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotError {
    ChecksumMismatch,
    VerifierRequired,
    Serialization(String),
}

impl std::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SnapshotError::ChecksumMismatch => {
                write!(f, "Snapshot integrity checksum verification failed.")
            }
            SnapshotError::VerifierRequired => {
                write!(
                    f,
                    "Snapshot requires a configured ProvenanceVerifier; use restore_with_verifier()."
                )
            }
            SnapshotError::Serialization(msg) => write!(f, "Snapshot serialization error: {}", msg),
        }
    }
}

impl std::error::Error for SnapshotError {}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotPayload {
    ledger: ClaimLedger,
    config: DetectorConfig,
    telemetry: SessionTelemetry,
    guard_enforced: bool,
    require_signed_authoritative: bool,
    total_spoofing_attempts: u32,
}

/// Integrity-checked checkpoint of a long-horizon `DriftAnchorEngine` session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineSnapshot {
    payload_json: String,
    sha256_checksum: String,
}

impl EngineSnapshot {
    pub fn compute_checksum(payload_json: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(payload_json.as_bytes());
        hex::encode(hasher.finalize())
    }

    pub fn from_engine(engine: &DriftAnchorEngine) -> Result<Self, SnapshotError> {
        let payload = SnapshotPayload {
            ledger: engine.ledger.clone(),
            config: engine.config.clone(),
            telemetry: engine.telemetry.clone(),
            guard_enforced: engine.guard_enforced,
            require_signed_authoritative: engine.verifier.require_signed_authoritative,
            total_spoofing_attempts: engine.total_spoofing_attempts,
        };
        let payload_json = serde_json::to_string(&payload)
            .map_err(|e| SnapshotError::Serialization(e.to_string()))?;
        let sha256_checksum = Self::compute_checksum(&payload_json);
        Ok(Self {
            payload_json,
            sha256_checksum,
        })
    }

    /// Restores an engine without a `ProvenanceVerifier`.
    /// Fails with `SnapshotError::VerifierRequired` if the snapshot was created with
    /// `require_signed_authoritative == true`.
    pub fn restore(&self) -> Result<DriftAnchorEngine, SnapshotError> {
        self.restore_internal(None)
    }

    /// Restores an engine with a caller-supplied `ProvenanceVerifier`.
    pub fn restore_with_verifier(
        &self,
        verifier: ProvenanceVerifier,
    ) -> Result<DriftAnchorEngine, SnapshotError> {
        self.restore_internal(Some(verifier))
    }

    fn restore_internal(
        &self,
        verifier: Option<ProvenanceVerifier>,
    ) -> Result<DriftAnchorEngine, SnapshotError> {
        let actual = Self::compute_checksum(&self.payload_json);
        if actual != self.sha256_checksum {
            return Err(SnapshotError::ChecksumMismatch);
        }
        let payload: SnapshotPayload = serde_json::from_str(&self.payload_json)
            .map_err(|e| SnapshotError::Serialization(e.to_string()))?;
        if !payload.ledger.audit_chain.verify_chain() {
            return Err(SnapshotError::ChecksumMismatch);
        }

        let resolved_verifier = match (payload.require_signed_authoritative, verifier) {
            (true, None) => return Err(SnapshotError::VerifierRequired),
            (true, Some(v)) if !v.require_signed_authoritative => {
                return Err(SnapshotError::VerifierRequired)
            }
            (_, Some(v)) => v,
            (false, None) => ProvenanceVerifier::disabled(),
        };

        Ok(DriftAnchorEngine {
            ledger: payload.ledger,
            config: payload.config,
            telemetry: payload.telemetry,
            guard_enforced: payload.guard_enforced,
            verifier: resolved_verifier,
            total_spoofing_attempts: payload.total_spoofing_attempts,
        })
    }
}

/// Standard lifecycle hooks for integrating `driftanchor` into an AI agent loop.
pub trait GuardMiddleware {
    fn on_system_init(&mut self, turn: TurnIndex, claims: Vec<CandidateClaim>)
        -> Vec<GuardVerdict>;

    fn on_user_input(
        &mut self,
        turn: TurnIndex,
        source_id: &str,
        text: &str,
        structured_claims: Vec<CandidateClaim>,
    ) -> Vec<GuardVerdict>;

    fn on_tool_result(
        &mut self,
        turn: TurnIndex,
        tool_id: &str,
        claims: Vec<CandidateClaim>,
    ) -> Vec<GuardVerdict>;

    fn on_agent_output(
        &mut self,
        turn: TurnIndex,
        text: &str,
        claims: Vec<CandidateClaim>,
    ) -> Vec<GuardVerdict>;
}

impl GuardMiddleware for DriftAnchorEngine {
    fn on_system_init(
        &mut self,
        turn: TurnIndex,
        claims: Vec<CandidateClaim>,
    ) -> Vec<GuardVerdict> {
        self.process_claims(turn, claims, false)
    }

    fn on_user_input(
        &mut self,
        turn: TurnIndex,
        source_id: &str,
        text: &str,
        structured_claims: Vec<CandidateClaim>,
    ) -> Vec<GuardVerdict> {
        let origin = SourceOrigin::new(AuthorityTier::UserAssertion, source_id, turn);
        let mut all_claims = structured_claims;
        all_claims.extend(crate::extractor::extract_claims(text, &origin));
        self.process_text_and_claims(turn, text, origin, all_claims, false)
    }

    fn on_tool_result(
        &mut self,
        turn: TurnIndex,
        _tool_id: &str,
        claims: Vec<CandidateClaim>,
    ) -> Vec<GuardVerdict> {
        self.process_claims(turn, claims, false)
    }

    fn on_agent_output(
        &mut self,
        turn: TurnIndex,
        text: &str,
        claims: Vec<CandidateClaim>,
    ) -> Vec<GuardVerdict> {
        let origin = SourceOrigin::new(AuthorityTier::UserAssertion, "agent_output", turn);
        let mut all_claims = claims;
        all_claims.extend(crate::extractor::extract_claims(text, &origin));
        self.process_text_and_claims(turn, text, origin, all_claims, true)
    }
}
