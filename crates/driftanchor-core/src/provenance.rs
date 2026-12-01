use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::authority::{AuthorityTier, SourceOrigin};
use crate::policy::VerdictAction;
use crate::types::{ClaimId, ClaimKey, ClaimValue, TurnIndex};

type HmacSha256 = Hmac<Sha256>;

/// Verifies cryptographic HMAC-SHA256 signatures on authoritative claims
/// to prevent forged `SystemAxiom` or `VerifiedTool` origins in session history.
#[derive(Debug, Clone, Default)]
pub struct ProvenanceVerifier {
    secret: Option<Vec<u8>>,
    pub require_signed_authoritative: bool,
}

impl ProvenanceVerifier {
    pub fn disabled() -> Self {
        Self {
            secret: None,
            require_signed_authoritative: false,
        }
    }

    pub fn with_secret(secret: impl Into<Vec<u8>>, require_signed_authoritative: bool) -> Self {
        Self {
            secret: Some(secret.into()),
            require_signed_authoritative,
        }
    }

    /// Canonical length-prefixed JSON tuple encoding (prevents cross-field `|` replay).
    /// Returns `None` if `value` contains non-finite floats that cannot be serialized.
    fn canonical_payload(
        origin: &SourceOrigin,
        key: &ClaimKey,
        value: &ClaimValue,
    ) -> Option<Vec<u8>> {
        serde_json::to_vec(&(
            origin.tier,
            &origin.source_id,
            origin.turn,
            key.as_str(),
            value,
        ))
        .ok()
    }

    pub fn sign(&self, origin: &SourceOrigin, key: &ClaimKey, value: &ClaimValue) -> Option<String> {
        let secret = self.secret.as_ref()?;
        let payload = Self::canonical_payload(origin, key, value)?;
        let mut mac = HmacSha256::new_from_slice(secret).ok()?;
        mac.update(&payload);
        Some(hex::encode(mac.finalize().into_bytes()))
    }

    pub fn verify(&self, origin: &SourceOrigin, key: &ClaimKey, value: &ClaimValue) -> bool {
        if !self.require_signed_authoritative || !origin.tier.is_authoritative() {
            return true;
        }
        let Some(secret) = self.secret.as_ref() else {
            return false;
        };
        let Some(sig_hex) = origin.signature.as_deref() else {
            return false;
        };
        let Ok(sig_bytes) = hex::decode(sig_hex) else {
            return false;
        };
        let Some(payload) = Self::canonical_payload(origin, key, value) else {
            return false;
        };
        let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
            return false;
        };
        mac.update(&payload);
        mac.verify_slice(&sig_bytes).is_ok()
    }
}

/// Tamper-evident SHA-256 hash-chain entry for session auditability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainEntry {
    pub seq: u64,
    pub turn: TurnIndex,
    pub key: ClaimKey,
    pub tier: AuthorityTier,
    pub source_id: String,
    pub action: VerdictAction,
    pub claim_id: Option<ClaimId>,
    pub value_digest: String,
    pub reason_digest: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Append-only SHA-256 hash chain over all ledger verdicts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditChain {
    entries: Vec<AuditChainEntry>,
}

impl Default for AuditChain {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditChain {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn digest_value(value: &ClaimValue) -> String {
        let mut hasher = Sha256::new();
        match serde_json::to_vec(value) {
            Ok(bytes) => hasher.update(&bytes),
            Err(_) => hasher.update(format!("NON_FINITE:{:?}", value).as_bytes()),
        }
        hex::encode(hasher.finalize())
    }

    pub fn digest_str(s: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(s.as_bytes());
        hex::encode(hasher.finalize())
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_hash(
        seq: u64,
        turn: TurnIndex,
        key: &ClaimKey,
        tier: AuthorityTier,
        source_id: &str,
        action: VerdictAction,
        claim_id: Option<ClaimId>,
        value_digest: &str,
        reason_digest: &str,
        prev_hash: &str,
    ) -> String {
        let payload = serde_json::to_vec(&(
            seq,
            turn,
            key.as_str(),
            tier,
            source_id,
            action,
            claim_id,
            value_digest,
            reason_digest,
            prev_hash,
        ))
        .unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(&payload);
        hex::encode(hasher.finalize())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        turn: TurnIndex,
        key: ClaimKey,
        tier: AuthorityTier,
        source_id: &str,
        action: VerdictAction,
        claim_id: Option<ClaimId>,
        value: &ClaimValue,
        reason: &str,
    ) {
        let seq = self.entries.len() as u64 + 1;
        let prev_hash = self
            .entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| "0".repeat(64));
        let value_digest = Self::digest_value(value);
        let reason_digest = Self::digest_str(reason);
        let entry_hash = Self::compute_hash(
            seq,
            turn,
            &key,
            tier,
            source_id,
            action,
            claim_id,
            &value_digest,
            &reason_digest,
            &prev_hash,
        );
        self.entries.push(AuditChainEntry {
            seq,
            turn,
            key,
            tier,
            source_id: source_id.to_string(),
            action,
            claim_id,
            value_digest,
            reason_digest,
            prev_hash,
            entry_hash,
        });
    }

    /// Verifies that no entry in the chain has been modified, reordered, or deleted.
    pub fn verify_chain(&self) -> bool {
        let mut expected_prev = "0".repeat(64);
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.seq != idx as u64 + 1 || entry.prev_hash != expected_prev {
                return false;
            }
            let recomputed = Self::compute_hash(
                entry.seq,
                entry.turn,
                &entry.key,
                entry.tier,
                &entry.source_id,
                entry.action,
                entry.claim_id,
                &entry.value_digest,
                &entry.reason_digest,
                &entry.prev_hash,
            );
            if entry.entry_hash != recomputed {
                return false;
            }
            expected_prev = entry.entry_hash.clone();
        }
        true
    }

    pub fn entries(&self) -> &[AuditChainEntry] {
        &self.entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_rejects_cross_field_delimiter_replay() {
        let verifier = ProvenanceVerifier::with_secret(b"secret", true);
        let origin_a = SourceOrigin::new(AuthorityTier::VerifiedTool, "tool|1", 2);
        let key_a = ClaimKey::new("k");
        let val = ClaimValue::Boolean(true);
        let sig_a = verifier.sign(&origin_a, &key_a, &val).unwrap();

        // Attempt replay with shifted `|` boundary
        let origin_b = SourceOrigin::new(AuthorityTier::VerifiedTool, "tool", 1).with_signature(sig_a);
        let key_b = ClaimKey::new("2|k");
        assert!(!verifier.verify(&origin_b, &key_b, &val));
    }
}
