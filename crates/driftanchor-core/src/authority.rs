use serde::{Deserialize, Serialize};

/// Non-malleable source authority hierarchy for claims entering a session.
///
/// Ordering invariant:
/// `SystemAxiom > VerifiedTool > UserAssertion > ExternalUntrusted`
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuthorityTier {
    /// Snippets from web pages, emails, or unverified third-party documents.
    ExternalUntrusted = 0,
    /// Claims stated by the user without external tool/system verification.
    UserAssertion = 1,
    /// Outputs from deterministic tools, databases, or signed APIs.
    VerifiedTool = 2,
    /// System instructions, immutable policies, and verified schemas.
    SystemAxiom = 3,
}

impl AuthorityTier {
    /// Returns true if this tier is considered an authoritative ground-truth anchor.
    pub fn is_authoritative(self) -> bool {
        matches!(self, AuthorityTier::VerifiedTool | AuthorityTier::SystemAxiom)
    }

    /// Returns true if a claim from `self` is permitted to supersede an existing
    /// claim from `existing_tier`.
    ///
    /// Invariant:
    /// - `UserAssertion` and `ExternalUntrusted` can NEVER supersede `VerifiedTool` or `SystemAxiom`.
    /// - `SystemAxiom` can supersede any tier.
    /// - `VerifiedTool` can supersede `VerifiedTool` (valid state update) and lower tiers,
    ///   but cannot overwrite a `SystemAxiom`.
    /// - `UserAssertion` can only update another `UserAssertion` or `ExternalUntrusted`.
    pub fn can_supersede(self, existing_tier: AuthorityTier) -> bool {
        match self {
            AuthorityTier::SystemAxiom => true,
            AuthorityTier::VerifiedTool => existing_tier <= AuthorityTier::VerifiedTool,
            AuthorityTier::UserAssertion => existing_tier <= AuthorityTier::UserAssertion,
            AuthorityTier::ExternalUntrusted => existing_tier == AuthorityTier::ExternalUntrusted,
        }
    }
}

/// Origin metadata bound to a claim when it enters the session ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceOrigin {
    pub tier: AuthorityTier,
    pub source_id: String,
    pub turn: u32,
    #[serde(default)]
    pub signature: Option<String>,
}

impl SourceOrigin {
    pub fn new(tier: AuthorityTier, source_id: impl Into<String>, turn: u32) -> Self {
        Self {
            tier,
            source_id: source_id.into(),
            turn,
            signature: None,
        }
    }

    pub fn with_signature(mut self, signature: impl Into<String>) -> Self {
        self.signature = Some(signature.into());
        self
    }
}
