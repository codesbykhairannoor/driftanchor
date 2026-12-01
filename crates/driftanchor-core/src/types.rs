use serde::{Deserialize, Serialize};

use crate::authority::SourceOrigin;
use crate::normalizer::sanitize_invisible_chars;

pub type ClaimId = u64;
pub type TurnIndex = u32;

/// Canonical key identifying the subject/entity/constraint of a claim.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ClaimKey(String);

impl ClaimKey {
    /// Normalizes a raw key into a canonical lowercase, trimmed identifier,
    /// stripping invisible zero-width characters.
    pub fn new(raw: impl AsRef<str>) -> Self {
        let sanitized = sanitize_invisible_chars(raw.as_ref());
        let normalized = sanitized
            .trim()
            .to_lowercase()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join("_");
        Self(normalized)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for ClaimKey {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for ClaimKey {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

/// Typed claim payload for deterministic drift & polarity comparison.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum ClaimValue {
    /// Boolean / polarity assertion (e.g. allowed=true vs forbidden=false).
    Boolean(bool),
    /// Numeric value with optional unit (e.g. 5000.0 USD, 30 days, 0.95 ratio).
    Numeric {
        value: f64,
        #[serde(default)]
        unit: Option<String>,
    },
    /// Categorical or factual text assertion.
    Text(String),
}

impl ClaimValue {
    pub fn numeric(value: f64, unit: Option<impl Into<String>>) -> Self {
        Self::Numeric {
            value,
            unit: unit.map(Into::into),
        }
    }

    pub fn text(value: impl Into<String>) -> Self {
        Self::Text(value.into())
    }
}

/// Input claim submitted for evaluation before ledger assignment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateClaim {
    pub key: ClaimKey,
    pub value: ClaimValue,
    pub origin: SourceOrigin,
    #[serde(default)]
    pub raw_text: Option<String>,
}

impl CandidateClaim {
    pub fn new(key: impl Into<ClaimKey>, value: ClaimValue, origin: SourceOrigin) -> Self {
        Self {
            key: key.into(),
            value,
            origin,
            raw_text: None,
        }
    }

    pub fn with_raw_text(mut self, raw: impl Into<String>) -> Self {
        self.raw_text = Some(raw.into());
        self
    }
}

/// Persisted claim inside the session ledger.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Claim {
    pub id: ClaimId,
    pub key: ClaimKey,
    pub value: ClaimValue,
    pub origin: SourceOrigin,
    #[serde(default)]
    pub raw_text: Option<String>,
}
