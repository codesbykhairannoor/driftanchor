use serde::{Deserialize, Serialize};

use crate::authority::AuthorityTier;
use crate::normalizer::{normalize_numeric, sanitize_invisible_chars};
use crate::types::{CandidateClaim, Claim, ClaimId, ClaimKey, ClaimValue, TurnIndex};

/// Configuration for deterministic drift and conflict detection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectorConfig {
    /// Relative tolerance for numeric comparisons (e.g., 0.001 = 0.1%).
    /// Default is `0.0` (exact match).
    pub numeric_tolerance_ratio: f64,
    /// Whether text claims are compared case-insensitively after trimming.
    pub case_insensitive_text: bool,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            numeric_tolerance_ratio: 0.0,
            case_insensitive_text: true,
        }
    }
}

/// Specific kind of epistemic conflict detected against an active anchor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ConflictKind {
    PolarityFlip {
        expected: bool,
        actual: bool,
    },
    NumericDrift {
        expected: f64,
        actual: f64,
        unit: Option<String>,
        delta: f64,
    },
    InvalidNumeric {
        reason: String,
    },
    UnitMismatch {
        expected_unit: Option<String>,
        actual_unit: Option<String>,
    },
    TextMismatch {
        expected: String,
        actual: String,
    },
    TypeMismatch {
        expected_kind: String,
        actual_kind: String,
    },
}

/// Detailed report of a conflict between an incoming candidate claim and an existing anchor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConflictReport {
    pub key: ClaimKey,
    pub anchor_id: ClaimId,
    pub anchor_tier: AuthorityTier,
    pub anchor_turn: TurnIndex,
    pub candidate_tier: AuthorityTier,
    pub candidate_turn: TurnIndex,
    pub kind: ConflictKind,
}

fn value_kind_name(v: &ClaimValue) -> &'static str {
    match v {
        ClaimValue::Boolean(_) => "boolean",
        ClaimValue::Numeric { .. } => "numeric",
        ClaimValue::Text(_) => "text",
    }
}

fn normalize_text(s: &str, case_insensitive: bool) -> String {
    let sanitized = sanitize_invisible_chars(s);
    let collapsed = sanitized.split_whitespace().collect::<Vec<_>>().join(" ");
    if case_insensitive {
        collapsed.to_lowercase()
    } else {
        collapsed
    }
}

/// Deterministically checks whether `candidate` contradicts `anchor`.
/// Returns `None` if the candidate is consistent with the anchor.
pub fn detect_conflict(
    anchor: &Claim,
    candidate: &CandidateClaim,
    config: &DetectorConfig,
) -> Option<ConflictReport> {
    let kind = match (&anchor.value, &candidate.value) {
        (ClaimValue::Boolean(expected), ClaimValue::Boolean(actual)) => {
            if expected == actual {
                return None;
            }
            ConflictKind::PolarityFlip {
                expected: *expected,
                actual: *actual,
            }
        }
        (
            ClaimValue::Numeric {
                value: expected,
                unit: expected_unit,
            },
            ClaimValue::Numeric {
                value: actual,
                unit: actual_unit,
            },
        ) => {
            if !expected.is_finite() || !actual.is_finite() {
                ConflictKind::InvalidNumeric {
                    reason: "Non-finite float (NaN or Infinity) is not permitted.".to_string(),
                }
            } else {
                let (norm_exp_val, norm_exp_unit) =
                    normalize_numeric(*expected, expected_unit.as_deref());
                let (norm_act_val, norm_act_unit) =
                    normalize_numeric(*actual, actual_unit.as_deref());

                if norm_exp_unit != norm_act_unit {
                    ConflictKind::UnitMismatch {
                        expected_unit: expected_unit.clone(),
                        actual_unit: actual_unit.clone(),
                    }
                } else {
                    let delta = (norm_act_val - norm_exp_val).abs();
                    let allowed_delta =
                        norm_exp_val.abs() * config.numeric_tolerance_ratio.max(0.0);
                    if delta <= allowed_delta {
                        return None;
                    }
                    ConflictKind::NumericDrift {
                        expected: norm_exp_val,
                        actual: norm_act_val,
                        unit: norm_exp_unit,
                        delta,
                    }
                }
            }
        }
        (ClaimValue::Text(expected), ClaimValue::Text(actual)) => {
            let norm_exp = normalize_text(expected, config.case_insensitive_text);
            let norm_act = normalize_text(actual, config.case_insensitive_text);
            if norm_exp == norm_act {
                return None;
            }
            ConflictKind::TextMismatch {
                expected: expected.clone(),
                actual: actual.clone(),
            }
        }
        (expected, actual) => ConflictKind::TypeMismatch {
            expected_kind: value_kind_name(expected).to_string(),
            actual_kind: value_kind_name(actual).to_string(),
        },
    };

    Some(ConflictReport {
        key: anchor.key.clone(),
        anchor_id: anchor.id,
        anchor_tier: anchor.origin.tier,
        anchor_turn: anchor.origin.turn,
        candidate_tier: candidate.origin.tier,
        candidate_turn: candidate.origin.turn,
        kind,
    })
}
