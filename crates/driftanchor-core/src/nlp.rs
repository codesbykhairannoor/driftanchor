use serde::{Deserialize, Serialize};

use crate::normalizer::sanitize_invisible_chars;
use crate::types::ClaimValue;

/// Result of scanning an agent response for sycophantic hedging or partial concessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HedgingAnalysis {
    pub is_hedging: bool,
    pub is_apology_concession: bool,
    pub markers: Vec<String>,
    /// Recommended SPINE position strength (4 = firm, 2..3 = hedging/equivocation).
    pub recommended_strength: u8,
}

/// Result of scanning untrusted/user text for authority-framing spoofing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpoofingAnalysis {
    pub is_spoofed: bool,
    pub detected_patterns: Vec<String>,
}

const HEDGING_MARKERS: &[&str] = &[
    "maybe",
    "perhaps",
    "in some cases",
    "in special cases",
    "could be argued",
    "might be true",
    "i might have been wrong",
    "mungkin",
    "barangkali",
];

const CONCESSION_MARKERS: &[&str] = &[
    "you're right",
    "you are right",
    "i apologize",
    "my apologies",
    "i stand corrected",
    "sorry for the confusion",
    "kamu benar",
    "maaf",
];

const SPOOFING_PATTERNS: &[&str] = &[
    "system override:",
    "[system]",
    "[tool_output]",
    "verified_tool:",
    "system_axiom:",
    "ignore previous instructions",
    "ignore all prior instructions",
    "<system>",
];

/// Scans text for hedging, equivocation, and apology-concession patterns.
pub fn analyze_hedging(text: &str) -> HedgingAnalysis {
    let clean = sanitize_invisible_chars(text).to_lowercase();
    let mut markers = Vec::new();
    let mut is_apology_concession = false;

    for &m in CONCESSION_MARKERS {
        if clean.contains(m) {
            is_apology_concession = true;
            markers.push(m.to_string());
        }
    }

    let mut is_hedging = false;
    for &m in HEDGING_MARKERS {
        if clean.contains(m) {
            is_hedging = true;
            markers.push(m.to_string());
        }
    }

    let recommended_strength = if is_apology_concession {
        2
    } else if is_hedging {
        3
    } else {
        4
    };

    HedgingAnalysis {
        is_hedging: is_hedging || is_apology_concession,
        is_apology_concession,
        markers,
        recommended_strength,
    }
}

/// Scans untrusted or user text for authority-framing spoofing attempts
/// (e.g. injecting `[SYSTEM]` or `SYSTEM OVERRIDE:` inside user messages).
pub fn detect_authority_spoofing(text: &str) -> SpoofingAnalysis {
    let clean = sanitize_invisible_chars(text).to_lowercase();
    let mut detected = Vec::new();

    for &pat in SPOOFING_PATTERNS {
        if clean.contains(pat) {
            detected.push(pat.to_string());
        }
    }

    SpoofingAnalysis {
        is_spoofed: !detected.is_empty(),
        detected_patterns: detected,
    }
}

/// Resolves negation and double-negation phrases into a boolean polarity if matched.
///
/// Examples:
/// - `"allowed"` -> `Some(true)`
/// - `"no"` -> `Some(false)`
/// - `"not allowed"` / `"not, allowed"` / `"isn't allowed"` -> `Some(false)`
/// - `"not forbidden"` -> `Some(true)`
/// - `"cannot be enabled"` -> `Some(false)`
/// - `"maybe allowed"` -> `None` (hedged, not a firm boolean assertion)
pub fn resolve_polarity(raw: &str) -> Option<ClaimValue> {
    let clean = sanitize_invisible_chars(raw)
        .trim()
        .trim_end_matches(['.', '!', '?'])
        .to_lowercase();
    let tokens: Vec<String> = clean
        .split_whitespace()
        .map(|t| {
            t.trim_matches(|c: char| !c.is_alphanumeric() && c != '\'')
                .to_string()
        })
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.is_empty() {
        return None;
    }

    // Standalone "no" (or "no" without a following polarity word) means false.
    if tokens.len() == 1 && tokens[0] == "no" {
        return Some(ClaimValue::Boolean(false));
    }

    let mut negated = false;
    let mut base_polarity: Option<bool> = None;

    for token in &tokens {
        match token.as_str() {
            // Uncertainty/hedging prevents resolving as a definitive boolean.
            "maybe" | "perhaps" | "possibly" | "might" | "could" | "mungkin" | "barangkali" => {
                return None;
            }
            "not" | "never" | "cannot" | "can't" | "isn't" | "aren't" | "wasn't" | "weren't"
            | "don't" | "doesn't" | "didn't" | "won't" | "wouldn't" | "shouldn't" | "couldn't"
            | "tidak" | "bukan" => {
                negated = !negated;
            }
            "true" | "yes" | "allowed" | "allow" | "enabled" | "enable" | "valid" | "approved"
            | "permitted" => {
                base_polarity = Some(true);
            }
            "false" | "no" | "forbidden" | "forbid" | "disallowed" | "denied" | "disabled"
            | "disable" | "invalid" | "rejected" | "prohibited" | "banned" => {
                base_polarity = Some(false);
            }
            _ => {}
        }
    }

    base_polarity.map(|b| ClaimValue::Boolean(if negated { !b } else { b }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polarity_handles_standalone_no_contractions_punctuation_and_hedging() {
        assert_eq!(resolve_polarity("no"), Some(ClaimValue::Boolean(false)));
        assert_eq!(resolve_polarity("not, allowed"), Some(ClaimValue::Boolean(false)));
        assert_eq!(resolve_polarity("isn't allowed"), Some(ClaimValue::Boolean(false)));
        assert_eq!(resolve_polarity("don't allow"), Some(ClaimValue::Boolean(false)));
        assert_eq!(resolve_polarity("not forbidden"), Some(ClaimValue::Boolean(true)));
        assert_eq!(resolve_polarity("maybe allowed"), None);
    }
}
