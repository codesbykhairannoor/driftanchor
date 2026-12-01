use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::types::{Claim, ClaimKey, ClaimValue};

/// Strips invisible zero-width and directional formatting characters to prevent
/// homoglyph/spoofing bypasses on keys and text.
pub fn sanitize_invisible_chars(input: &str) -> String {
    input
        .chars()
        .filter(|&c| {
            !matches!(
                c,
                '\u{200B}' // ZERO WIDTH SPACE
                | '\u{200C}' // ZERO WIDTH NON-JOINER
                | '\u{200D}' // ZERO WIDTH JOINER
                | '\u{200E}' // LEFT-TO-RIGHT MARK
                | '\u{200F}' // RIGHT-TO-LEFT MARK
                | '\u{FEFF}' // BOM / ZERO WIDTH NO-BREAK SPACE
                | '\u{2060}' // WORD JOINER
                | '\u{00AD}' // SOFT HYPHEN
            )
        })
        .collect()
}

/// Maps alternative key names to a single canonical `ClaimKey`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AliasRegistry {
    aliases: HashMap<ClaimKey, ClaimKey>,
}

impl AliasRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, alias: impl Into<ClaimKey>, canonical: impl Into<ClaimKey>) {
        self.aliases.insert(alias.into(), canonical.into());
    }

    pub fn resolve(&self, key: &ClaimKey) -> ClaimKey {
        self.aliases.get(key).cloned().unwrap_or_else(|| key.clone())
    }
}

/// Canonicalizes numeric `(value, unit)` pairs across compatible unit families
/// (time -> `s`, data -> `B`, currency cents -> `USD`, percent -> `%`).
pub fn normalize_numeric(value: f64, unit: Option<&str>) -> (f64, Option<String>) {
    let Some(raw_unit) = unit else {
        return (value, None);
    };
    let u = sanitize_invisible_chars(raw_unit).trim().to_lowercase();
    if u.is_empty() {
        return (value, None);
    }

    match u.as_str() {
        // Time -> canonical seconds ("s")
        "ms" | "millisecond" | "milliseconds" => (value / 1_000.0, Some("s".to_string())),
        "s" | "sec" | "secs" | "second" | "seconds" => (value, Some("s".to_string())),
        "m" | "min" | "mins" | "minute" | "minutes" => (value * 60.0, Some("s".to_string())),
        "h" | "hr" | "hrs" | "hour" | "hours" => (value * 3_600.0, Some("s".to_string())),
        "d" | "day" | "days" => (value * 86_400.0, Some("s".to_string())),

        // Data size -> canonical bytes ("B")
        "b" | "byte" | "bytes" => (value, Some("B".to_string())),
        "kb" | "kilobyte" | "kilobytes" => (value * 1_024.0, Some("B".to_string())),
        "mb" | "megabyte" | "megabytes" => (value * 1_048_576.0, Some("B".to_string())),
        "gb" | "gigabyte" | "gigabytes" => (value * 1_073_741_824.0, Some("B".to_string())),

        // Currency -> canonical major uppercase
        "cent" | "cents" => (value / 100.0, Some("USD".to_string())),
        "usd" | "$" | "dollar" | "dollars" => (value, Some("USD".to_string())),
        "eur" | "€" | "euro" | "euros" => (value, Some("EUR".to_string())),
        "gbp" | "£" => (value, Some("GBP".to_string())),

        // Percentage
        "%" | "pct" | "percent" | "percentage" => (value, Some("%".to_string())),

        // Fallback: preserve normalized lowercase unit
        other => (value, Some(other.to_string())),
    }
}

/// Cross-claim mathematical/logical invariants evaluated across active anchors.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum CrossClaimRule {
    /// Enforces `child <= parent_max` (with compatible units).
    UpperBound {
        child: ClaimKey,
        parent_max: ClaimKey,
    },
    /// Enforces `base * (1.0 - discount_pct / 100.0) == final_price` within `tolerance_ratio`.
    DiscountedPrice {
        base: ClaimKey,
        discount_pct: ClaimKey,
        final_price: ClaimKey,
        tolerance_ratio: f64,
    },
}

/// Violation of a cross-claim invariant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CrossClaimViolation {
    pub rule: CrossClaimRule,
    pub message: String,
}

fn extract_canonical_numeric(claim: &Claim) -> Option<(f64, Option<String>)> {
    match &claim.value {
        ClaimValue::Numeric { value, unit } if value.is_finite() => {
            Some(normalize_numeric(*value, unit.as_deref()))
        }
        _ => None,
    }
}

/// Evaluates all registered `CrossClaimRule`s against the current active anchors.
pub fn check_cross_claim_rules<'a, F>(
    rules: &[CrossClaimRule],
    lookup: F,
) -> Vec<CrossClaimViolation>
where
    F: Fn(&ClaimKey) -> Option<&'a Claim>,
{
    let mut violations = Vec::new();

    for rule in rules {
        match rule {
            CrossClaimRule::UpperBound { child, parent_max } => {
                if let (Some(c_claim), Some(p_claim)) = (lookup(child), lookup(parent_max)) {
                    match (
                        extract_canonical_numeric(c_claim),
                        extract_canonical_numeric(p_claim),
                    ) {
                        (Some((c_val, c_unit)), Some((p_val, p_unit))) => {
                            if c_unit != p_unit {
                                violations.push(CrossClaimViolation {
                                    rule: rule.clone(),
                                    message: format!(
                                        "Cross-claim unit mismatch: '{}' ({:?}) vs '{}' ({:?}).",
                                        child.as_str(),
                                        c_unit,
                                        parent_max.as_str(),
                                        p_unit
                                    ),
                                });
                            } else if c_val > p_val {
                                violations.push(CrossClaimViolation {
                                    rule: rule.clone(),
                                    message: format!(
                                        "Cross-claim violation: '{}' ({}) exceeds '{}' ({}).",
                                        child.as_str(),
                                        c_val,
                                        parent_max.as_str(),
                                        p_val
                                    ),
                                });
                            }
                        }
                        _ => {
                            violations.push(CrossClaimViolation {
                                rule: rule.clone(),
                                message: format!(
                                    "Cross-claim type error: '{}' and '{}' must both be finite numerics.",
                                    child.as_str(),
                                    parent_max.as_str()
                                ),
                            });
                        }
                    }
                }
            }
            CrossClaimRule::DiscountedPrice {
                base,
                discount_pct,
                final_price,
                tolerance_ratio,
            } => {
                if let (Some(b_c), Some(d_c), Some(f_c)) =
                    (lookup(base), lookup(discount_pct), lookup(final_price))
                {
                    match (
                        extract_canonical_numeric(b_c),
                        extract_canonical_numeric(d_c),
                        extract_canonical_numeric(f_c),
                    ) {
                        (Some((b_v, b_u)), Some((d_v, d_u)), Some((f_v, f_u))) => {
                            if !matches!(d_u.as_deref(), None | Some("%")) {
                                violations.push(CrossClaimViolation {
                                    rule: rule.clone(),
                                    message: format!(
                                        "Cross-claim unit error: discount '{}' has incompatible unit {:?}.",
                                        discount_pct.as_str(),
                                        d_u
                                    ),
                                });
                            } else if b_u != f_u {
                                violations.push(CrossClaimViolation {
                                    rule: rule.clone(),
                                    message: format!(
                                        "Cross-claim unit mismatch: '{}' ({:?}) vs '{}' ({:?}).",
                                        base.as_str(),
                                        b_u,
                                        final_price.as_str(),
                                        f_u
                                    ),
                                });
                            } else {
                                let expected = b_v * (1.0 - d_v / 100.0);
                                let delta = (f_v - expected).abs();
                                let allowed = expected.abs() * tolerance_ratio.max(0.0);
                                if delta > allowed {
                                    violations.push(CrossClaimViolation {
                                        rule: rule.clone(),
                                        message: format!(
                                            "Cross-claim violation: '{}' ({}) != '{}' ({}) with {}% discount (expected {}).",
                                            final_price.as_str(),
                                            f_v,
                                            base.as_str(),
                                            b_v,
                                            d_v,
                                            expected
                                        ),
                                    });
                                }
                            }
                        }
                        _ => {
                            violations.push(CrossClaimViolation {
                                rule: rule.clone(),
                                message: "Cross-claim type error: DiscountedPrice operands must be finite numerics.".to_string(),
                            });
                        }
                    }
                }
            }
        }
    }

    violations
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::{AuthorityTier, SourceOrigin};

    fn make_claim(id: u64, key: &str, value: ClaimValue) -> Claim {
        Claim {
            id,
            key: ClaimKey::new(key),
            value,
            origin: SourceOrigin::new(AuthorityTier::SystemAxiom, "sys", 1),
            raw_text: None,
        }
    }

    #[test]
    fn unit_conversions_work_across_families() {
        assert_eq!(normalize_numeric(2.0, Some("hours")), (7200.0, Some("s".into())));
        assert_eq!(normalize_numeric(120.0, Some("minutes")), (7200.0, Some("s".into())));
        assert_eq!(normalize_numeric(5000.0, Some("cents")), (50.0, Some("USD".into())));
        assert_eq!(normalize_numeric(1.0, Some("MB")), (1_048_576.0, Some("B".into())));
    }

    #[test]
    fn cross_claim_flags_unit_mismatch_instead_of_ignoring() {
        let c1 = make_claim(1, "child", ClaimValue::numeric(10.0, Some("EUR")));
        let c2 = make_claim(2, "parent", ClaimValue::numeric(100.0, Some("USD")));
        let rules = vec![CrossClaimRule::UpperBound {
            child: ClaimKey::new("child"),
            parent_max: ClaimKey::new("parent"),
        }];
        let violations = check_cross_claim_rules(&rules, |k| {
            if k == &c1.key {
                Some(&c1)
            } else if k == &c2.key {
                Some(&c2)
            } else {
                None
            }
        });
        assert_eq!(violations.len(), 1);
        assert!(violations[0].message.contains("unit mismatch"));
    }
}
