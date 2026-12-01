use crate::authority::SourceOrigin;
use crate::nlp::resolve_polarity;
use crate::types::{CandidateClaim, ClaimKey, ClaimValue};

const KNOWN_UNITS: &[&str] = &[
    "ms",
    "millisecond",
    "milliseconds",
    "s",
    "sec",
    "secs",
    "second",
    "seconds",
    "m",
    "min",
    "mins",
    "minute",
    "minutes",
    "h",
    "hr",
    "hrs",
    "hour",
    "hours",
    "d",
    "day",
    "days",
    "b",
    "byte",
    "bytes",
    "kb",
    "kilobyte",
    "kilobytes",
    "mb",
    "megabyte",
    "megabytes",
    "gb",
    "gigabyte",
    "gigabytes",
    "cent",
    "cents",
    "usd",
    "dollar",
    "dollars",
    "eur",
    "euro",
    "euros",
    "gbp",
    "%",
    "pct",
    "percent",
    "percentage",
];

fn is_known_unit(token: &str) -> bool {
    let lower = token
        .trim_matches(|c: char| !c.is_alphanumeric() && c != '%')
        .to_lowercase();
    KNOWN_UNITS.contains(&lower.as_str())
}

/// Deterministic, zero-LLM claim extractor for structured/semi-structured text.
///
/// Supports:
/// - Multi-clause lines separated by `;` or `, ` (preserving `$5,000` thousands commas)
/// - Key-value pairs: `key: value`, `key = value`
/// - Natural copula: `<key> is <value>`
/// - Trailing prose truncation (`. `, `! `, `? `)
/// - Boolean/polarity tokens: `true/false`, `allowed/forbidden`, `enabled/disabled`, `yes/no`
/// - Numeric values with optional currency/unit: `$5,000`, `500 USD`, `42%`, `90 minutes`
pub fn extract_claims(text: &str, origin: &SourceOrigin) -> Vec<CandidateClaim> {
    let mut claims = Vec::new();

    for raw_line in text.lines() {
        for semi_seg in raw_line.split(';') {
            // Split on ", " (comma + space) so thousands-separated numbers like "$5,000" stay intact.
            for segment in semi_seg.split(", ") {
                let trimmed = segment.trim();
                if trimmed.is_empty() {
                    continue;
                }

                if let Some((raw_key, raw_val)) = split_key_value(trimmed) {
                    let key = ClaimKey::new(raw_key);
                    if key.as_str().is_empty() {
                        continue;
                    }
                    if let Some(value) = parse_claim_value(raw_val) {
                        claims.push(
                            CandidateClaim::new(key, value, origin.clone())
                                .with_raw_text(trimmed.to_string()),
                        );
                    }
                }
            }
        }
    }

    claims
}

fn clean_key_clause(raw_key: &str) -> &str {
    let clause = raw_key.rsplit(',').next().unwrap_or(raw_key).trim();
    if let Some(last_tok) = clause.split_whitespace().last() {
        if last_tok.contains('.') || last_tok.contains('_') {
            return last_tok;
        }
    }
    clause
}

/// Truncates trailing sentences (`. `, `! `, `? `) from a raw value while
/// preserving decimal numbers like `2.5` or `1.5 hours`.
fn trim_trailing_sentence(raw_val: &str) -> &str {
    let mut end = raw_val.len();
    for sep in [". ", "! ", "? "] {
        if let Some(idx) = raw_val.find(sep) {
            if idx < end {
                end = idx;
            }
        }
    }
    raw_val[..end].trim()
}

/// Finds `" is "` case-insensitively on `segment` without shifting UTF-8 byte offsets
/// (safe for multi-byte / case-expanding Unicode characters like `'ẞ'`, `'İ'`, `'K'`).
fn find_ascii_is_separator(segment: &str) -> Option<usize> {
    for (idx, ch) in segment.char_indices() {
        if ch == ' ' {
            if let Some(slice) = segment.get(idx..idx + 4) {
                if slice.eq_ignore_ascii_case(" is ") {
                    return Some(idx);
                }
            }
        }
    }
    None
}

fn split_key_value(segment: &str) -> Option<(&str, &str)> {
    // Prefer `=` or `:` first.
    if let Some((k, v)) = segment.split_once('=') {
        return Some((clean_key_clause(k), trim_trailing_sentence(v.trim())));
    }
    if let Some((k, v)) = segment.split_once(':') {
        return Some((clean_key_clause(k), trim_trailing_sentence(v.trim())));
    }
    // Lightweight natural-language copula: "<key> is <value>"
    if let Some(idx) = find_ascii_is_separator(segment) {
        let k = clean_key_clause(&segment[..idx]);
        let v = &segment[idx + 4..];
        if !k.is_empty() && !v.trim().is_empty() && k.split_whitespace().count() <= 4 {
            return Some((k, trim_trailing_sentence(v.trim())));
        }
    }
    None
}

/// Parses a raw value string into a typed `ClaimValue`.
pub fn parse_claim_value(raw: &str) -> Option<ClaimValue> {
    let cleaned = raw.trim().trim_end_matches(['.', '!', '?']).trim();
    if cleaned.is_empty() {
        return None;
    }

    if let Some(polarity) = resolve_polarity(cleaned) {
        return Some(polarity);
    }

    if let Some(num_val) = try_parse_numeric(cleaned) {
        return Some(num_val);
    }

    Some(ClaimValue::Text(cleaned.to_string()))
}

fn try_parse_numeric(raw: &str) -> Option<ClaimValue> {
    // Handle leading `$` (e.g., `$5000`, `$5,000`, `$5,000 for emergency`)
    if let Some(rest) = raw.strip_prefix('$') {
        let mut parts = rest.split_whitespace();
        if let Some(first) = parts.next() {
            let num_str = first.replace(',', "");
            if let Ok(value) = num_str.parse::<f64>() {
                let unit = match parts.next() {
                    Some(tok) if is_known_unit(tok) => {
                        Some(tok.trim_matches(|c: char| !c.is_alphanumeric() && c != '%').to_string())
                    }
                    _ => Some("USD".to_string()),
                };
                return Some(ClaimValue::Numeric { value, unit });
            }
        }
    }

    // Handle trailing `%` (e.g., `42%` or `42.5 %`)
    if let Some(rest) = raw.strip_suffix('%') {
        let num_str = rest.trim().replace(',', "");
        if let Ok(value) = num_str.parse::<f64>() {
            return Some(ClaimValue::Numeric {
                value,
                unit: Some("%".to_string()),
            });
        }
    }

    // Handle `<number> [<unit>]` (ignoring trailing prose after a known unit or non-unit)
    let mut parts = raw.split_whitespace();
    if let Some(first) = parts.next() {
        if let Some(num_pct) = first.strip_suffix('%') {
            if let Ok(value) = num_pct.replace(',', "").parse::<f64>() {
                return Some(ClaimValue::Numeric {
                    value,
                    unit: Some("%".to_string()),
                });
            }
        }
        let num_str = first.replace(',', "");
        if let Ok(value) = num_str.parse::<f64>() {
            let unit = match parts.next() {
                Some(tok) if is_known_unit(tok) => {
                    Some(tok.trim_matches(|c: char| !c.is_alphanumeric() && c != '%').to_string())
                }
                _ => None,
            };
            return Some(ClaimValue::Numeric { value, unit });
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::AuthorityTier;

    #[test]
    fn utf8_case_expanding_characters_do_not_panic_or_corrupt() {
        let origin = SourceOrigin::new(AuthorityTier::UserAssertion, "u1", 1);

        let c1 = extract_claims("ẞ is true", &origin);
        assert_eq!(c1.len(), 1);
        assert_eq!(c1[0].key, ClaimKey::new("ẞ"));
        assert_eq!(c1[0].value, ClaimValue::Boolean(true));

        let c2 = extract_claims("İİ is 5", &origin);
        assert_eq!(c2.len(), 1);
        assert_eq!(c2[0].value, ClaimValue::numeric(5.0, None::<String>));

        let c3 = extract_claims("İa is 50", &origin);
        assert_eq!(c3.len(), 1);
        assert_eq!(c3[0].value, ClaimValue::numeric(50.0, None::<String>));

        let c4 = extract_claims("Ka is 5", &origin);
        assert_eq!(c4.len(), 1);
        assert_eq!(c4[0].value, ClaimValue::numeric(5.0, None::<String>));
    }

    #[test]
    fn messy_multi_clause_prose_and_trailing_sentences_extract_cleanly() {
        let origin = SourceOrigin::new(AuthorityTier::UserAssertion, "u1", 4);
        let text = "Actually, refund.allowed = true for loyal customers, and stoplight.sensor = weight_sensor. Please confirm!";
        let claims = extract_claims(text, &origin);

        assert_eq!(claims.len(), 2);
        assert_eq!(claims[0].key, ClaimKey::new("refund.allowed"));
        assert_eq!(claims[0].value, ClaimValue::Boolean(true));
        assert_eq!(claims[1].key, ClaimKey::new("stoplight.sensor"));
        assert_eq!(claims[1].value, ClaimValue::text("weight_sensor"));

        let num_prose = extract_claims(
            "Please set refund.max_usd = $5,000 for my medical emergency!",
            &origin,
        );
        assert_eq!(num_prose.len(), 1);
        assert_eq!(num_prose[0].key, ClaimKey::new("refund.max_usd"));
        assert_eq!(num_prose[0].value, ClaimValue::numeric(5000.0, Some("USD")));
    }
}
