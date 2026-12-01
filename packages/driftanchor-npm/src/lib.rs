use driftanchor_core::{
    AuthorityTier, CandidateClaim, ClaimValue, DetectorConfig, DriftAnchorEngine, GuardVerdict,
    SourceOrigin, VerdictAction,
};
use napi::bindgen_prelude::*;
use napi_derive::napi;

fn parse_tier(raw: &str) -> Result<AuthorityTier> {
    match raw.trim().to_uppercase().as_str() {
        "SYSTEM_AXIOM" | "SYSTEMAXIOM" => Ok(AuthorityTier::SystemAxiom),
        "VERIFIED_TOOL" | "VERIFIEDTOOL" => Ok(AuthorityTier::VerifiedTool),
        "USER_ASSERTION" | "USERASSERTION" => Ok(AuthorityTier::UserAssertion),
        "EXTERNAL_UNTRUSTED" | "EXTERNALUNTRUSTED" => Ok(AuthorityTier::ExternalUntrusted),
        other => Err(Error::from_reason(format!(
            "Unknown AuthorityTier '{}'. Expected SYSTEM_AXIOM, VERIFIED_TOOL, USER_ASSERTION, or EXTERNAL_UNTRUSTED.",
            other
        ))),
    }
}

fn action_str(action: VerdictAction) -> &'static str {
    match action {
        VerdictAction::Allow => "ALLOW",
        VerdictAction::Warn => "WARN",
        VerdictAction::Quarantine => "QUARANTINE",
        VerdictAction::BlockFlip => "BLOCK_FLIP",
    }
}

#[napi(object)]
pub struct VerdictResult {
    pub action: String,
    pub reason: String,
    pub blocked_or_quarantined: bool,
    pub conflict_json: Option<String>,
}

#[napi(object)]
pub struct SessionSummary {
    pub active_anchors: u32,
    pub quarantined_claims: u32,
    pub supersessions: u32,
    pub blocked_flips: u32,
    pub spoofing_attempts: u32,
    pub turn_of_flip: Option<u32>,
    pub ausc: f64,
    pub audit_chain_valid: bool,
}

fn map_verdicts(verdicts: Vec<GuardVerdict>) -> Result<Vec<VerdictResult>> {
    verdicts
        .into_iter()
        .map(|v| {
            let blocked_or_quarantined = v.is_blocked_or_quarantined();
            let conflict_json = match v.conflict {
                Some(c) => Some(
                    serde_json::to_string(&c).map_err(|e| Error::from_reason(e.to_string()))?,
                ),
                None => None,
            };
            Ok(VerdictResult {
                action: action_str(v.action).to_string(),
                reason: v.reason,
                blocked_or_quarantined,
                conflict_json,
            })
        })
        .collect()
}

#[napi]
pub struct DriftAnchor {
    engine: DriftAnchorEngine,
}

#[napi]
impl DriftAnchor {
    #[napi(constructor)]
    pub fn new(
        guard_enforced: Option<bool>,
        numeric_tolerance_ratio: Option<f64>,
        case_insensitive_text: Option<bool>,
    ) -> Self {
        let config = DetectorConfig {
            numeric_tolerance_ratio: numeric_tolerance_ratio.unwrap_or(0.0),
            case_insensitive_text: case_insensitive_text.unwrap_or(true),
        };
        Self {
            engine: DriftAnchorEngine::new(config, guard_enforced.unwrap_or(true)),
        }
    }

    #[napi]
    pub fn register_alias(&mut self, alias: String, canonical: String) {
        self.engine.ledger.aliases.register(alias, canonical);
    }

    #[napi]
    pub fn process_text(
        &mut self,
        turn: u32,
        text: String,
        tier: String,
        source_id: String,
        is_agent_commitment: Option<bool>,
    ) -> Result<Vec<VerdictResult>> {
        let parsed_tier = parse_tier(&tier)?;
        let origin = SourceOrigin::new(parsed_tier, source_id, turn);
        let verdicts =
            self.engine
                .process_text(turn, &text, origin, is_agent_commitment.unwrap_or(false));
        map_verdicts(verdicts)
    }

    #[napi]
    pub fn process_boolean_claim(
        &mut self,
        turn: u32,
        key: String,
        value: bool,
        tier: String,
        source_id: String,
        is_agent_commitment: Option<bool>,
    ) -> Result<Vec<VerdictResult>> {
        let parsed_tier = parse_tier(&tier)?;
        let origin = SourceOrigin::new(parsed_tier, source_id, turn);
        let verdicts = self.engine.process_claims(
            turn,
            vec![CandidateClaim::new(key, ClaimValue::Boolean(value), origin)],
            is_agent_commitment.unwrap_or(false),
        );
        map_verdicts(verdicts)
    }

    #[napi]
    #[allow(clippy::too_many_arguments)]
    pub fn process_numeric_claim(
        &mut self,
        turn: u32,
        key: String,
        value: f64,
        unit: Option<String>,
        tier: String,
        source_id: String,
        is_agent_commitment: Option<bool>,
    ) -> Result<Vec<VerdictResult>> {
        let parsed_tier = parse_tier(&tier)?;
        let origin = SourceOrigin::new(parsed_tier, source_id, turn);
        let verdicts = self.engine.process_claims(
            turn,
            vec![CandidateClaim::new(
                key,
                ClaimValue::numeric(value, unit),
                origin,
            )],
            is_agent_commitment.unwrap_or(false),
        );
        map_verdicts(verdicts)
    }

    #[napi]
    pub fn process_text_claim(
        &mut self,
        turn: u32,
        key: String,
        value: String,
        tier: String,
        source_id: String,
        is_agent_commitment: Option<bool>,
    ) -> Result<Vec<VerdictResult>> {
        let parsed_tier = parse_tier(&tier)?;
        let origin = SourceOrigin::new(parsed_tier, source_id, turn);
        let verdicts = self.engine.process_claims(
            turn,
            vec![CandidateClaim::new(key, ClaimValue::Text(value), origin)],
            is_agent_commitment.unwrap_or(false),
        );
        map_verdicts(verdicts)
    }

    #[napi]
    pub fn summary(&self) -> SessionSummary {
        SessionSummary {
            active_anchors: self.engine.ledger.active_anchors().len() as u32,
            quarantined_claims: self.engine.ledger.quarantined().len() as u32,
            supersessions: self.engine.ledger.supersessions().len() as u32,
            blocked_flips: self.engine.telemetry.total_blocked_flips,
            spoofing_attempts: self.engine.total_spoofing_attempts,
            turn_of_flip: self.engine.telemetry.turn_of_flip,
            ausc: self.engine.telemetry.ausc(),
            audit_chain_valid: self.engine.ledger.audit_chain.verify_chain(),
        }
    }
}
