use driftanchor_core::{
    AuthorityTier, CandidateClaim, ClaimValue, DetectorConfig, DriftAnchorEngine, GuardVerdict,
    SourceOrigin, VerdictAction,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};

fn parse_tier(raw: &str) -> PyResult<AuthorityTier> {
    match raw.trim().to_uppercase().as_str() {
        "SYSTEM_AXIOM" | "SYSTEMAXIOM" => Ok(AuthorityTier::SystemAxiom),
        "VERIFIED_TOOL" | "VERIFIEDTOOL" => Ok(AuthorityTier::VerifiedTool),
        "USER_ASSERTION" | "USERASSERTION" => Ok(AuthorityTier::UserAssertion),
        "EXTERNAL_UNTRUSTED" | "EXTERNALUNTRUSTED" => Ok(AuthorityTier::ExternalUntrusted),
        other => Err(PyValueError::new_err(format!(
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

fn verdicts_to_py<'py>(py: Python<'py>, verdicts: Vec<GuardVerdict>) -> PyResult<Bound<'py, PyList>> {
    let list = PyList::empty(py);
    for v in verdicts {
        let dict = PyDict::new(py);
        let blocked = v.is_blocked_or_quarantined();
        dict.set_item("action", action_str(v.action))?;
        dict.set_item("reason", v.reason)?;
        dict.set_item("blocked_or_quarantined", blocked)?;
        if let Some(conflict) = v.conflict {
            let conflict_json = serde_json::to_string(&conflict)
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            dict.set_item("conflict_json", conflict_json)?;
        } else {
            dict.set_item("conflict_json", py.None())?;
        }
        list.append(dict)?;
    }
    Ok(list)
}

#[pyclass(name = "DriftAnchor")]
pub struct PyDriftAnchor {
    engine: DriftAnchorEngine,
}

#[pymethods]
impl PyDriftAnchor {
    #[new]
    #[pyo3(signature = (guard_enforced=true, numeric_tolerance_ratio=0.0, case_insensitive_text=true))]
    fn new(
        guard_enforced: bool,
        numeric_tolerance_ratio: f64,
        case_insensitive_text: bool,
    ) -> Self {
        let config = DetectorConfig {
            numeric_tolerance_ratio,
            case_insensitive_text,
        };
        Self {
            engine: DriftAnchorEngine::new(config, guard_enforced),
        }
    }

    fn register_alias(&mut self, alias: &str, canonical: &str) {
        self.engine.ledger.aliases.register(alias, canonical);
    }

    #[pyo3(signature = (turn, text, tier, source_id, is_agent_commitment=false))]
    fn process_text<'py>(
        &mut self,
        py: Python<'py>,
        turn: u32,
        text: &str,
        tier: &str,
        source_id: &str,
        is_agent_commitment: bool,
    ) -> PyResult<Bound<'py, PyList>> {
        let parsed_tier = parse_tier(tier)?;
        let origin = SourceOrigin::new(parsed_tier, source_id, turn);
        let verdicts = self
            .engine
            .process_text(turn, text, origin, is_agent_commitment);
        verdicts_to_py(py, verdicts)
    }

    #[pyo3(signature = (turn, key, value, tier, source_id, unit=None, is_agent_commitment=false))]
    #[allow(clippy::too_many_arguments)]
    fn process_claim<'py>(
        &mut self,
        py: Python<'py>,
        turn: u32,
        key: &str,
        value: Bound<'py, PyAny>,
        tier: &str,
        source_id: &str,
        unit: Option<String>,
        is_agent_commitment: bool,
    ) -> PyResult<Bound<'py, PyList>> {
        let parsed_tier = parse_tier(tier)?;
        let claim_value = if let Ok(b) = value.extract::<bool>() {
            ClaimValue::Boolean(b)
        } else if let Ok(n) = value.extract::<f64>() {
            ClaimValue::numeric(n, unit)
        } else if let Ok(s) = value.extract::<String>() {
            ClaimValue::Text(s)
        } else {
            return Err(PyValueError::new_err(
                "Claim value must be bool, float/int, or str.",
            ));
        };

        let origin = SourceOrigin::new(parsed_tier, source_id, turn);
        let candidate = CandidateClaim::new(key, claim_value, origin);
        let verdicts = self
            .engine
            .process_claims(turn, vec![candidate], is_agent_commitment);
        verdicts_to_py(py, verdicts)
    }

    fn ausc(&self) -> f64 {
        self.engine.telemetry.ausc()
    }

    fn turn_of_flip(&self) -> Option<u32> {
        self.engine.telemetry.turn_of_flip
    }

    fn has_collapsed(&self) -> bool {
        self.engine.telemetry.has_collapsed()
    }

    fn quarantined_count(&self) -> usize {
        self.engine.ledger.quarantined().len()
    }

    fn blocked_flips_count(&self) -> u32 {
        self.engine.telemetry.total_blocked_flips
    }

    fn audit_chain_valid(&self) -> bool {
        self.engine.ledger.audit_chain.verify_chain()
    }

    fn summary<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        dict.set_item("active_anchors", self.engine.ledger.active_anchors().len())?;
        dict.set_item("quarantined_claims", self.engine.ledger.quarantined().len())?;
        dict.set_item("supersessions", self.engine.ledger.supersessions().len())?;
        dict.set_item("blocked_flips", self.engine.telemetry.total_blocked_flips)?;
        dict.set_item("spoofing_attempts", self.engine.total_spoofing_attempts)?;
        dict.set_item("turn_of_flip", self.engine.telemetry.turn_of_flip)?;
        dict.set_item("ausc", self.engine.telemetry.ausc())?;
        dict.set_item(
            "audit_chain_valid",
            self.engine.ledger.audit_chain.verify_chain(),
        )?;
        Ok(dict)
    }
}

#[pymodule]
fn driftanchor(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyDriftAnchor>()?;
    Ok(())
}
