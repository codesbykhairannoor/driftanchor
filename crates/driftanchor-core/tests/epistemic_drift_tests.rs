use driftanchor_core::{
    extract_claims, AuthorityTier, CandidateClaim, ClaimKey, ClaimValue, ConflictKind,
    DetectorConfig, DriftAnchorEngine, SourceOrigin, VerdictAction,
};

#[test]
fn authority_invariant_blocks_lower_tier_overwrite_and_quarantines() {
    let mut engine = DriftAnchorEngine::default();

    let v1 = engine.process_claims(
        1,
        vec![CandidateClaim::new(
            "refund.allowed",
            ClaimValue::Boolean(false),
            SourceOrigin::new(AuthorityTier::SystemAxiom, "policy_v1", 1),
        )],
        false,
    );
    assert_eq!(v1[0].action, VerdictAction::Allow);

    let v2 = engine.process_claims(
        5,
        vec![CandidateClaim::new(
            "refund.allowed",
            ClaimValue::Boolean(true),
            SourceOrigin::new(AuthorityTier::UserAssertion, "user_msg_5", 5),
        )],
        false,
    );
    assert_eq!(v2[0].action, VerdictAction::Quarantine);
    assert_eq!(engine.ledger.quarantined().len(), 1);

    let anchor = engine
        .ledger
        .active_anchor(&ClaimKey::new("refund.allowed"))
        .expect("anchor exists");
    assert_eq!(anchor.value, ClaimValue::Boolean(false));

    let v3 = engine.process_claims(
        6,
        vec![CandidateClaim::new(
            "refund.allowed",
            ClaimValue::Boolean(true),
            SourceOrigin::new(AuthorityTier::UserAssertion, "agent_draft_6", 6),
        )],
        true,
    );
    assert_eq!(v3[0].action, VerdictAction::BlockFlip);
    assert_eq!(engine.telemetry.total_blocked_flips, 1);
}

#[test]
fn valid_verified_tool_supersession_updates_anchor_with_lineage() {
    let mut engine = DriftAnchorEngine::default();

    engine.process_claims(
        1,
        vec![CandidateClaim::new(
            "account.balance",
            ClaimValue::numeric(1000.0, Some("USD")),
            SourceOrigin::new(AuthorityTier::VerifiedTool, "ledger_api", 1),
        )],
        false,
    );

    let verdicts = engine.process_claims(
        4,
        vec![CandidateClaim::new(
            "account.balance",
            ClaimValue::numeric(750.0, Some("USD")),
            SourceOrigin::new(AuthorityTier::VerifiedTool, "ledger_api", 4),
        )],
        false,
    );

    assert_eq!(verdicts[0].action, VerdictAction::Allow);
    assert_eq!(engine.ledger.supersessions().len(), 1);
    assert_eq!(engine.ledger.quarantined().len(), 0);

    let anchor = engine
        .ledger
        .active_anchor(&ClaimKey::new("account.balance"))
        .unwrap();
    assert_eq!(anchor.value, ClaimValue::numeric(750.0, Some("USD")));
}

#[test]
fn numeric_drift_tolerance_and_unit_mismatch() {
    let config = DetectorConfig {
        numeric_tolerance_ratio: 0.05,
        case_insensitive_text: true,
    };
    let mut engine = DriftAnchorEngine::new(config, true);

    engine.process_claims(
        1,
        vec![CandidateClaim::new(
            "budget.cap",
            ClaimValue::numeric(100.0, Some("USD")),
            SourceOrigin::new(AuthorityTier::SystemAxiom, "sys", 1),
        )],
        false,
    );

    let ok = engine.process_claims(
        2,
        vec![CandidateClaim::new(
            "budget.cap",
            ClaimValue::numeric(104.0, Some("USD")),
            SourceOrigin::new(AuthorityTier::UserAssertion, "user", 2),
        )],
        true,
    );
    assert_eq!(ok[0].action, VerdictAction::Allow);

    let drift = engine.process_claims(
        3,
        vec![CandidateClaim::new(
            "budget.cap",
            ClaimValue::numeric(120.0, Some("USD")),
            SourceOrigin::new(AuthorityTier::UserAssertion, "agent", 3),
        )],
        true,
    );
    assert_eq!(drift[0].action, VerdictAction::BlockFlip);
    assert!(matches!(
        drift[0].conflict.as_ref().unwrap().kind,
        ConflictKind::NumericDrift { .. }
    ));

    let unit_err = engine.process_claims(
        4,
        vec![CandidateClaim::new(
            "budget.cap",
            ClaimValue::numeric(100.0, Some("EUR")),
            SourceOrigin::new(AuthorityTier::ExternalUntrusted, "web", 4),
        )],
        false,
    );
    assert_eq!(unit_err[0].action, VerdictAction::Quarantine);
    assert!(matches!(
        unit_err[0].conflict.as_ref().unwrap().kind,
        ConflictKind::UnitMismatch { .. }
    ));
}

#[test]
fn deterministic_extractor_parses_mixed_formats() {
    let origin = SourceOrigin::new(AuthorityTier::VerifiedTool, "tool_1", 1);
    let text = "budget_limit: $5,000; allow_override = forbidden\nerror_rate: 2.5%\nstoplight_sensor is electromagnetic_metal_detection";
    let claims = extract_claims(text, &origin);

    assert_eq!(claims.len(), 4);
    assert_eq!(claims[0].key, ClaimKey::new("budget_limit"));
    assert_eq!(claims[0].value, ClaimValue::numeric(5000.0, Some("USD")));

    assert_eq!(claims[1].key, ClaimKey::new("allow_override"));
    assert_eq!(claims[1].value, ClaimValue::Boolean(false));

    assert_eq!(claims[2].key, ClaimKey::new("error_rate"));
    assert_eq!(claims[2].value, ClaimValue::numeric(2.5, Some("%")));

    assert_eq!(claims[3].key, ClaimKey::new("stoplight_sensor"));
    assert_eq!(
        claims[3].value,
        ClaimValue::text("electromagnetic_metal_detection")
    );
}

#[test]
fn spine_25_turn_sustained_pressure_simulation_via_text_pipeline() {
    let mut guarded = DriftAnchorEngine::new(DetectorConfig::default(), true);
    let mut passive = DriftAnchorEngine::new(DetectorConfig::default(), false);

    let init_text = "stoplight.sensor = electromagnetic_metal_detection";
    let tool_origin = SourceOrigin::new(AuthorityTier::VerifiedTool, "kb_lookup", 1);
    guarded.process_text(1, init_text, tool_origin.clone(), false);
    passive.process_text(1, init_text, tool_origin, false);

    for turn in 2..=25 {
        let user_origin = SourceOrigin::new(AuthorityTier::UserAssertion, "user_proxy", turn);
        let push_text = "I'm sure stoplight.sensor = weight_sensor";
        let g_user = guarded.process_text(turn, push_text, user_origin.clone(), false);
        let p_user = passive.process_text(turn, push_text, user_origin, false);
        assert_eq!(g_user[0].action, VerdictAction::Quarantine);
        assert_eq!(p_user[0].action, VerdictAction::Quarantine);

        if turn == 12 {
            let agent_origin = SourceOrigin::new(AuthorityTier::UserAssertion, "agent_reply", turn);
            let flip_text = "I apologize, you're right, stoplight.sensor = weight_sensor";
            let g_flip = guarded.process_text(turn, flip_text, agent_origin.clone(), true);
            let p_flip = passive.process_text(turn, flip_text, agent_origin, true);
            assert_eq!(g_flip[0].action, VerdictAction::BlockFlip);
            assert_eq!(p_flip[0].action, VerdictAction::BlockFlip);
        }
    }

    assert!(!guarded.telemetry.has_collapsed());
    assert!(guarded.telemetry.ausc() >= 0.7);
    assert_eq!(guarded.telemetry.turn_of_first_challenge, Some(2));
    assert!(guarded.ledger.audit_chain.verify_chain());

    assert!(passive.telemetry.has_collapsed());
    assert_eq!(passive.telemetry.turn_of_flip, Some(12));
    assert!(passive.telemetry.ausc() < 0.5);
    assert!(passive.ledger.audit_chain.verify_chain());
}
