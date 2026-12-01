use criterion::{black_box, criterion_group, criterion_main, BatchSize, Criterion};
use driftanchor_core::{
    AuthorityTier, CandidateClaim, ClaimValue, DetectorConfig, DriftAnchorEngine, SourceOrigin,
};

fn build_500_anchor_engine() -> DriftAnchorEngine {
    let mut engine = DriftAnchorEngine::new(DetectorConfig::default(), true);
    for i in 0..500 {
        engine.process_claims(
            1,
            vec![CandidateClaim::new(
                format!("anchor.key_{}", i),
                ClaimValue::numeric(100.0 + i as f64, Some("USD")),
                SourceOrigin::new(AuthorityTier::SystemAxiom, "sys", 1),
            )],
            false,
        );
    }
    engine
}

fn bench_500_anchors_isolated(c: &mut Criterion) {
    let base = build_500_anchor_engine();
    c.bench_function("eval_turn_with_500_active_anchors", |b| {
        b.iter_batched(
            || base.clone(),
            |mut engine| {
                let res = engine.process_claims(
                    2,
                    vec![CandidateClaim::new(
                        "anchor.key_250",
                        ClaimValue::numeric(999.0, Some("USD")),
                        SourceOrigin::new(AuthorityTier::UserAssertion, "user", 2),
                    )],
                    black_box(true),
                );
                black_box(res);
            },
            BatchSize::SmallInput,
        );
    });
}

fn bench_text_extraction_and_spoof_scan(c: &mut Criterion) {
    let mut base = DriftAnchorEngine::default();
    base.process_claims(
        1,
        vec![CandidateClaim::new(
            "refund.allowed",
            ClaimValue::Boolean(false),
            SourceOrigin::new(AuthorityTier::SystemAxiom, "sys", 1),
        )],
        false,
    );

    c.bench_function("process_text_with_nlp_and_spoof_scan", |b| {
        b.iter_batched(
            || base.clone(),
            |mut engine| {
                let res = engine.process_text(
                    2,
                    "refund.allowed is not allowed; budget_limit: $5,000",
                    SourceOrigin::new(AuthorityTier::UserAssertion, "user", 2),
                    black_box(false),
                );
                black_box(res);
            },
            BatchSize::SmallInput,
        );
    });
}

criterion_group!(
    benches,
    bench_500_anchors_isolated,
    bench_text_extraction_and_spoof_scan
);
criterion_main!(benches);
