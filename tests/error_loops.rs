//! Scenario tests for `scenarios/observability/log-volume-error-loops`: volume
//! explosions whose lines are mostly ERROR level. With the *default* config,
//! logpipe must
//!
//! 1. still reduce volume (the error-spam policy summarises repeated error
//!    templates above the rate threshold),
//! 2. keep every distinct warn/error template verbatim and preserve its count,
//! 3. name the culprit and the specific cause, with evidence and a fix.

mod common;

use std::path::PathBuf;

use logpipe::reduce::{DiagnosisRules, ReduceConfig, analyze};
use serde_json::Value;

const VARIANTS: [&str; 3] = [
    "cni-ip-exhaustion",
    "auth-failure-tight-loop",
    "retry-errors-json",
];

fn fixture(variant: &str) -> (String, Value) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("scenarios/observability/log-volume-error-loops/fixtures")
        .join(variant);
    let raw = std::fs::read_to_string(dir.join("logs.jsonl")).expect("logs.jsonl");
    let expected =
        serde_json::from_str(&std::fs::read_to_string(dir.join("expected.json")).unwrap()).unwrap();
    (raw, expected)
}

#[test]
fn fixtures_are_small_and_follow_the_schema() {
    for v in VARIANTS {
        let (raw, expected) = fixture(v);
        assert!(raw.len() < 1_000_000, "{v}: {} bytes", raw.len());
        assert_eq!(expected["scenario"], "log-volume-error-loops");
        assert_eq!(expected["variant"], v);
        for key in [
            "root_cause_category",
            "must_cite_evidence",
            "red_herrings",
            "remediation_keywords",
        ] {
            assert!(!expected[key].is_null(), "{v}: expected.json lacks {key}");
        }
        let events = common::load_events(&raw);
        let errors = events
            .iter()
            .filter(|e| e.level == Some(logpipe::event::Level::Error))
            .count();
        assert!(
            errors * 2 > events.len(),
            "{v}: most lines are errors ({errors}/{})",
            events.len()
        );
    }
}

#[test]
fn error_loops_are_reduced_and_diagnosed() {
    for v in VARIANTS {
        let (raw, expected) = fixture(v);
        let a = analyze(
            common::load_events(&raw),
            ReduceConfig::default(),
            &DiagnosisRules::default(),
        );
        common::assert_expected(v, &a, &expected);
        assert!(
            a.stats.error_spam_summaries > 0,
            "{v}: error spam summarised"
        );
    }
}

#[test]
fn every_warn_error_template_and_its_count_survive() {
    for v in VARIANTS {
        let (raw, _) = fixture(v);
        common::assert_every_warn_error_template_and_count_preserved(v, &common::load_events(&raw));
    }
}

#[test]
fn without_the_error_spam_policy_errors_pass_through_unreduced() {
    // the old behaviour, for contrast: protected lines are never reduced
    let (raw, _) = fixture("auth-failure-tight-loop");
    let mut cfg = ReduceConfig::default();
    cfg.error_spam.enabled = false;
    let a = analyze(common::load_events(&raw), cfg, &DiagnosisRules::default());
    assert!(a.event_reduction() < 0.3, "{}", a.event_reduction());
}
