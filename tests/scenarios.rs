//! Scenario tests: replay every `log-volume-explosion` fixture through the
//! reduction engine with the *default* configuration and check that logpipe
//!
//! 1. reduces volume by at least the variant's threshold,
//! 2. never loses a warn/error signal: every distinct warn/error template is
//!    forwarded verbatim and its count is preserved (verbatim + error-spam
//!    summaries),
//! 3. names the culprit: the dominant template and the root-cause category
//!    match the scenario's ground truth (`expected.json`).

mod common;

use std::path::PathBuf;

use logpipe::event::{Level, LogEvent};
use logpipe::reduce::engine::AnomalyKind;
use logpipe::reduce::{Analysis, DiagnosisRules, ReduceConfig, analyze};
use logpipe::synth::scenarios::{self, VARIANTS};
use serde_json::Value;

fn scenario_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scenarios/observability/log-volume-explosion")
}

fn load(variant: &str) -> (Vec<LogEvent>, Value, String) {
    let dir = scenario_dir().join("fixtures").join(variant);
    let raw = std::fs::read_to_string(dir.join("logs.jsonl")).expect("fixture logs.jsonl");
    let events = common::load_events(&raw);
    let expected =
        serde_json::from_str(&std::fs::read_to_string(dir.join("expected.json")).unwrap()).unwrap();
    (events, expected, raw)
}

fn run(variant: &str) -> (Analysis, Vec<LogEvent>, Value) {
    let (events, expected, _) = load(variant);
    let input = events.clone();
    let a = analyze(events, ReduceConfig::default(), &DiagnosisRules::default());
    (a, input, expected)
}

#[test]
fn fixtures_on_disk_match_the_generator() {
    for v in VARIANTS {
        let (_, _, raw) = load(v);
        let generated = scenarios::generate(v).unwrap().logs_jsonl();
        assert!(
            raw == generated,
            "{v}: fixture drifted from the generator; run scripts/gen-scenario-fixtures.sh"
        );
        assert!(raw.len() < 1_500_000, "{v}: fixture too large");
    }
}

#[test]
fn reduction_keeps_every_warning_and_error_template_and_count() {
    for v in VARIANTS {
        let (events, _, _) = load(v);
        common::assert_every_warn_error_template_and_count_preserved(v, &events);
    }
}

#[test]
fn reduction_meets_variant_thresholds() {
    for v in VARIANTS {
        let (a, _, expected) = run(v);
        let lp = &expected["logpipe"];
        let min_bytes = lp["min_byte_reduction"].as_f64().unwrap();
        let min_events = lp["min_event_reduction"].as_f64().unwrap();
        println!(
            "{v:<24} events {:>5} -> {:>5} ({:5.1}% fewer)  bytes {:>8} -> {:>8} ({:5.1}% smaller)",
            a.stats.events_in,
            a.stats.events_out,
            a.event_reduction() * 100.0,
            a.encoded_bytes_in,
            a.encoded_bytes_out,
            a.byte_reduction() * 100.0
        );
        assert!(
            a.byte_reduction() >= min_bytes,
            "{v}: byte reduction {:.3} < {min_bytes}",
            a.byte_reduction()
        );
        assert!(
            a.event_reduction() >= min_events,
            "{v}: event reduction {:.3} < {min_events}",
            a.event_reduction()
        );
        // accounting invariant: every input event is accounted for exactly once
        let s = a.stats;
        assert_eq!(
            s.kept + s.aggregated + s.dropped + s.sampled_out,
            s.events_in,
            "{v}"
        );
        // summaries carry the counts of what they replaced
        let summarised: u64 = a
            .output
            .iter()
            .filter_map(|e| e.get_path("logpipe.count").and_then(Value::as_u64))
            .sum();
        assert!(
            summarised <= s.aggregated && summarised > 0,
            "{v}: summary counts must cover aggregated events"
        );
    }
}

#[test]
fn names_the_dominant_template_and_root_cause() {
    for v in VARIANTS {
        let (a, _, expected) = run(v);
        common::assert_expected(v, &a, &expected);
    }
}

#[test]
fn retry_storm_is_flagged_as_rate_spike_and_debug_templates_as_new() {
    let (a, _, expected) = run("retry-storm");
    assert_eq!(expected["logpipe"]["expect_rate_spike"], true);
    let spike = a
        .anomalies
        .iter()
        .find(|x| {
            x.kind == AnomalyKind::RateSpike
                && x.template.contains("retrying request to inventory-service")
        })
        .expect("rate spike flagged for the retry template");
    // the spike is detected within a minute of the incident start (10:05Z)
    let incident =
        chrono::DateTime::from_timestamp(scenarios::BASE_TS + scenarios::INCIDENT_AT_SECS, 0)
            .unwrap();
    assert!(
        spike.at >= incident && spike.at < incident + chrono::Duration::seconds(60),
        "spike at {}",
        spike.at
    );
    assert!(
        a.output.iter().any(|e| e.has_flag("rate_spike")),
        "flagged event is emitted"
    );

    let (d, _, _) = run("debug-left-on");
    let new: Vec<_> = d
        .anomalies
        .iter()
        .filter(|x| x.kind == AnomalyKind::NewTemplate)
        .collect();
    assert!(
        new.iter().any(|x| x.template.starts_with("cache lookup")),
        "new DEBUG template flagged"
    );
    assert!(d.output.iter().any(|e| e.has_flag("new_template")));
}

#[test]
fn stacktraces_are_elided_not_dropped() {
    let (a, input, _) = run("stacktrace-per-request");
    let errors_in = input
        .iter()
        .filter(|e| e.level == Some(Level::Error))
        .count() as u64;
    let verbatim: Vec<_> = a
        .output
        .iter()
        .filter(|e| e.level == Some(Level::Error) && !common::is_synthetic(e))
        .collect();
    let summarised: u64 = a
        .output
        .iter()
        .filter(|e| common::is_spam_summary(e))
        .map(|e| e.get_path("logpipe.count").and_then(Value::as_u64).unwrap())
        .sum();
    assert_eq!(errors_in, verbatim.len() as u64 + summarised);
    let full = verbatim
        .iter()
        .filter(|e| e.get_path("logpipe.stack_id").is_some())
        .count();
    let refs = verbatim
        .iter()
        .filter(|e| e.get_path("logpipe.stack_ref").is_some())
        .count();
    assert!(
        (1..=3).contains(&full),
        "full trace kept once (plus refreshes): {full}"
    );
    assert_eq!(full + refs, verbatim.len());
}
