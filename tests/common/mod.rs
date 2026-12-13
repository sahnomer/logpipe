//! Shared assertions for the scenario tests.

use std::collections::HashMap;

use logpipe::event::{Level, LogEvent};
use logpipe::reduce::{Analysis, DiagnosisRules, Drain, ReduceConfig, analyze};
use serde_json::Value;

pub fn load_events(raw: &str) -> Vec<LogEvent> {
    raw.lines()
        .map(|l| {
            LogEvent::from_json(serde_json::from_str(l).expect("valid JSON line")).expect("object")
        })
        .collect()
}

pub fn is_synthetic(ev: &LogEvent) -> bool {
    ev.get_path("logpipe.kind").is_some()
}

pub fn is_spam_summary(ev: &LogEvent) -> bool {
    ev.get_str("logpipe.reason").as_deref() == Some("error_spam")
}

/// The warn/error guarantee, checked per template: every distinct warn+
/// template reaches the output verbatim at least once, and every occurrence is
/// accounted for (forwarded verbatim, or counted in an error-spam summary).
///
/// Template ids come from replaying the same messages through an identical
/// Drain (mining is deterministic), and from `logpipe.template_id` on the output.
pub fn assert_every_warn_error_template_and_count_preserved(name: &str, input: &[LogEvent]) {
    let cfg = ReduceConfig {
        annotate_template_id: true,
        ..ReduceConfig::default()
    };
    let mut drain = Drain::new(cfg.drain.clone());
    let mut want: HashMap<u64, (u64, String)> = HashMap::new();
    for ev in input {
        let id = drain.add(&ev.message).cluster_id;
        if ev.level >= Some(Level::Warn) {
            let e = want.entry(id).or_insert((0, ev.message.clone()));
            e.0 += 1;
        }
    }
    assert!(
        !want.is_empty(),
        "{name}: fixture should contain warnings/errors"
    );
    let a = analyze(input.to_vec(), cfg, &DiagnosisRules::default());
    let mut verbatim: HashMap<u64, u64> = HashMap::new();
    let mut summarised: HashMap<u64, u64> = HashMap::new();
    let id_of = |ev: &LogEvent| ev.get_path("logpipe.template_id").and_then(Value::as_u64);
    for ev in &a.output {
        if is_spam_summary(ev) {
            let n = ev
                .get_path("logpipe.count")
                .and_then(Value::as_u64)
                .unwrap();
            *summarised.entry(id_of(ev).unwrap()).or_default() += n;
        } else if ev.level >= Some(Level::Warn) && !is_synthetic(ev) {
            *verbatim.entry(id_of(ev).expect("annotated")).or_default() += 1;
        }
    }
    for (id, (n, example)) in &want {
        let v = verbatim.get(id).copied().unwrap_or(0);
        let s = summarised.get(id).copied().unwrap_or(0);
        assert!(
            v >= 1,
            "{name}: template of `{example}` never forwarded verbatim"
        );
        assert_eq!(
            v + s,
            *n,
            "{name}: count of `{example}` not preserved ({v} verbatim + {s} summarised)"
        );
    }
    assert_eq!(
        summarised.keys().filter(|k| !want.contains_key(k)).count(),
        0,
        "{name}: summaries only for warn/error templates"
    );
}

/// Thresholds and the culprit/diagnosis checks from `expected.json`.
pub fn assert_expected(name: &str, a: &Analysis, expected: &Value) {
    let lp = &expected["logpipe"];
    let min_bytes = lp["min_byte_reduction"].as_f64().unwrap();
    let min_events = lp["min_event_reduction"].as_f64().unwrap();
    println!(
        "{name:<28} events {:>5} -> {:>5} ({:5.1}% fewer)  bytes {:>8} -> {:>8} ({:5.1}% smaller)  => {} / {}",
        a.stats.events_in,
        a.stats.events_out,
        a.event_reduction() * 100.0,
        a.encoded_bytes_in,
        a.encoded_bytes_out,
        a.byte_reduction() * 100.0,
        a.findings.first().map_or("-", |f| f.category.as_str()),
        a.findings.first().map_or("-", |f| f.cause.as_str()),
    );
    assert!(
        a.byte_reduction() >= min_bytes,
        "{name}: byte reduction {:.3} < {min_bytes}",
        a.byte_reduction()
    );
    assert!(
        a.event_reduction() >= min_events,
        "{name}: event reduction {:.3} < {min_events}",
        a.event_reduction()
    );
    let s = a.stats;
    assert_eq!(
        s.kept + s.aggregated + s.dropped + s.sampled_out,
        s.events_in,
        "{name}: every input event is accounted for exactly once"
    );
    let dominant = &a.templates[0];
    let needle = lp["dominant_template_contains"].as_str().unwrap();
    assert!(
        dominant.dominant_instance.contains(needle),
        "{name}: dominant template `{}` does not contain `{needle}`",
        dominant.dominant_instance
    );
    assert_eq!(
        dominant.dominant_level.map(|l| l.as_str()),
        lp["dominant_level"].as_str(),
        "{name}: dominant level"
    );
    let finding = a
        .findings
        .first()
        .unwrap_or_else(|| panic!("{name}: no diagnosis"));
    assert_eq!(
        finding.category,
        expected["root_cause_category"].as_str().unwrap(),
        "{name}: wrong root cause (findings: {:?})",
        a.findings
            .iter()
            .map(|f| (&f.category, &f.cause, f.byte_share))
            .collect::<Vec<_>>()
    );
    if let Some(cause) = lp["cause"].as_str() {
        assert_eq!(finding.cause, cause, "{name}: specific cause");
    }
    assert_eq!(
        finding.culprit_template_id, dominant.id,
        "{name}: culprit is the dominant template"
    );
    for kw in lp["fix_contains"].as_array().into_iter().flatten() {
        let kw = kw.as_str().unwrap();
        assert!(
            finding.fix.contains(kw),
            "{name}: fix `{}` lacks `{kw}`",
            finding.fix
        );
    }
    for kw in lp["evidence_contains"].as_array().into_iter().flatten() {
        let kw = kw.as_str().unwrap();
        assert!(
            finding.evidence.iter().any(|e| e.contains(kw)),
            "{name}: evidence lacks `{kw}`: {:?}",
            finding.evidence
        );
    }
}
