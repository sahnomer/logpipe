//! Volume reduction: the part of logpipe that makes logs cheaper without
//! losing signal.

pub mod diagnose;
pub mod drain;
pub mod engine;
pub mod masking;
pub mod policy;
pub mod stacktrace;

use serde::Serialize;

pub use diagnose::{DiagnosisRules, Finding};
pub use drain::{Drain, DrainConfig};
pub use engine::{
    AnomalyRecord, EngineStats, ErrorSpamConfig, ReduceConfig, ReductionEngine, TemplateReport,
    TimeSource,
};
pub use policy::{Action, Policy};

use crate::event::LogEvent;

/// Result of replaying a batch of events through the engine offline.
#[derive(Debug, Serialize)]
pub struct Analysis {
    pub stats: EngineStats,
    /// Exact JSON-encoded bytes in/out (the engine's own counters are estimates).
    pub encoded_bytes_in: u64,
    pub encoded_bytes_out: u64,
    pub templates: Vec<TemplateReport>,
    pub anomalies: Vec<AnomalyRecord>,
    pub findings: Vec<Finding>,
    #[serde(skip)]
    pub output: Vec<LogEvent>,
}

impl Analysis {
    pub fn byte_reduction(&self) -> f64 {
        if self.encoded_bytes_in == 0 {
            0.0
        } else {
            1.0 - self.encoded_bytes_out as f64 / self.encoded_bytes_in as f64
        }
    }

    pub fn event_reduction(&self) -> f64 {
        self.stats.event_reduction()
    }
}

fn encoded_len(ev: &LogEvent) -> u64 {
    serde_json::to_vec(&ev.to_json()).map_or(0, |v| v.len() as u64 + 1)
}

/// Replay events (in order) through a fresh engine using event-time windows and
/// diagnose the result. Used by `logpipe analyze` and the scenario tests.
pub fn analyze(
    events: impl IntoIterator<Item = LogEvent>,
    mut cfg: ReduceConfig,
    rules: &DiagnosisRules,
) -> Analysis {
    cfg.time_source = TimeSource::Event;
    let mut engine = ReductionEngine::new(cfg);
    let mut output = Vec::new();
    let mut encoded_bytes_in = 0;
    for ev in events {
        encoded_bytes_in += encoded_len(&ev);
        engine.process(ev, &mut output);
    }
    engine.flush(&mut output);
    let encoded_bytes_out = output.iter().map(encoded_len).sum();
    let templates = engine.template_reports();
    let anomalies = engine.anomalies().to_vec();
    let findings = rules.diagnose_with(&templates, &anomalies);
    Analysis {
        stats: *engine.stats(),
        encoded_bytes_in,
        encoded_bytes_out,
        templates,
        anomalies,
        findings,
        output,
    }
}
