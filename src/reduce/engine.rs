//! The reduction engine: Drain template mining + per-template policy +
//! windowed aggregation + cheap anomaly signals.
//!
//! For every event:
//!
//! 1. mine its template with [`Drain`];
//! 2. update per-template window counters and check for a **rate spike**
//!    (count in the current window vs. an EWMA baseline of previous windows);
//! 3. decide an [`Action`]: first-seen templates are always kept; events
//!    at/above `protect_min_level` are kept unless their template repeats above
//!    the [`ErrorSpamConfig`] rate, in which case the first occurrences stay
//!    verbatim and the rest become periodic error-spam summaries (counts, first
//!    and last timestamp, sample variable values); everything else goes through
//!    the first matching policy rule;
//! 4. kept events go through stack-trace de-duplication; aggregated events are
//!    folded into one summary record per template per window, which carries the
//!    acknowledgement handles of every event it represents (so at-least-once
//!    delivery still holds for aggregated data).
//!
//! The engine is synchronous and owns no I/O: the pipeline drives it with
//! `process` / `tick` / `flush`, and the scenario tests and `logpipe analyze`
//! drive it directly with event-time windows for deterministic replays.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::drain::{ClusterId, Drain, DrainConfig, MatchKind, WILDCARD};
use super::policy::{Action, Policy, PolicyInput};
use super::stacktrace::{StacktraceConfig, StacktraceDeduper, TraceOutcome};
use crate::event::{Level, LogEvent};
use crate::pipeline::ack::EventFinalizers;
use crate::util::{Rng, fnv1a64};

/// Which clock drives windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeSource {
    /// Wall clock at processing time (live agents; robust to skewed sources).
    #[default]
    Processing,
    /// The event's own timestamp (replays, offline analysis, tests).
    Event,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NewTemplateConfig {
    pub enabled: bool,
    /// Don't flag new templates during the first `warmup` of operation, when
    /// every template is new.
    #[serde(with = "humantime_serde")]
    pub warmup: Duration,
}

impl Default for NewTemplateConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            warmup: Duration::from_secs(60),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SpikeConfig {
    pub enabled: bool,
    /// Flag when the current window count exceeds `factor ×` the baseline.
    pub factor: f64,
    /// … and is at least this many events (avoids flagging 1 → 6).
    pub min_count: u64,
    /// EWMA smoothing for the per-window baseline.
    pub ewma_alpha: f64,
    /// Windows of history a template needs before spikes are evaluated.
    pub warmup_windows: u32,
}

impl Default for SpikeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            factor: 5.0,
            min_count: 20,
            ewma_alpha: 0.3,
            warmup_windows: 3,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AnomalyConfig {
    pub new_template: NewTemplateConfig,
    pub spike: SpikeConfig,
}

/// Error-spam policy: how repeated *protected* (warn+) templates are reduced.
///
/// The guarantee is per template, not per line: every distinct warn/error
/// template is forwarded verbatim at least once (its first occurrence, and any
/// occurrence that changes the template), and every occurrence is counted —
/// either forwarded or folded into a summary that carries the count, the first
/// and last timestamp, the sources and sample variable values.
///
/// A template is aggregated only while it repeats more than `keep_first` times
/// within one `interval` (the rate threshold). Lower-rate errors are always
/// forwarded unchanged.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ErrorSpamConfig {
    pub enabled: bool,
    /// Occurrences per `interval` that are always forwarded verbatim. Exceeding
    /// it starts a burst.
    pub keep_first: u64,
    /// Summary period, and the time unit of the rate threshold.
    #[serde(with = "humantime_serde")]
    pub interval: Duration,
    /// Verbatim occurrences per interval while a burst lasts (so the stream
    /// never goes silent). A burst ends after an interval at or below `keep_first`.
    pub keep_per_interval: u64,
    /// Fields whose values carry information: an occurrence with a value not
    /// seen before for its template is forwarded verbatim. Each entry is an
    /// event field path (`source`, `k8s.pod_name`) or a `key` of a `key=value`
    /// pair in the message (`pod`, `volume`, JSON keys).
    pub important_fields: Vec<String>,
    /// Distinct values remembered per template and important field.
    pub max_tracked_values: usize,
    /// Distinct sample values reported per variable position in a summary.
    pub sample_values: usize,
}

impl Default for ErrorSpamConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            keep_first: 10,
            interval: Duration::from_secs(60),
            keep_per_interval: 1,
            important_fields: Vec::new(),
            max_tracked_values: 1024,
            sample_values: 3,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReduceConfig {
    pub enabled: bool,
    /// Aggregation / rate window.
    #[serde(with = "humantime_serde")]
    pub window: Duration,
    pub time_source: TimeSource,
    /// Event-time mode only: flush pending summaries after this long without
    /// new events (wall clock), so idle sources still get acknowledged.
    #[serde(with = "humantime_serde")]
    pub idle_flush: Duration,
    /// Events at or above this level are never dropped or sampled; repeated
    /// ones are summarised only under `error_spam`.
    pub protect_min_level: Level,
    pub error_spam: ErrorSpamConfig,
    /// Always forward the first occurrence of a template.
    pub keep_new_templates: bool,
    /// Distinct example messages carried by each summary record.
    pub max_examples: usize,
    /// A window's aggregated events become a summary only if there are at
    /// least this many; fewer are forwarded as-is at window end (a summary
    /// would cost more bytes than the events it replaces).
    pub min_summary_count: usize,
    /// Add `logpipe.template_id` to every forwarded event.
    pub annotate_template_id: bool,
    pub drain: DrainConfig,
    pub policy: Policy,
    pub anomaly: AnomalyConfig,
    pub stacktrace: StacktraceConfig,
}

impl Default for ReduceConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window: Duration::from_secs(10),
            time_source: TimeSource::Processing,
            idle_flush: Duration::from_secs(5),
            protect_min_level: Level::Warn,
            error_spam: ErrorSpamConfig::default(),
            keep_new_templates: true,
            max_examples: 2,
            min_summary_count: 4,
            annotate_template_id: false,
            drain: DrainConfig::default(),
            policy: Policy::default(),
            anomaly: AnomalyConfig::default(),
            stacktrace: StacktraceConfig::default(),
        }
    }
}

/// Cumulative per-template counters (exported as metrics).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct TemplateCounters {
    pub events_in: u64,
    pub bytes_in: u64,
    pub kept: u64,
    pub dropped: u64,
    pub sampled_out: u64,
    pub aggregated: u64,
}

/// Engine-wide counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct EngineStats {
    pub events_in: u64,
    pub events_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub kept: u64,
    pub protected: u64,
    pub first_seen_kept: u64,
    pub dropped: u64,
    pub sampled_out: u64,
    pub aggregated: u64,
    pub summaries: u64,
    pub anomalies: u64,
    pub new_templates_flagged: u64,
    pub rate_spikes: u64,
    pub stacktraces_elided: u64,
    pub stacktrace_bytes_saved: u64,
    /// Protected (warn+) events folded into error-spam summaries (also counted
    /// in `aggregated`).
    pub error_spam_aggregated: u64,
    /// Error-spam summary records emitted (also counted in `summaries`).
    pub error_spam_summaries: u64,
}

impl EngineStats {
    /// Fraction of events removed (0.0–1.0).
    pub fn event_reduction(&self) -> f64 {
        reduction(self.events_in, self.events_out)
    }

    /// Fraction of (estimated) bytes removed (0.0–1.0).
    pub fn byte_reduction(&self) -> f64 {
        reduction(self.bytes_in, self.bytes_out)
    }
}

fn reduction(input: u64, output: u64) -> f64 {
    if input == 0 {
        0.0
    } else {
        1.0 - (output as f64 / input as f64)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    NewTemplate,
    RateSpike,
}

impl AnomalyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AnomalyKind::NewTemplate => "new_template",
            AnomalyKind::RateSpike => "rate_spike",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AnomalyRecord {
    pub kind: AnomalyKind,
    pub template_id: ClusterId,
    pub template: String,
    pub at: DateTime<Utc>,
    pub window_count: u64,
    pub baseline: f64,
}

#[derive(Debug)]
struct Aggregation {
    count: u64,
    bytes: u64,
    first_ts: DateTime<Utc>,
    last_ts: DateTime<Utc>,
    max_level: Option<Level>,
    examples: Vec<String>,
    /// The first `min_summary_count - 1` events, kept whole: if the window ends
    /// with no more than these, they are forwarded unchanged.
    held: Vec<LogEvent>,
    /// Finalizers of aggregated events beyond `held`.
    finalizers: EventFinalizers,
}

/// Messages kept per template for parameter statistics (reservoir sampling).
const RESERVOIR: usize = 32;
/// Distinct sources tracked per template (the rest count as "other").
const MAX_SOURCES: usize = 16;
/// Variable positions and distinct values per position tracked in a spam summary.
const MAX_SLOTS: usize = 8;
const MAX_SLOT_VALUES: usize = 8;
/// Occurrences per spam summary whose values are all sampled, then 1 in N.
const SLOT_SAMPLE_ALL: u64 = 64;
const SLOT_SAMPLE_EVERY: u64 = 16;

/// Small bounded frequency table (sources, sample values).
#[derive(Debug, Default, Clone)]
struct TopCounter {
    top: Vec<(Box<str>, u64)>,
    other: u64,
}

impl TopCounter {
    fn add(&mut self, v: &str, cap: usize) {
        if let Some(e) = self.top.iter_mut().find(|(k, _)| &**k == v) {
            e.1 += 1;
        } else if self.top.len() < cap {
            self.top.push((v.into(), 1));
        } else {
            self.other += 1;
        }
    }

    fn sorted(&self) -> Vec<(&str, u64)> {
        let mut v: Vec<(&str, u64)> = self.top.iter().map(|(k, n)| (&**k, *n)).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        v
    }

    fn to_json(&self, limit: usize) -> Value {
        let mut arr: Vec<Value> = self
            .sorted()
            .into_iter()
            .take(limit)
            .map(|(v, n)| serde_json::json!({ "value": v, "count": n }))
            .collect();
        let shown: u64 = arr.iter().filter_map(|x| x["count"].as_u64()).sum();
        let total: u64 = self.top.iter().map(|(_, n)| n).sum::<u64>() + self.other;
        if total > shown {
            arr.push(serde_json::json!({ "value": "<other>", "count": total - shown }));
        }
        Value::Array(arr)
    }
}

/// Per-template error-spam bookkeeping (created on the first protected event).
#[derive(Debug, Default)]
struct SpamState {
    period_start: Option<DateTime<Utc>>,
    period_count: u64,
    in_burst: bool,
    agg: Option<SpamAgg>,
    /// Hashes of important-field values already seen, per field.
    seen: HashMap<String, HashSet<u64>>,
}

#[derive(Debug)]
struct SpamAgg {
    count: u64,
    bytes: u64,
    first_ts: DateTime<Utc>,
    last_ts: DateTime<Utc>,
    max_level: Option<Level>,
    first_example: String,
    last_example: String,
    /// Variable position -> sample values.
    slots: BTreeMap<usize, TopCounter>,
    /// Variable position -> key name taken from raw `key=value` tokens.
    names: BTreeMap<usize, String>,
    /// Occurrences whose values were sampled into `slots`.
    sampled: u64,
    sources: TopCounter,
    /// Low-cardinality origin fields of the first aggregated event (routing).
    fields: Map<String, Value>,
    finalizers: EventFinalizers,
}

/// Origin keys carried on synthetic records so they route like their source.
const ORIGIN_KEYS: [&str; 5] = ["source", "k8s", "service", "host", "file"];

/// The event's origin (`source`, else `service`, `host`, `file`).
pub fn event_source(ev: &LogEvent) -> Option<std::borrow::Cow<'_, str>> {
    ["source", "service", "host", "file"]
        .iter()
        .find_map(|k| ev.get_str(k))
}

/// A template token whose value varies: `<*>` or a masked variable.
fn is_variable_token(t: &str) -> bool {
    t.contains('<')
        && (t.ends_with(WILDCARD)
            || t.contains("<NUM>")
            || t.contains("<IP>")
            || t.contains("<UUID>")
            || t.contains("<HEX>"))
}

#[derive(Debug)]
struct TemplateState {
    template: String,
    counters: TemplateCounters,
    levels: BTreeMap<Level, u64>,
    has_stacktrace: bool,
    first_seen: DateTime<Utc>,
    example: String,
    window_count: u64,
    ewma: f64,
    windows_observed: u32,
    spike_flagged: bool,
    sample_counter: u64,
    agg: Option<Aggregation>,
    reservoir: Vec<String>,
    last_seen: DateTime<Utc>,
    sources: TopCounter,
    spam: Option<Box<SpamState>>,
}

/// Value distribution of one wildcard position of a template.
#[derive(Debug, Clone, Serialize)]
pub struct SlotReport {
    pub position: usize,
    /// Most frequent values with their share of the sampled messages.
    pub top_values: Vec<(String, f64)>,
}

/// Per-template view used by reports and the diagnosis layer.
#[derive(Debug, Clone, Serialize)]
pub struct TemplateReport {
    pub id: ClusterId,
    pub template: String,
    pub counters: TemplateCounters,
    pub levels: BTreeMap<Level, u64>,
    pub dominant_level: Option<Level>,
    pub has_stacktrace: bool,
    pub first_seen: DateTime<Utc>,
    pub example: String,
    /// Share of total input bytes (0.0–1.0).
    pub byte_share: f64,
    /// Share of total input events (0.0–1.0).
    pub event_share: f64,
    /// The template with wildcards filled by their dominant value (≥ 50% of
    /// sampled messages), e.g. `"GET /healthz …" "kube-probe/1.29"`. This is
    /// what names the culprit when Drain generalised similar lines together.
    pub dominant_instance: String,
    pub slots: Vec<SlotReport>,
    pub last_seen: DateTime<Utc>,
    /// Most frequent origins (`source` field, else `service`/`host`/`file`)
    /// with their share of the template's events.
    pub sources: Vec<(String, f64)>,
    /// Distinct origins seen (tracking stops at 16).
    pub source_count: usize,
}

pub struct ReductionEngine {
    cfg: ReduceConfig,
    window: chrono::Duration,
    new_template_warmup: chrono::Duration,
    drain: Drain,
    stack: StacktraceDeduper,
    templates: HashMap<ClusterId, TemplateState>,
    window_start: Option<DateTime<Utc>>,
    first_event: Option<DateTime<Utc>>,
    stats: EngineStats,
    anomalies: Vec<AnomalyRecord>,
    rng: Rng,
    last_event_wall: std::time::Instant,
}

const MAX_ANOMALY_HISTORY: usize = 1024;

impl ReductionEngine {
    pub fn new(cfg: ReduceConfig) -> Self {
        let window = chrono::Duration::from_std(cfg.window.max(Duration::from_millis(100)))
            .unwrap_or(chrono::Duration::seconds(10));
        let new_template_warmup =
            chrono::Duration::from_std(cfg.anomaly.new_template.warmup).unwrap_or_default();
        Self {
            drain: Drain::new(cfg.drain.clone()),
            stack: StacktraceDeduper::new(cfg.stacktrace.clone()),
            window,
            new_template_warmup,
            cfg,
            templates: HashMap::new(),
            window_start: None,
            first_event: None,
            stats: EngineStats::default(),
            anomalies: Vec::new(),
            rng: Rng::new(0x10_9b1b),
            last_event_wall: std::time::Instant::now(),
        }
    }

    pub fn config(&self) -> &ReduceConfig {
        &self.cfg
    }

    pub fn stats(&self) -> &EngineStats {
        &self.stats
    }

    pub fn anomalies(&self) -> &[AnomalyRecord] {
        &self.anomalies
    }

    pub fn template_count(&self) -> usize {
        self.drain.cluster_count()
    }

    pub fn template_counters(&self) -> impl Iterator<Item = (ClusterId, &TemplateCounters)> {
        self.templates.iter().map(|(id, s)| (*id, &s.counters))
    }

    fn now_for(&self, ev: &LogEvent) -> DateTime<Utc> {
        match self.cfg.time_source {
            TimeSource::Event => ev.timestamp,
            TimeSource::Processing => Utc::now(),
        }
    }

    /// Process one event, appending forwarded/summary/anomaly events to `out`.
    pub fn process(&mut self, mut ev: LogEvent, out: &mut Vec<LogEvent>) {
        let now = self.now_for(&ev);
        self.last_event_wall = std::time::Instant::now();
        self.advance_clock(now, out);
        let first_event = *self.first_event.get_or_insert(now);

        let size = ev.estimated_size() as u64;
        self.stats.events_in += 1;
        self.stats.bytes_in += size;

        let m = self.drain.add(&ev.message);
        let id = m.cluster_id;
        let is_new = m.kind == MatchKind::Created;

        let state = self.templates.entry(id).or_insert_with(|| TemplateState {
            template: String::new(),
            counters: TemplateCounters::default(),
            levels: BTreeMap::new(),
            has_stacktrace: false,
            first_seen: now,
            example: ev.message.chars().take(512).collect(),
            window_count: 0,
            ewma: 0.0,
            windows_observed: 0,
            spike_flagged: false,
            sample_counter: 0,
            agg: None,
            reservoir: Vec::new(),
            last_seen: now,
            sources: TopCounter::default(),
            spam: None,
        });
        if m.kind != MatchKind::Existing || state.template.is_empty() {
            state.template = self
                .drain
                .cluster(id)
                .map(|c| c.template())
                .unwrap_or_default();
        }
        state.counters.events_in += 1;
        state.counters.bytes_in += size;
        state.window_count += 1;
        state.last_seen = state.last_seen.max(now);
        if let Some(src) = event_source(&ev) {
            state.sources.add(&src, MAX_SOURCES);
        } else {
            state.sources.other += 1;
        }
        *state
            .levels
            .entry(ev.level.unwrap_or(Level::Info))
            .or_default() += 1;
        if !state.has_stacktrace && self.stack.has_trace(&ev) {
            state.has_stacktrace = true;
        }
        if state.reservoir.len() < RESERVOIR {
            state.reservoir.push(ev.message.clone());
        } else {
            let j = self.rng.below(state.counters.events_in) as usize;
            if j < RESERVOIR {
                state.reservoir[j].clone_from(&ev.message);
            }
        }

        // --- anomaly signals -------------------------------------------------
        let nt = &self.cfg.anomaly.new_template;
        if is_new && nt.enabled && now - first_event >= self.new_template_warmup {
            ev.add_flag(AnomalyKind::NewTemplate.as_str());
            self.stats.anomalies += 1;
            self.stats.new_templates_flagged += 1;
            push_capped(
                &mut self.anomalies,
                AnomalyRecord {
                    kind: AnomalyKind::NewTemplate,
                    template_id: id,
                    template: state.template.clone(),
                    at: now,
                    window_count: state.window_count,
                    baseline: 0.0,
                },
            );
        }
        let sp = &self.cfg.anomaly.spike;
        if sp.enabled
            && !state.spike_flagged
            && state.windows_observed >= sp.warmup_windows
            && state.window_count >= sp.min_count
            && state.window_count as f64 > sp.factor * state.ewma.max(1.0)
        {
            state.spike_flagged = true;
            let record = AnomalyRecord {
                kind: AnomalyKind::RateSpike,
                template_id: id,
                template: state.template.clone(),
                at: now,
                window_count: state.window_count,
                baseline: state.ewma,
            };
            let spike = spike_event(&record, &ev, self.cfg.window);
            self.stats.anomalies += 1;
            self.stats.rate_spikes += 1;
            push_capped(&mut self.anomalies, record);
            // (inline `emit`: `state` still borrows `self.templates`)
            self.stats.events_out += 1;
            self.stats.bytes_out += spike.estimated_size() as u64;
            out.push(spike);
        }

        // --- decide ----------------------------------------------------------
        let protected = ev.level.is_some_and(|l| l >= self.cfg.protect_min_level);
        if protected && self.cfg.error_spam.enabled {
            let sc = &self.cfg.error_spam;
            let spam = state.spam.get_or_insert_with(Box::default);
            let (over, rolled) = spam.observe(now, sc);
            // Novel occurrences are never aggregated: a new template, one that
            // generalised the template, a new important-field value, an unseen
            // stack trace.
            let mut novel = is_new || m.kind == MatchKind::TemplateChanged;
            if !sc.important_fields.is_empty() {
                novel |= spam.record_important(&ev, &self.drain, sc);
            }
            if over && !novel && self.stack.trace_known(&ev) == Some(false) {
                novel = true;
            }
            if let Some((agg, kept)) = rolled {
                let s = spam_summary_event(id, &state.template, agg, kept, sc.sample_values);
                self.stats.summaries += 1;
                self.stats.error_spam_summaries += 1;
                self.stats.events_out += 1;
                self.stats.bytes_out += s.estimated_size() as u64;
                out.push(s);
            }
            if over && !novel {
                state.counters.aggregated += 1;
                self.stats.aggregated += 1;
                self.stats.error_spam_aggregated += 1;
                let agg = spam.agg.get_or_insert_with(|| SpamAgg::new(&ev));
                agg.add(ev, size, &self.drain, id);
                return;
            }
        }
        let action = if protected {
            self.stats.protected += 1;
            Action::Keep
        } else if is_new && self.cfg.keep_new_templates {
            self.stats.first_seen_kept += 1;
            Action::Keep
        } else {
            self.cfg
                .policy
                .decide(&PolicyInput {
                    event: &ev,
                    template: &state.template,
                    window_count: state.window_count,
                })
                .0
        };

        match action {
            Action::Keep => {
                state.counters.kept += 1;
                self.stats.kept += 1;
                self.forward(ev, id, out);
            }
            Action::Drop => {
                state.counters.dropped += 1;
                self.stats.dropped += 1;
                // finalizers drop here => acknowledged as intentionally handled
            }
            Action::Sample { one_in } => {
                let n = u64::from(one_in.max(1));
                state.sample_counter += 1;
                if (state.sample_counter - 1).is_multiple_of(n) {
                    state.counters.kept += 1;
                    self.stats.kept += 1;
                    ev.meta_mut().insert("sample_rate".into(), Value::from(n));
                    self.forward(ev, id, out);
                } else {
                    state.counters.sampled_out += 1;
                    self.stats.sampled_out += 1;
                }
            }
            Action::Aggregate => {
                state.counters.aggregated += 1;
                self.stats.aggregated += 1;
                let max_examples = self.cfg.max_examples;
                let hold = self.cfg.min_summary_count.saturating_sub(1).max(1);
                let agg = state.agg.get_or_insert_with(|| Aggregation {
                    count: 0,
                    bytes: 0,
                    first_ts: ev.timestamp,
                    last_ts: ev.timestamp,
                    max_level: ev.level,
                    examples: Vec::new(),
                    held: Vec::new(),
                    finalizers: EventFinalizers::default(),
                });
                agg.count += 1;
                agg.bytes += size;
                agg.first_ts = agg.first_ts.min(ev.timestamp);
                agg.last_ts = agg.last_ts.max(ev.timestamp);
                agg.max_level = agg.max_level.max(ev.level);
                if agg.examples.len() < max_examples && !agg.examples.contains(&ev.message) {
                    agg.examples.push(ev.message.clone());
                }
                if agg.held.len() < hold {
                    agg.held.push(ev);
                } else {
                    agg.finalizers.merge(ev.finalizers.take());
                }
            }
        }
    }

    fn forward(&mut self, mut ev: LogEvent, id: ClusterId, out: &mut Vec<LogEvent>) {
        if self.cfg.annotate_template_id {
            ev.meta_mut().insert("template_id".into(), Value::from(id));
        }
        match self.stack.process(&mut ev) {
            TraceOutcome::Elided { bytes_saved } => {
                self.stats.stacktraces_elided += 1;
                self.stats.stacktrace_bytes_saved += bytes_saved as u64;
            }
            TraceOutcome::Full | TraceOutcome::NoTrace => {}
        }
        self.emit(ev, out);
    }

    fn emit(&mut self, ev: LogEvent, out: &mut Vec<LogEvent>) {
        self.stats.events_out += 1;
        self.stats.bytes_out += ev.estimated_size() as u64;
        out.push(ev);
    }

    /// Periodic wall-clock tick. Processing time: closes due windows.
    /// Event time: if no event arrived for a whole window, flush pending
    /// summaries so an idle source still gets its data (and acks) out.
    pub fn tick(&mut self, now: DateTime<Utc>, out: &mut Vec<LogEvent>) {
        match self.cfg.time_source {
            TimeSource::Processing => self.advance_clock(now, out),
            TimeSource::Event => {
                if self.last_event_wall.elapsed() >= self.cfg.idle_flush
                    && self.templates.values().any(|t| t.agg.is_some())
                {
                    self.flush(out);
                }
            }
        }
    }

    /// Emit all pending summaries (shutdown / end of replay).
    pub fn flush(&mut self, out: &mut Vec<LogEvent>) {
        if let Some(start) = self.window_start {
            self.close_window(start, start + self.window, 1, out);
            self.window_start = Some(start + self.window);
        }
        self.emit_spam_summaries(None, out);
    }

    /// Emit pending error-spam summaries whose period ended by `until` (all if `None`).
    fn emit_spam_summaries(&mut self, until: Option<DateTime<Utc>>, out: &mut Vec<LogEvent>) {
        let interval = chrono::Duration::from_std(self.cfg.error_spam.interval)
            .unwrap_or(chrono::Duration::seconds(60));
        let sample_values = self.cfg.error_spam.sample_values;
        let mut summaries = Vec::new();
        for (id, st) in &mut self.templates {
            let Some(spam) = st.spam.as_mut() else {
                continue;
            };
            let due = match (until, spam.period_start) {
                (None, _) => true,
                (Some(end), Some(start)) => start + interval <= end,
                (Some(_), None) => true,
            };
            if due && let Some(agg) = spam.agg.take() {
                let kept = spam.period_count.saturating_sub(agg.count);
                summaries.push(spam_summary_event(
                    *id,
                    &st.template,
                    agg,
                    kept,
                    sample_values,
                ));
            }
        }
        summaries.sort_by_key(|e| e.timestamp);
        for s in summaries {
            self.stats.summaries += 1;
            self.stats.error_spam_summaries += 1;
            self.emit(s, out);
        }
    }

    fn advance_clock(&mut self, now: DateTime<Utc>, out: &mut Vec<LogEvent>) {
        let Some(start) = self.window_start else {
            self.window_start = Some(align(now, self.window));
            return;
        };
        let end = start + self.window;
        if now < end {
            return;
        }
        let elapsed = ((now - start).num_milliseconds() / self.window.num_milliseconds().max(1))
            .max(1) as u32;
        self.close_window(start, end, elapsed, out);
        self.window_start = Some(start + self.window * elapsed as i32);
    }

    /// Close the current window: emit summaries, update baselines. `elapsed` is
    /// the number of whole windows since `start` (gaps decay the baseline).
    fn close_window(
        &mut self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        elapsed: u32,
        out: &mut Vec<LogEvent>,
    ) {
        self.emit_spam_summaries(Some(end), out);
        let alpha = self.cfg.anomaly.spike.ewma_alpha.clamp(0.0, 1.0);
        let mut summaries = Vec::new();
        let mut singles = Vec::new();
        let mut dead = Vec::new();
        for (id, st) in &mut self.templates {
            match st.agg.take() {
                Some(agg) if agg.count as usize == agg.held.len() => singles.extend(agg.held),
                Some(agg) => summaries.push(summary_event(*id, &st.template, agg, start, end)),
                None => {}
            }
            let count = st.window_count as f64;
            st.ewma = if st.windows_observed == 0 {
                count
            } else {
                alpha * count + (1.0 - alpha) * st.ewma
            };
            if elapsed > 1 {
                st.ewma *= (1.0 - alpha).powi(elapsed as i32 - 1);
            }
            st.windows_observed = st.windows_observed.saturating_add(elapsed);
            st.window_count = 0;
            st.spike_flagged = false;
            if self.drain.cluster(*id).is_none() {
                if let Some(agg) = st.spam.as_mut().and_then(|sp| sp.agg.take()) {
                    let sample_values = self.cfg.error_spam.sample_values;
                    summaries.push(spam_summary_event(*id, &st.template, agg, 0, sample_values));
                    self.stats.error_spam_summaries += 1;
                }
                dead.push(*id);
            }
        }
        for id in dead {
            self.templates.remove(&id);
        }
        singles.sort_by_key(|e| e.timestamp);
        for ev in singles {
            self.emit(ev, out);
        }
        summaries.sort_by_key(|e| e.timestamp);
        for s in summaries {
            self.stats.summaries += 1;
            self.emit(s, out);
        }
    }

    /// Snapshot of all templates, sorted by input bytes (largest first).
    pub fn template_reports(&self) -> Vec<TemplateReport> {
        let total_bytes = self.stats.bytes_in.max(1) as f64;
        let total_events = self.stats.events_in.max(1) as f64;
        let mut v: Vec<TemplateReport> = self
            .templates
            .iter()
            .map(|(id, s)| TemplateReport {
                id: *id,
                template: s.template.clone(),
                counters: s.counters,
                levels: s.levels.clone(),
                dominant_level: s
                    .levels
                    .iter()
                    .max_by_key(|(l, n)| (**n, std::cmp::Reverse(**l)))
                    .map(|(l, _)| *l),
                has_stacktrace: s.has_stacktrace,
                first_seen: s.first_seen,
                example: s.example.clone(),
                byte_share: s.counters.bytes_in as f64 / total_bytes,
                event_share: s.counters.events_in as f64 / total_events,
                dominant_instance: String::new(),
                slots: Vec::new(),
                last_seen: s.last_seen,
                sources: {
                    let n = s.counters.events_in.max(1) as f64;
                    s.sources
                        .sorted()
                        .into_iter()
                        .take(5)
                        .map(|(k, c)| (k.to_owned(), c as f64 / n))
                        .collect()
                },
                source_count: s.sources.top.len(),
            })
            .collect();
        v.sort_by(|a, b| {
            b.counters
                .bytes_in
                .cmp(&a.counters.bytes_in)
                .then(a.id.cmp(&b.id))
        });
        for r in &mut v {
            self.fill_slots(r);
        }
        v
    }

    /// Wildcard value statistics from the template's reservoir sample.
    fn fill_slots(&self, r: &mut TemplateReport) {
        let (Some(cluster), Some(state)) = (self.drain.cluster(r.id), self.templates.get(&r.id))
        else {
            r.dominant_instance = r.template.clone();
            return;
        };
        let template: Vec<&str> = cluster.tokens().collect();
        let mut counts: BTreeMap<usize, HashMap<String, usize>> = BTreeMap::new();
        let mut samples = 0usize;
        for msg in &state.reservoir {
            let toks = self.drain.tokenize(msg);
            if toks.len() != template.len() {
                continue;
            }
            samples += 1;
            for (i, (t, v)) in template.iter().zip(toks).enumerate() {
                if t.ends_with(WILDCARD) {
                    *counts.entry(i).or_default().entry(v).or_default() += 1;
                }
            }
        }
        let mut instance: Vec<String> = template.iter().map(|t| (*t).to_owned()).collect();
        for (pos, values) in counts {
            let mut top: Vec<(String, usize)> = values.into_iter().collect();
            top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            top.truncate(3);
            let shares: Vec<(String, f64)> = top
                .into_iter()
                .map(|(v, n)| (v, n as f64 / samples.max(1) as f64))
                .collect();
            if let Some((v, share)) = shares.first()
                && *share >= 0.5
            {
                instance[pos].clone_from(v);
            }
            r.slots.push(SlotReport {
                position: pos,
                top_values: shares,
            });
        }
        r.dominant_instance = instance.join(" ");
    }
}

impl SpamState {
    /// Count one protected occurrence at `now`. Returns whether it exceeds the
    /// verbatim budget of the current interval, and the previous interval's
    /// pending aggregate (with its verbatim count) if this occurrence rolled it.
    fn observe(
        &mut self,
        now: DateTime<Utc>,
        cfg: &ErrorSpamConfig,
    ) -> (bool, Option<(SpamAgg, u64)>) {
        let interval =
            chrono::Duration::from_std(cfg.interval).unwrap_or(chrono::Duration::seconds(60));
        let mut rolled = None;
        let roll = match self.period_start {
            None => true,
            Some(start) if now >= start + interval => {
                if let Some(agg) = self.agg.take() {
                    let kept = self.period_count.saturating_sub(agg.count);
                    rolled = Some((agg, kept));
                }
                // still above the rate threshold, and no silent interval since
                self.in_burst = self.period_count > cfg.keep_first && now < start + interval * 2;
                true
            }
            Some(_) => false,
        };
        if roll {
            self.period_start = Some(now);
            self.period_count = 0;
        }
        self.period_count += 1;
        let budget = if self.in_burst {
            cfg.keep_per_interval
        } else {
            cfg.keep_first
        };
        (self.period_count > budget, rolled)
    }

    /// Record the event's important-field values; true if any was new.
    fn record_important(&mut self, ev: &LogEvent, drain: &Drain, cfg: &ErrorSpamConfig) -> bool {
        let mut novel = false;
        for field in &cfg.important_fields {
            let value: Option<String> = match ev.get_str(field) {
                Some(v) => Some(v.into_owned()),
                None => drain.with_raw_tokens(&ev.message, |toks| kv_value(toks, field)),
            };
            let Some(value) = value else { continue };
            let seen = self.seen.entry(field.clone()).or_default();
            let h = fnv1a64(value.as_bytes());
            if !seen.contains(&h) && seen.len() < cfg.max_tracked_values {
                seen.insert(h);
                novel = true;
            }
        }
        novel
    }
}

/// Value of `key=value` / `key:value` among raw message tokens (quotes trimmed).
fn kv_value(tokens: &[std::borrow::Cow<'_, str>], key: &str) -> Option<String> {
    tokens.iter().find_map(|t| {
        let rest = t.strip_prefix(key)?;
        let v = rest.strip_prefix('=').or_else(|| rest.strip_prefix(':'))?;
        Some(v.trim_matches(is_value_punct).to_owned())
    })
}

/// `key=value` with an identifier-like key.
fn raw_kv(token: &str) -> Option<(&str, &str)> {
    let (k, v) = token.split_once('=')?;
    let ident = !k.is_empty()
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    ident.then_some((k, v))
}

fn is_value_punct(c: char) -> bool {
    matches!(
        c,
        '"' | '\'' | ',' | ';' | '\\' | '(' | ')' | '[' | ']' | '{' | '}'
    )
}

impl SpamAgg {
    fn new(first: &LogEvent) -> Self {
        let mut fields = Map::new();
        for key in ORIGIN_KEYS {
            if let Some(v) = first.fields.get(key) {
                fields.insert(key.into(), v.clone());
            }
        }
        Self {
            count: 0,
            bytes: 0,
            first_ts: first.timestamp,
            last_ts: first.timestamp,
            max_level: first.level,
            first_example: crate::util::truncate_utf8(&first.message, 256).to_owned(),
            last_example: String::new(),
            slots: BTreeMap::new(),
            names: BTreeMap::new(),
            sampled: 0,
            sources: TopCounter::default(),
            fields,
            finalizers: EventFinalizers::default(),
        }
    }

    fn add(&mut self, mut ev: LogEvent, size: u64, drain: &Drain, id: ClusterId) {
        self.count += 1;
        self.bytes += size;
        self.first_ts = self.first_ts.min(ev.timestamp);
        self.last_ts = self.last_ts.max(ev.timestamp);
        self.max_level = self.max_level.max(ev.level);
        if let Some(src) = event_source(&ev) {
            self.sources.add(&src, MAX_SOURCES);
        }
        // origin fields stay only while every aggregated event shares them
        self.fields.retain(|k, v| ev.fields.get(k) == Some(v));
        // sample the actual values behind the template's variable positions
        // (every occurrence at first, then 1 in 16: this runs on the hot path)
        let sample = self.count <= SLOT_SAMPLE_ALL || self.count.is_multiple_of(SLOT_SAMPLE_EVERY);
        if sample {
            self.sampled += 1;
        }
        if let Some(cluster) = drain.cluster(id).filter(|_| sample) {
            drain.with_raw_tokens(&ev.message, |raw| {
                if raw.len() != cluster.token_count() {
                    return;
                }
                for (i, (t, v)) in cluster.tokens().zip(raw).enumerate() {
                    if !is_variable_token(t)
                        || (self.slots.len() >= MAX_SLOTS && !self.slots.contains_key(&i))
                    {
                        continue;
                    }
                    let v: &str = v;
                    let value = match t.split_once('=') {
                        Some((k, _)) if t != WILDCARD => v
                            .strip_prefix(k)
                            .and_then(|r| r.strip_prefix('='))
                            .unwrap_or(v),
                        // `<*>` over `key=value` tokens: name the slot by the key
                        _ => match raw_kv(v) {
                            Some((k, val)) => {
                                self.names.entry(i).or_insert_with(|| k.to_owned());
                                val
                            }
                            None => v,
                        },
                    };
                    let value = value.trim_matches(is_value_punct);
                    self.slots
                        .entry(i)
                        .or_default()
                        .add(crate::util::truncate_utf8(value, 128), MAX_SLOT_VALUES);
                }
            });
        }
        self.last_example = std::mem::take(&mut ev.message);
        self.finalizers.merge(ev.finalizers.take());
    }
}

/// Name for a variable position: the `key` of `key=<*>`, else the preceding
/// literal token (`pod "<UUID>"` -> `pod`), else `#<position>`.
fn slot_name(tokens: &[&str], i: usize) -> String {
    let t = tokens.get(i).copied().unwrap_or_default();
    if let Some((k, _)) = t.split_once(['=', ':'])
        && !k.is_empty()
        && !k.contains('<')
    {
        return k
            .trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '.')
            .to_owned();
    }
    if i > 0 && !tokens[i - 1].contains('<') {
        let prev = tokens[i - 1].trim_matches(|c: char| !c.is_alphanumeric() && c != '_');
        if !prev.is_empty() {
            return prev.to_owned();
        }
    }
    format!("#{i}")
}

fn spam_summary_event(
    id: ClusterId,
    template: &str,
    agg: SpamAgg,
    kept: u64,
    sample_values: usize,
) -> LogEvent {
    let tokens: Vec<&str> = template.split(' ').collect();
    let mut values = Map::new();
    for (pos, counter) in &agg.slots {
        let mut name = agg
            .names
            .get(pos)
            .cloned()
            .unwrap_or_else(|| slot_name(&tokens, *pos));
        if values.contains_key(&name) {
            name = format!("{name}#{pos}");
        }
        values.insert(name, counter.to_json(sample_values.max(1)));
    }
    let mut ev = LogEvent {
        timestamp: agg.last_ts,
        message: format!(
            "[logpipe] error template repeated {} more times between {} and {} ({} kept verbatim): {}",
            agg.count,
            agg.first_ts.format("%H:%M:%S%.3fZ"),
            agg.last_ts.format("%H:%M:%S%.3fZ"),
            kept,
            template
        ),
        level: agg.max_level,
        fields: agg.fields,
        finalizers: agg.finalizers,
    };
    let meta = ev.meta_mut();
    meta.insert("kind".into(), "summary".into());
    meta.insert("reason".into(), "error_spam".into());
    meta.insert("template_id".into(), Value::from(id));
    meta.insert("template".into(), template.into());
    meta.insert("count".into(), Value::from(agg.count));
    meta.insert("kept".into(), Value::from(kept));
    meta.insert("bytes".into(), Value::from(agg.bytes));
    meta.insert(
        "first_ts".into(),
        agg.first_ts
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
            .into(),
    );
    meta.insert(
        "last_ts".into(),
        agg.last_ts
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
            .into(),
    );
    if !agg.sources.top.is_empty() {
        meta.insert("sources".into(), agg.sources.to_json(5));
    }
    if !values.is_empty() {
        meta.insert("values".into(), Value::Object(values));
        meta.insert("values_sampled".into(), Value::from(agg.sampled));
    }
    let mut examples = vec![Value::String(agg.first_example)];
    if !agg.last_example.is_empty() {
        examples.push(Value::String(
            crate::util::truncate_utf8(&agg.last_example, 256).to_owned(),
        ));
    }
    meta.insert("examples".into(), Value::Array(examples));
    ev
}

fn push_capped(v: &mut Vec<AnomalyRecord>, r: AnomalyRecord) {
    if v.len() >= MAX_ANOMALY_HISTORY {
        v.remove(0);
    }
    v.push(r);
}

fn align(t: DateTime<Utc>, window: chrono::Duration) -> DateTime<Utc> {
    let w = window.num_milliseconds().max(1);
    let ms = t.timestamp_millis();
    DateTime::from_timestamp_millis(ms - ms.rem_euclid(w)).unwrap_or(t)
}

fn human(d: chrono::Duration) -> String {
    humantime::format_duration(d.to_std().unwrap_or_default()).to_string()
}

fn summary_event(
    id: ClusterId,
    template: &str,
    agg: Aggregation,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> LogEvent {
    let mut held = agg.held.into_iter();
    let first = held
        .next()
        .expect("an aggregation holds at least one event");
    let mut fields = first.fields;
    fields.remove("logpipe");
    let mut finalizers = first.finalizers;
    for mut ev in held {
        finalizers.merge(ev.finalizers.take());
    }
    finalizers.merge(agg.finalizers);
    let mut ev = LogEvent {
        timestamp: agg.last_ts,
        message: format!(
            "[logpipe] template repeated {} times in {}: {}",
            agg.count,
            human(end - start),
            template
        ),
        level: agg.max_level,
        fields,
        finalizers,
    };
    // Kept deliberately small: a summary must cost far less than what it replaces.
    let meta = ev.meta_mut();
    meta.insert("kind".into(), "summary".into());
    meta.insert("template_id".into(), Value::from(id));
    meta.insert("count".into(), Value::from(agg.count));
    meta.insert("bytes".into(), Value::from(agg.bytes));
    meta.insert("window_start".into(), start.to_rfc3339().into());
    meta.insert("window_end".into(), end.to_rfc3339().into());
    meta.insert(
        "examples".into(),
        Value::Array(
            agg.examples
                .into_iter()
                .map(|e| Value::String(crate::util::truncate_utf8(&e, 256).to_owned()))
                .collect(),
        ),
    );
    ev
}

fn spike_event(r: &AnomalyRecord, trigger: &LogEvent, window: Duration) -> LogEvent {
    let mut fields = Map::new();
    // carry low-cardinality origin metadata so the alert routes like its source
    for key in ["source", "k8s", "service", "host", "file"] {
        if let Some(v) = trigger.fields.get(key) {
            fields.insert(key.into(), v.clone());
        }
    }
    let mut ev = LogEvent {
        timestamp: r.at,
        message: format!(
            "[logpipe] template rate spike: {} events in the current {} window vs baseline {:.1}: {}",
            r.window_count,
            humantime::format_duration(window),
            r.baseline,
            r.template
        ),
        level: Some(Level::Warn),
        fields,
        finalizers: EventFinalizers::default(),
    };
    let meta = ev.meta_mut();
    meta.insert("kind".into(), "anomaly".into());
    meta.insert("anomaly".into(), r.kind.as_str().into());
    meta.insert("template_id".into(), Value::from(r.template_id));
    meta.insert("template".into(), r.template.clone().into());
    meta.insert("window_count".into(), Value::from(r.window_count));
    meta.insert("baseline".into(), Value::from(r.baseline));
    ev.add_flag(r.kind.as_str());
    ev
}

/// Distinct sources seen in a set of events (helper for reports).
pub fn distinct_sources<'a>(events: impl Iterator<Item = &'a LogEvent>) -> BTreeSet<String> {
    events
        .filter_map(|e| e.get_str("source").map(|s| s.into_owned()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::ack::{AckTracker, DeliveryStatus, Finalizer};

    fn cfg() -> ReduceConfig {
        ReduceConfig {
            time_source: TimeSource::Event,
            anomaly: AnomalyConfig {
                new_template: NewTemplateConfig {
                    enabled: true,
                    warmup: Duration::from_secs(30),
                },
                spike: SpikeConfig {
                    min_count: 20,
                    warmup_windows: 2,
                    ..SpikeConfig::default()
                },
            },
            ..ReduceConfig::default()
        }
    }

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_765_000_000 + secs, 0).unwrap()
    }

    fn info(msg: String, secs: i64) -> LogEvent {
        LogEvent::new(msg)
            .with_level(Level::Info)
            .with_timestamp(at(secs))
    }

    #[test]
    fn aggregates_chatty_info_and_keeps_errors() {
        let mut e = ReductionEngine::new(cfg());
        let mut out = Vec::new();
        for i in 0..1000 {
            e.process(
                info(format!("GET /healthz 200 {}ms", i % 7), i / 100),
                &mut out,
            );
            if i % 100 == 0 {
                e.process(
                    LogEvent::new(format!("db timeout after {i}ms"))
                        .with_level(Level::Error)
                        .with_timestamp(at(i / 100)),
                    &mut out,
                );
            }
        }
        e.flush(&mut out);
        let errors = out.iter().filter(|e| e.level == Some(Level::Error)).count();
        assert_eq!(errors, 10, "every error survives");
        let summaries: Vec<_> = out
            .iter()
            .filter(|e| e.get_str("logpipe.kind").as_deref() == Some("summary"))
            .collect();
        assert!(!summaries.is_empty());
        let summarised: u64 = summaries
            .iter()
            .map(|s| s.get_path("logpipe.count").unwrap().as_u64().unwrap())
            .sum();
        let s = e.stats();
        assert_eq!(summarised, s.aggregated, "summary counts add up");
        assert_eq!(s.events_in, 1010);
        assert_eq!(
            s.kept + s.aggregated + s.dropped + s.sampled_out,
            s.events_in
        );
        assert!(s.event_reduction() > 0.9, "{}", s.event_reduction());
        assert!(summaries[0].message.contains("template repeated"));
        assert!(summaries[0].message.contains("GET /healthz <NUM> <NUM>"));
    }

    #[test]
    fn flags_new_templates_after_warmup_only() {
        let mut e = ReductionEngine::new(cfg());
        let mut out = Vec::new();
        e.process(info("service started".into(), 0), &mut out);
        assert!(!out[0].has_flag("new_template"), "inside warmup");
        e.process(
            info("circuit breaker opened for payments".into(), 60),
            &mut out,
        );
        assert!(out.last().unwrap().has_flag("new_template"));
        assert_eq!(e.anomalies().len(), 1);
        assert_eq!(e.anomalies()[0].kind, AnomalyKind::NewTemplate);
    }

    #[test]
    fn detects_rate_spike_against_baseline() {
        let mut e = ReductionEngine::new(cfg());
        let mut out = Vec::new();
        // baseline: 2 per 10s window for 5 windows
        for w in 0..5 {
            for k in 0..2 {
                e.process(
                    info(format!("retrying call attempt={k}"), w * 10 + k),
                    &mut out,
                );
            }
        }
        assert!(
            e.anomalies()
                .iter()
                .all(|a| a.kind != AnomalyKind::RateSpike)
        );
        // storm: 200 in one window
        for k in 0..200 {
            e.process(
                info(format!("retrying call attempt={k}"), 50 + k / 40),
                &mut out,
            );
        }
        let spikes: Vec<_> = e
            .anomalies()
            .iter()
            .filter(|a| a.kind == AnomalyKind::RateSpike)
            .collect();
        assert_eq!(spikes.len(), 1, "flagged once per window");
        assert!(spikes[0].template.starts_with("retrying call"));
        let spike_ev = out
            .iter()
            .find(|e| e.has_flag("rate_spike"))
            .expect("spike event emitted");
        assert_eq!(spike_ev.level, Some(Level::Warn));
    }

    #[test]
    fn sampling_and_drop_actions() {
        let policy: Policy = serde_norway::from_str(
            "rules:\n  - name: s\n    when: { template: '^sampled' }\n    action: { sample: { one_in: 10 } }\n  - name: d\n    when: { template: '^dropped' }\n    action: drop\n",
        )
        .unwrap();
        let mut e = ReductionEngine::new(ReduceConfig { policy, ..cfg() });
        let mut out = Vec::new();
        for i in 0..100 {
            e.process(info(format!("sampled line {i}"), 0), &mut out);
            e.process(info(format!("dropped line {i}"), 0), &mut out);
        }
        // first-seen keeps one of each; then 99 sampled at 1/10 => 10; drops => 0
        let sampled = out
            .iter()
            .filter(|e| e.message.starts_with("sampled"))
            .count();
        let dropped = out
            .iter()
            .filter(|e| e.message.starts_with("dropped"))
            .count();
        assert_eq!(sampled, 1 + 10);
        assert_eq!(dropped, 1);
        assert!(out.iter().skip(2).all(
            |e| e.get_path("logpipe.sample_rate").is_some() || e.message.starts_with("dropped")
        ));
    }

    #[test]
    fn summary_carries_finalizers_of_aggregated_events() {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut tracker = AckTracker::starting_at(0);
        let mut e = ReductionEngine::new(cfg());
        let mut out = Vec::new();
        for i in 0..50u64 {
            let seq = tracker.register((i + 1) * 10);
            let mut ev = info(format!("chatty event {i}"), 0);
            ev.finalizers = EventFinalizers::single(Finalizer::new(0, seq, tx.clone()));
            e.process(ev, &mut out);
        }
        // pass-through events: drop them => acked
        let passthrough = std::mem::take(&mut out);
        assert_eq!(passthrough.len(), 2, "first 2 of the window pass");
        drop(passthrough);
        while let Ok(a) = rx.try_recv() {
            tracker.ack(a.seq, a.status);
        }
        assert_eq!(tracker.committed(), 20, "aggregated events still pending");
        e.flush(&mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].finalizers.len(), 48);
        drop(out);
        while let Ok(a) = rx.try_recv() {
            assert_eq!(a.status, DeliveryStatus::Delivered);
            tracker.ack(a.seq, a.status);
        }
        assert_eq!(
            tracker.committed(),
            500,
            "summary delivery commits everything"
        );
    }

    #[test]
    fn stacktraces_are_deduplicated_but_errors_kept() {
        let mut e = ReductionEngine::new(ReduceConfig {
            error_spam: ErrorSpamConfig {
                enabled: false,
                ..ErrorSpamConfig::default()
            },
            ..cfg()
        });
        let mut out = Vec::new();
        let trace: String = (0..30)
            .map(|i| format!("\tat com.example.Handler.m{i}(Handler.java:{i})\n"))
            .collect();
        for i in 0..20 {
            e.process(
                LogEvent::new(format!("request {i} failed"))
                    .with_level(Level::Error)
                    .with_timestamp(at(i))
                    .with_field(
                        "stack_trace",
                        format!("java.lang.IllegalStateException\n{trace}"),
                    ),
                &mut out,
            );
        }
        assert_eq!(out.len(), 20);
        let s = e.stats();
        assert_eq!(s.stacktraces_elided, 19);
        assert!(s.byte_reduction() > 0.7, "{}", s.byte_reduction());
        let reports = e.template_reports();
        assert!(reports[0].has_stacktrace);
    }

    #[test]
    fn empty_windows_decay_the_baseline() {
        let mut e = ReductionEngine::new(cfg());
        let mut out = Vec::new();
        for k in 0..100 {
            e.process(info(format!("tick {k}"), k / 10), &mut out);
        }
        // long silence, then a moderate burst should count as a spike against the decayed baseline
        for k in 0..60 {
            e.process(info(format!("tick {k}"), 1000 + k / 10), &mut out);
        }
        assert!(
            e.anomalies()
                .iter()
                .any(|a| a.kind == AnomalyKind::RateSpike)
        );
    }

    // --- error-spam policy ---------------------------------------------------

    fn err(msg: String, ms: i64, source: &str) -> LogEvent {
        LogEvent::new(msg)
            .with_level(Level::Error)
            .with_timestamp(DateTime::from_timestamp_millis(1_765_000_000_000 + ms).unwrap())
            .with_field("source", source)
    }

    fn summaries(out: &[LogEvent]) -> Vec<&LogEvent> {
        out.iter()
            .filter(|e| e.get_str("logpipe.reason").as_deref() == Some("error_spam"))
            .collect()
    }

    fn summarised(out: &[LogEvent]) -> u64 {
        summaries(out)
            .iter()
            .map(|s| s.get_path("logpipe.count").unwrap().as_u64().unwrap())
            .sum()
    }

    /// klog-style housekeeping loop: every 2 s on each of `nodes` nodes.
    fn housekeeping_loop(
        e: &mut ReductionEngine,
        out: &mut Vec<LogEvent>,
        nodes: usize,
        secs: i64,
    ) -> u64 {
        let mut n = 0;
        for t in (0..secs).step_by(2) {
            for node in 0..nodes {
                e.process(
                    err(
                        format!(
                            "E0311 08:{:02}:{:02}.{:06} 1834 volume_manager.go:412] \"Unable to attach or mount volumes\" pod=\"batch/report-{node}\" err=\"timed out waiting for the condition\" attempt={}",
                            t / 60 % 60,
                            t % 60,
                            node * 1000,
                            t / 2
                        ),
                        t * 1000 + node as i64 * 37,
                        &format!("node/worker-{node}/kubelet"),
                    ),
                    out,
                );
                n += 1;
            }
        }
        n
    }

    #[test]
    fn error_spam_keeps_first_occurrences_then_summarises_with_counts() {
        let mut e = ReductionEngine::new(cfg());
        let mut out = Vec::new();
        let n = housekeeping_loop(&mut e, &mut out, 3, 600);
        e.flush(&mut out);
        assert_eq!(n, 900);
        let verbatim: Vec<_> = out
            .iter()
            .filter(|e| e.get_path("logpipe.kind").is_none())
            .collect();
        // 10 at burst start + 1 per later minute, never the whole stream
        assert!(
            verbatim.len() >= 10 && verbatim.len() <= 25,
            "{}",
            verbatim.len()
        );
        assert!(verbatim[0].message.contains("volume_manager.go:412"));
        let s = e.stats();
        assert_eq!(
            verbatim.len() as u64 + summarised(&out),
            n,
            "every occurrence counted"
        );
        assert_eq!(s.error_spam_aggregated, summarised(&out));
        assert_eq!(
            s.kept + s.aggregated + s.dropped + s.sampled_out,
            s.events_in
        );
        assert!(s.event_reduction() > 0.95, "{}", s.event_reduction());
        // one summary per interval, carrying timestamps, sources and sample values
        let sums = summaries(&out);
        assert!((9..=12).contains(&sums.len()), "{}", sums.len());
        let first = sums[0];
        assert_eq!(first.level, Some(Level::Error));
        assert!(first.message.contains("error template repeated"));
        let meta = first.get_path("logpipe").unwrap();
        assert!(meta["first_ts"].as_str().unwrap() < meta["last_ts"].as_str().unwrap());
        assert_eq!(meta["sources"].as_array().unwrap().len(), 3);
        let values = meta["values"].as_object().unwrap();
        assert!(values.contains_key("pod"), "{values:?}");
        assert!(values.contains_key("attempt"), "{values:?}");
        assert!(
            values["pod"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["value"].as_str().unwrap().starts_with("batch/report-"))
        );
        // mixed sources: the summary does not pretend to come from one node
        assert!(first.get_path("source").is_none());
    }

    #[test]
    fn low_rate_errors_are_never_aggregated() {
        let mut e = ReductionEngine::new(cfg());
        let mut out = Vec::new();
        // 6 per minute (below keep_first=10 per interval) for 20 minutes
        for i in 0..120 {
            e.process(
                err(
                    format!("payment provider timeout order={i}"),
                    i * 10_000,
                    "shop/api/app",
                ),
                &mut out,
            );
        }
        e.flush(&mut out);
        assert_eq!(out.len(), 120);
        assert!(summaries(&out).is_empty());
    }

    #[test]
    fn distinct_error_templates_each_survive_verbatim() {
        let mut e = ReductionEngine::new(cfg());
        let mut out = Vec::new();
        housekeeping_loop(&mut e, &mut out, 2, 120);
        // distinct errors arriving in the middle of the spam
        let distinct = [
            "failed to reserve sandbox name: name is reserved for another sandbox",
            "certificate verify failed: x509 certificate signed by unknown authority",
            "disk quota exceeded on /var/lib/containerd while extracting layer",
        ];
        for (i, d) in distinct.iter().enumerate() {
            e.process(
                err(
                    (*d).to_owned(),
                    130_000 + i as i64 * 10,
                    "node/worker-0/kubelet",
                ),
                &mut out,
            );
        }
        housekeeping_loop(&mut e, &mut out, 2, 120);
        e.flush(&mut out);
        for d in distinct {
            assert!(out.iter().any(|e| e.message == d), "{d} lost");
        }
    }

    #[test]
    fn template_changing_occurrence_is_kept() {
        let mut e = ReductionEngine::new(cfg());
        let mut out = Vec::new();
        for i in 0..50 {
            e.process(
                err(
                    format!("upstream connect error to backend alpha code={i}"),
                    i * 100,
                    "a",
                ),
                &mut out,
            );
        }
        let before = out.len();
        // same shape, one literal differs: generalises the template => new information
        e.process(
            err(
                "upstream connect error to backend bravo code=9".into(),
                5_100,
                "a",
            ),
            &mut out,
        );
        assert_eq!(out.len(), before + 1);
        assert!(out.last().unwrap().message.contains("bravo"));
        // now `<*>` absorbs other backends: aggregated
        e.process(
            err(
                "upstream connect error to backend charlie code=9".into(),
                5_200,
                "a",
            ),
            &mut out,
        );
        assert_eq!(out.len(), before + 1);
    }

    #[test]
    fn important_fields_keep_occurrences_with_new_values() {
        let mut c = cfg();
        c.error_spam.important_fields = vec!["tenant".into(), "k8s.node".into()];
        let mut e = ReductionEngine::new(c);
        let mut out = Vec::new();
        for i in 0..300i64 {
            let tenant = if i < 280 {
                "t-1".to_owned()
            } else {
                format!("t-{}", i % 5 + 2)
            };
            e.process(
                err(
                    format!("quota check failed tenant={tenant} used={i}"),
                    i * 100,
                    "svc",
                )
                .with_field("k8s", serde_json::json!({"node": "n1"})),
                &mut out,
            );
        }
        e.flush(&mut out);
        for t in 2..7 {
            let needle = format!("tenant=t-{t} ");
            assert!(
                out.iter()
                    .any(|e| e.get_path("logpipe.kind").is_none() && e.message.contains(&needle)),
                "first occurrence for t-{t} kept"
            );
        }
        let verbatim = out
            .iter()
            .filter(|e| e.get_path("logpipe.kind").is_none())
            .count();
        assert!(verbatim <= 10 + 5 + 1, "{verbatim}");
    }

    #[test]
    fn unseen_stack_trace_is_kept_during_a_burst() {
        let mut e = ReductionEngine::new(cfg());
        let mut out = Vec::new();
        let trace = |m: &str| -> String {
            (0..5)
                .map(|i| format!("\tat com.example.{m}.call{i}(Svc.java:{i})\n"))
                .collect()
        };
        for i in 0..40 {
            e.process(
                err(format!("request {i} failed"), i * 50, "api").with_field(
                    "stack_trace",
                    format!("java.lang.IllegalStateException\n{}", trace("Orders")),
                ),
                &mut out,
            );
        }
        let before = out.len();
        e.process(
            err("request 99 failed".into(), 2_100, "api").with_field(
                "stack_trace",
                format!("java.lang.NullPointerException\n{}", trace("Billing")),
            ),
            &mut out,
        );
        assert_eq!(out.len(), before + 1, "a new trace is new information");
        assert!(out.last().unwrap().get_path("logpipe.stack_id").is_some());
    }

    #[test]
    fn burst_ends_after_a_quiet_interval() {
        let mut e = ReductionEngine::new(cfg());
        let mut out = Vec::new();
        for i in 0..100 {
            e.process(
                err(format!("lease renewal failed id={i}"), i * 300, "ctl"),
                &mut out,
            );
        }
        e.flush(&mut out);
        let first_burst = out
            .iter()
            .filter(|e| e.get_path("logpipe.kind").is_none())
            .count();
        assert_eq!(first_burst, 10);
        out.clear();
        // 10 minutes of silence, then a new burst starts with full verbatim budget
        for i in 0..30 {
            e.process(
                err(
                    format!("lease renewal failed id={i}"),
                    700_000 + i * 300,
                    "ctl",
                ),
                &mut out,
            );
        }
        e.flush(&mut out);
        let second = out
            .iter()
            .filter(|e| e.get_path("logpipe.kind").is_none())
            .count();
        assert_eq!(second, 10);
        assert_eq!(summarised(&out), 20);
    }

    #[test]
    fn spam_summary_carries_finalizers_of_aggregated_errors() {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut tracker = AckTracker::starting_at(0);
        let mut e = ReductionEngine::new(cfg());
        let mut out = Vec::new();
        for i in 0..50u64 {
            let seq = tracker.register((i + 1) * 10);
            let mut ev = err(format!("sync failed gen={i}"), i as i64 * 100, "x");
            ev.finalizers = EventFinalizers::single(Finalizer::new(0, seq, tx.clone()));
            e.process(ev, &mut out);
        }
        e.flush(&mut out);
        assert_eq!(summarised(&out), 40);
        drop(out);
        while let Ok(a) = rx.try_recv() {
            tracker.ack(a.seq, a.status);
        }
        assert_eq!(
            tracker.committed(),
            500,
            "summary delivery commits everything"
        );
    }

    #[test]
    fn error_spam_config_parses() {
        let c: ReduceConfig = serde_norway::from_str(
            "error_spam:\n  keep_first: 3\n  interval: 30s\n  keep_per_interval: 0\n  important_fields: [pod, source]\n",
        )
        .unwrap();
        assert_eq!(c.error_spam.keep_first, 3);
        assert_eq!(c.error_spam.interval, Duration::from_secs(30));
        assert_eq!(c.error_spam.important_fields, vec!["pod", "source"]);
        assert!(serde_norway::from_str::<ReduceConfig>("error_spam: { keep_frist: 3 }").is_err());
    }
}
