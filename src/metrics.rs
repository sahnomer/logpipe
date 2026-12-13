//! Self-observability: Prometheus metrics and the `/metrics` endpoint.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use axum::Router;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::Histogram;
use prometheus_client::registry::Registry;
use serde::Deserialize;
use tokio_util::sync::CancellationToken;

use crate::reduce::ReductionEngine;
use crate::reduce::engine::{EngineStats, TemplateCounters};

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsConfig {
    pub enabled: bool,
    pub address: SocketAddr,
    /// Cap on distinct `template_id` label values; the rest are reported as `other`.
    pub max_template_series: usize,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            address: SocketAddr::from(([127, 0, 0, 1], 9598)),
            max_template_series: 200,
        }
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ComponentLabels {
    pub component: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ReasonLabels {
    pub reason: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct TemplateLabels {
    pub template_id: String,
    pub action: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct KindLabels {
    pub kind: String,
}

fn labels(component: &str) -> ComponentLabels {
    ComponentLabels {
        component: component.to_owned(),
    }
}

/// All metrics exposed by the agent.
pub struct Metrics {
    registry: Registry,
    pub source_events: Family<ComponentLabels, Counter>,
    pub source_bytes: Family<ComponentLabels, Counter>,
    pub sink_events: Family<ComponentLabels, Counter>,
    pub sink_bytes: Family<ComponentLabels, Counter>,
    pub sink_errors: Family<ComponentLabels, Counter>,
    pub sink_latency: Family<ComponentLabels, Histogram>,
    pub buffer_bytes: Family<ComponentLabels, Gauge>,
    pub buffered_events: Family<ComponentLabels, Counter>,
    pub dropped: Family<ReasonLabels, Counter>,
    pub template_events: Family<TemplateLabels, Counter>,
    pub reduce_events_in: Counter,
    pub reduce_events_out: Counter,
    pub reduce_bytes_in: Counter,
    pub reduce_bytes_out: Counter,
    pub reduce_summaries: Counter,
    pub reduction_ratio: Gauge<f64, AtomicU64>,
    pub byte_reduction_ratio: Gauge<f64, AtomicU64>,
    pub templates: Gauge,
    pub anomalies: Family<KindLabels, Counter>,
    pub checkpoint_lag_bytes: Family<ComponentLabels, Gauge>,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        let mut r = Registry::with_prefix("logpipe");
        macro_rules! reg {
            ($name:expr, $help:expr, $m:expr) => {{
                let m = $m;
                r.register($name, $help, m.clone());
                m
            }};
        }
        let latency = Family::<ComponentLabels, Histogram>::new_with_constructor(|| {
            Histogram::new([
                0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
            ])
        });
        Self {
            source_events: reg!("source_events", "Events read by source", Family::default()),
            source_bytes: reg!("source_bytes", "Bytes read by source", Family::default()),
            sink_events: reg!("sink_events", "Events delivered by sink", Family::default()),
            sink_bytes: reg!(
                "sink_bytes",
                "Estimated bytes delivered by sink",
                Family::default()
            ),
            sink_errors: reg!("sink_errors", "Failed sink requests", Family::default()),
            sink_latency: reg!(
                "sink_request_duration_seconds",
                "Sink request latency",
                latency
            ),
            buffer_bytes: reg!(
                "buffer_bytes",
                "Bytes in the disk buffer",
                Family::default()
            ),
            buffered_events: reg!(
                "buffered_events",
                "Events spilled to the disk buffer",
                Family::default()
            ),
            dropped: reg!(
                "events_dropped",
                "Events dropped, by reason",
                Family::default()
            ),
            template_events: reg!(
                "template_events",
                "Events per template and reduction action",
                Family::default()
            ),
            reduce_events_in: reg!(
                "reduce_events_in",
                "Events entering reduction",
                Counter::default()
            ),
            reduce_events_out: reg!(
                "reduce_events_out",
                "Events leaving reduction (incl. summaries)",
                Counter::default()
            ),
            reduce_bytes_in: reg!(
                "reduce_bytes_in",
                "Estimated bytes entering reduction",
                Counter::default()
            ),
            reduce_bytes_out: reg!(
                "reduce_bytes_out",
                "Estimated bytes leaving reduction",
                Counter::default()
            ),
            reduce_summaries: reg!(
                "reduce_summaries",
                "Summary records emitted",
                Counter::default()
            ),
            reduction_ratio: reg!(
                "reduction_ratio",
                "Fraction of events removed by reduction since start",
                Gauge::default()
            ),
            byte_reduction_ratio: reg!(
                "byte_reduction_ratio",
                "Fraction of bytes removed by reduction since start",
                Gauge::default()
            ),
            templates: reg!(
                "templates",
                "Live templates in the Drain miner",
                Gauge::default()
            ),
            anomalies: reg!(
                "anomalies",
                "Anomaly signals emitted, by kind",
                Family::default()
            ),
            checkpoint_lag_bytes: reg!(
                "checkpoint_lag_bytes",
                "Bytes read but not yet acknowledged, per source",
                Family::default()
            ),
            registry: r,
        }
    }

    pub fn source_event(&self, source: &str, bytes: usize) {
        self.source_events.get_or_create(&labels(source)).inc();
        self.source_bytes
            .get_or_create(&labels(source))
            .inc_by(bytes as u64);
    }

    pub fn component(component: &str) -> ComponentLabels {
        labels(component)
    }

    pub fn drop_event(&self, reason: &str, n: u64) {
        self.dropped
            .get_or_create(&ReasonLabels {
                reason: reason.to_owned(),
            })
            .inc_by(n);
    }

    /// Text exposition (OpenMetrics).
    pub fn encode(&self) -> String {
        let mut out = String::new();
        prometheus_client::encoding::text::encode(&mut out, &self.registry)
            .expect("writing to a String cannot fail");
        out
    }
}

/// Pushes deltas of the engine's cumulative counters into Prometheus counters,
/// so the hot path never touches a metrics lock.
#[derive(Default)]
pub struct ReductionExporter {
    last_global: EngineStats,
    last_templates: HashMap<u64, TemplateCounters>,
    admitted: std::collections::HashSet<u64>,
}

impl ReductionExporter {
    pub fn export(&mut self, engine: &ReductionEngine, m: &Metrics, max_series: usize) {
        let s = *engine.stats();
        let g = &self.last_global;
        m.reduce_events_in.inc_by(s.events_in - g.events_in);
        m.reduce_events_out.inc_by(s.events_out - g.events_out);
        m.reduce_bytes_in.inc_by(s.bytes_in - g.bytes_in);
        m.reduce_bytes_out.inc_by(s.bytes_out - g.bytes_out);
        m.reduce_summaries.inc_by(s.summaries - g.summaries);
        m.reduction_ratio.set(s.event_reduction());
        m.byte_reduction_ratio.set(s.byte_reduction());
        m.templates.set(engine.template_count() as i64);
        for (kind, now, before) in [
            (
                "new_template",
                s.new_templates_flagged,
                g.new_templates_flagged,
            ),
            ("rate_spike", s.rate_spikes, g.rate_spikes),
        ] {
            if now > before {
                m.anomalies
                    .get_or_create(&KindLabels {
                        kind: kind.to_owned(),
                    })
                    .inc_by(now - before);
            }
        }
        self.last_global = s;

        for (id, c) in engine.template_counters() {
            let prev = self.last_templates.entry(id).or_default();
            if *prev == *c {
                continue;
            }
            let label = if self.admitted.contains(&id) || self.admitted.len() < max_series {
                self.admitted.insert(id);
                id.to_string()
            } else {
                "other".to_owned()
            };
            for (action, now, before) in [
                ("in", c.events_in, prev.events_in),
                ("kept", c.kept, prev.kept),
                ("dropped", c.dropped, prev.dropped),
                ("sampled_out", c.sampled_out, prev.sampled_out),
                ("aggregated", c.aggregated, prev.aggregated),
            ] {
                if now > before {
                    m.template_events
                        .get_or_create(&TemplateLabels {
                            template_id: label.clone(),
                            action: action.to_owned(),
                        })
                        .inc_by(now - before);
                }
            }
            *prev = *c;
        }
    }
}

/// Serve `/metrics` and `/healthz` until `shutdown` fires.
pub async fn serve(
    addr: SocketAddr,
    metrics: Arc<Metrics>,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    let app = Router::new()
        .route(
            "/metrics",
            get({
                let m = metrics.clone();
                move || async move {
                    (
                        [(
                            header::CONTENT_TYPE,
                            "application/openmetrics-text; version=1.0.0; charset=utf-8",
                        )],
                        m.encode(),
                    )
                }
            }),
        )
        .route(
            "/healthz",
            get(|| async { (StatusCode::OK, "ok").into_response() }),
        );
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "metrics endpoint listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(async move { shutdown.cancelled().await })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Level, LogEvent};
    use crate::reduce::{ReduceConfig, TimeSource};

    #[test]
    fn exporter_pushes_deltas_and_caps_series() {
        let m = Metrics::new();
        let mut engine = ReductionEngine::new(ReduceConfig {
            time_source: TimeSource::Event,
            ..ReduceConfig::default()
        });
        let mut out = Vec::new();
        for i in 0..50 {
            engine.process(
                LogEvent::new(format!("hello {i}")).with_level(Level::Info),
                &mut out,
            );
            engine.process(
                LogEvent::new(format!("other thing {i} here")).with_level(Level::Info),
                &mut out,
            );
        }
        let mut ex = ReductionExporter::default();
        ex.export(&engine, &m, 1);
        ex.export(&engine, &m, 1); // idempotent without new data
        let text = m.encode();
        assert!(
            text.contains("logpipe_reduce_events_in_total 100"),
            "{text}"
        );
        assert!(text.contains("template_id=\"other\""));
        assert!(text.contains("logpipe_reduction_ratio"));
    }
}
