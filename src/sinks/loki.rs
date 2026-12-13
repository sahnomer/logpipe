//! Grafana Loki push API (`POST /loki/api/v1/push`, JSON encoding).
//!
//! Events are grouped into streams by their rendered label set. Keep labels
//! low-cardinality (namespace, container, level) — high-cardinality values
//! belong in the line, which is the full JSON event by default.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};

use super::local::Encoding;
use super::{Sink, SinkError, http, json_line};
use crate::event::LogEvent;

fn default_timeout() -> Duration {
    Duration::from_secs(10)
}

#[derive(Debug, Clone, Deserialize)]
pub struct LokiConfig {
    /// Base URL, e.g. `http://loki:3100`.
    pub endpoint: String,
    /// Label name -> static value or `{{ field.path }}` template.
    #[serde(default = "default_labels")]
    pub labels: BTreeMap<String, String>,
    /// Sent as `X-Scope-OrgID` (multi-tenant Loki).
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub encoding: Encoding,
    #[serde(default = "default_timeout", with = "humantime_serde")]
    pub timeout: Duration,
}

fn default_labels() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("job".into(), "logpipe".into()),
        ("level".into(), "{{ level }}".into()),
        ("namespace".into(), "{{ k8s.namespace }}".into()),
        ("container".into(), "{{ k8s.container_name }}".into()),
    ])
}

/// A label value: literal, or a field reference.
#[derive(Debug, Clone)]
enum LabelValue {
    Static(String),
    Field(String),
}

impl LabelValue {
    fn parse(s: &str) -> Self {
        let t = s.trim();
        match t.strip_prefix("{{").and_then(|r| r.strip_suffix("}}")) {
            Some(path) => LabelValue::Field(path.trim().to_owned()),
            None => LabelValue::Static(s.to_owned()),
        }
    }
}

pub struct LokiSink {
    url: String,
    labels: Vec<(String, LabelValue)>,
    headers: BTreeMap<String, String>,
    encoding: Encoding,
    client: reqwest::Client,
}

impl LokiSink {
    pub fn new(cfg: LokiConfig) -> anyhow::Result<Self> {
        let mut headers = BTreeMap::new();
        if let Some(t) = &cfg.tenant_id {
            headers.insert("X-Scope-OrgID".to_owned(), t.clone());
        }
        Ok(Self {
            url: format!("{}/loki/api/v1/push", cfg.endpoint.trim_end_matches('/')),
            labels: cfg
                .labels
                .iter()
                .map(|(k, v)| (k.clone(), LabelValue::parse(v)))
                .collect(),
            headers,
            encoding: cfg.encoding,
            client: http::client(cfg.timeout)?,
        })
    }

    fn render_labels(&self, ev: &LogEvent) -> BTreeMap<String, String> {
        self.labels
            .iter()
            .filter_map(|(k, v)| {
                let value = match v {
                    LabelValue::Static(s) => s.clone(),
                    LabelValue::Field(p) => ev.get_str(p)?.into_owned(),
                };
                (!value.is_empty()).then(|| (k.clone(), value))
            })
            .collect()
    }

    /// Build the push request body.
    pub fn encode(&self, batch: &[LogEvent]) -> Value {
        let mut streams: BTreeMap<BTreeMap<String, String>, Vec<(i64, String)>> = BTreeMap::new();
        for ev in batch {
            let line = match self.encoding {
                Encoding::Json => json_line(ev),
                Encoding::Text => ev.message.clone(),
            };
            let ns = ev.timestamp.timestamp_nanos_opt().unwrap_or_default();
            streams
                .entry(self.render_labels(ev))
                .or_default()
                .push((ns, line));
        }
        let streams: Vec<Value> = streams
            .into_iter()
            .map(|(labels, mut values)| {
                values.sort_by_key(|(ts, _)| *ts); // Loki wants per-stream order
                json!({
                    "stream": labels,
                    "values": values.into_iter().map(|(ts, l)| json!([ts.to_string(), l])).collect::<Vec<_>>(),
                })
            })
            .collect();
        json!({ "streams": streams })
    }
}

#[async_trait]
impl Sink for LokiSink {
    async fn send(&mut self, batch: &[LogEvent]) -> Result<(), SinkError> {
        let body = serde_json::to_vec(&self.encode(batch)).expect("serialisable");
        http::post(
            &self.client,
            &self.url,
            "application/json",
            &self.headers,
            body,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Level;
    use crate::sinks::testing;
    use chrono::DateTime;

    fn ev(msg: &str, ns: &str, level: Level, secs: i64) -> LogEvent {
        LogEvent::new(msg)
            .with_level(level)
            .with_timestamp(DateTime::from_timestamp(1_765_360_800 + secs, 0).unwrap())
            .with_field("k8s", json!({"namespace": ns, "container_name": "app"}))
    }

    #[tokio::test]
    async fn pushes_grouped_sorted_streams() {
        let (url, mock) = testing::serve(vec![], (204, "")).await;
        let mut sink = LokiSink::new(LokiConfig {
            endpoint: url,
            labels: default_labels(),
            tenant_id: Some("team-a".into()),
            encoding: Encoding::Text,
            timeout: Duration::from_secs(5),
        })
        .unwrap();
        sink.send(&[
            ev("second", "shop", Level::Info, 2),
            ev("boom", "shop", Level::Error, 1),
            ev("first", "shop", Level::Info, 1),
        ])
        .await
        .unwrap();
        let reqs = mock.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].path, "/loki/api/v1/push");
        assert_eq!(reqs[0].headers["x-scope-orgid"], "team-a");
        let body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
        let streams = body["streams"].as_array().unwrap();
        assert_eq!(streams.len(), 2, "split by level label");
        let info = streams
            .iter()
            .find(|s| s["stream"]["level"] == "info")
            .unwrap();
        assert_eq!(info["stream"]["namespace"], "shop");
        assert_eq!(info["stream"]["job"], "logpipe");
        assert_eq!(info["values"][0][1], "first");
        assert_eq!(info["values"][1][1], "second");
        assert_eq!(info["values"][0][0], "1765360801000000000");
    }

    #[tokio::test]
    async fn maps_errors_to_retry_contract() {
        let (url, _mock) =
            testing::serve(vec![(429, "slow down"), (400, "bad labels")], (204, "")).await;
        let mut sink = LokiSink::new(LokiConfig {
            endpoint: url,
            labels: default_labels(),
            tenant_id: None,
            encoding: Encoding::Json,
            timeout: Duration::from_secs(5),
        })
        .unwrap();
        let batch = [ev("x", "shop", Level::Info, 0)];
        assert!(matches!(
            sink.send(&batch).await,
            Err(SinkError::Retriable(_))
        ));
        assert!(matches!(
            sink.send(&batch).await,
            Err(SinkError::Rejected(_))
        ));
        assert!(sink.send(&batch).await.is_ok());
    }
}
