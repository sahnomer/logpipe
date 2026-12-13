//! OpenTelemetry OTLP/HTTP logs exporter (JSON protobuf encoding,
//! `POST /v1/logs`), compatible with the OTel Collector, Grafana Alloy, and
//! vendors accepting OTLP.
//!
//! Kubernetes metadata becomes *resource* attributes (one `ResourceLogs` per
//! pod/container), remaining fields become log-record attributes.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{Sink, SinkError, http};
use crate::event::LogEvent;

fn default_timeout() -> Duration {
    Duration::from_secs(10)
}

fn default_resource_fields() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("k8s.namespace".into(), "k8s.namespace.name".into()),
        ("k8s.pod_name".into(), "k8s.pod.name".into()),
        ("k8s.container_name".into(), "k8s.container.name".into()),
        ("service".into(), "service.name".into()),
        ("host".into(), "host.name".into()),
    ])
}

#[derive(Debug, Clone, Deserialize)]
pub struct OtlpConfig {
    /// Base URL of the OTLP/HTTP receiver, e.g. `http://otel-collector:4318`.
    pub endpoint: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Event field path -> OTel resource attribute key.
    #[serde(default = "default_resource_fields")]
    pub resource_fields: BTreeMap<String, String>,
    /// Static resource attributes (e.g. `deployment.environment: prod`).
    #[serde(default)]
    pub resource_attributes: BTreeMap<String, String>,
    #[serde(default = "default_timeout", with = "humantime_serde")]
    pub timeout: Duration,
}

pub struct OtlpSink {
    url: String,
    cfg: OtlpConfig,
    client: reqwest::Client,
}

/// OTLP `AnyValue` JSON mapping (int64 as string per the proto3 JSON spec).
fn any_value(v: &Value) -> Value {
    match v {
        Value::String(s) => json!({ "stringValue": s }),
        Value::Bool(b) => json!({ "boolValue": b }),
        Value::Number(n) if n.is_i64() || n.is_u64() => json!({ "intValue": n.to_string() }),
        Value::Number(n) => json!({ "doubleValue": n.as_f64() }),
        Value::Array(a) => {
            json!({ "arrayValue": { "values": a.iter().map(any_value).collect::<Vec<_>>() } })
        }
        Value::Object(m) => json!({ "kvlistValue": { "values": kv_list(m.iter()) } }),
        Value::Null => json!({}),
    }
}

fn kv_list<'a>(it: impl Iterator<Item = (&'a String, &'a Value)>) -> Vec<Value> {
    it.map(|(k, v)| json!({ "key": k, "value": any_value(v) }))
        .collect()
}

/// Flatten nested objects into dotted keys (`k8s.pod_name`).
fn flatten(prefix: &str, m: &Map<String, Value>, out: &mut BTreeMap<String, Value>) {
    for (k, v) in m {
        let key = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}.{k}")
        };
        match v {
            Value::Object(inner) => flatten(&key, inner, out),
            other => {
                out.insert(key, other.clone());
            }
        }
    }
}

impl OtlpSink {
    pub fn new(cfg: OtlpConfig) -> anyhow::Result<Self> {
        Ok(Self {
            url: format!("{}/v1/logs", cfg.endpoint.trim_end_matches('/')),
            client: http::client(cfg.timeout)?,
            cfg,
        })
    }

    /// Build the `ExportLogsServiceRequest` JSON.
    pub fn encode(&self, batch: &[LogEvent]) -> Value {
        let observed = Utc::now()
            .timestamp_nanos_opt()
            .unwrap_or_default()
            .to_string();
        let mut by_resource: BTreeMap<BTreeMap<String, String>, Vec<Value>> = BTreeMap::new();
        for ev in batch {
            let mut flat = BTreeMap::new();
            flatten("", &ev.fields, &mut flat);
            let mut resource: BTreeMap<String, String> = self.cfg.resource_attributes.clone();
            for (field, attr) in &self.cfg.resource_fields {
                if let Some(v) = flat.remove(field) {
                    let s = match v {
                        Value::String(s) => s,
                        other => other.to_string(),
                    };
                    resource.insert(attr.clone(), s);
                }
            }
            let mut record = json!({
                "timeUnixNano": ev.timestamp.timestamp_nanos_opt().unwrap_or_default().to_string(),
                "observedTimeUnixNano": observed,
                "body": { "stringValue": ev.message },
                "attributes": kv_list(flat.iter()),
            });
            if let Some(l) = ev.level {
                record["severityNumber"] = json!(l.otel_severity_number());
                record["severityText"] = json!(l.as_str().to_ascii_uppercase());
            }
            by_resource.entry(resource).or_default().push(record);
        }
        let resource_logs: Vec<Value> = by_resource
            .into_iter()
            .map(|(attrs, records)| {
                let attrs: Vec<Value> = attrs
                    .iter()
                    .map(|(k, v)| json!({ "key": k, "value": { "stringValue": v } }))
                    .collect();
                json!({
                    "resource": { "attributes": attrs },
                    "scopeLogs": [{
                        "scope": { "name": "logpipe", "version": env!("CARGO_PKG_VERSION") },
                        "logRecords": records,
                    }],
                })
            })
            .collect();
        json!({ "resourceLogs": resource_logs })
    }
}

#[async_trait]
impl Sink for OtlpSink {
    async fn send(&mut self, batch: &[LogEvent]) -> Result<(), SinkError> {
        let body = serde_json::to_vec(&self.encode(batch)).expect("serialisable");
        http::post(
            &self.client,
            &self.url,
            "application/json",
            &self.cfg.headers,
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

    #[tokio::test]
    async fn exports_resource_logs() {
        let (url, mock) = testing::serve(vec![(503, "unavailable")], (200, "{}")).await;
        let mut sink = OtlpSink::new(OtlpConfig {
            endpoint: url,
            headers: BTreeMap::from([("authorization".into(), "Bearer t".into())]),
            resource_fields: default_resource_fields(),
            resource_attributes: BTreeMap::from([("deployment.environment".into(), "prod".into())]),
            timeout: Duration::from_secs(5),
        })
        .unwrap();
        let batch = [
            LogEvent::new("payment failed")
                .with_level(Level::Error)
                .with_field(
                    "k8s",
                    json!({"namespace": "shop", "pod_name": "api-1", "container_name": "app"}),
                )
                .with_field("order_id", 42)
                .with_field("retry", true),
            LogEvent::new("ok")
                .with_level(Level::Info)
                .with_field("k8s", json!({"namespace": "shop", "pod_name": "api-2"})),
        ];
        assert!(matches!(
            sink.send(&batch).await,
            Err(SinkError::Retriable(_))
        ));
        sink.send(&batch).await.unwrap();
        let reqs = mock.requests();
        assert_eq!(reqs[1].path, "/v1/logs");
        assert_eq!(reqs[1].headers["authorization"], "Bearer t");
        let body: Value = serde_json::from_slice(&reqs[1].body).unwrap();
        let rl = body["resourceLogs"].as_array().unwrap();
        assert_eq!(rl.len(), 2, "one ResourceLogs per pod");
        let first = &rl[0];
        let attrs = first["resource"]["attributes"].as_array().unwrap();
        assert!(
            attrs
                .iter()
                .any(|a| a["key"] == "k8s.pod.name" && a["value"]["stringValue"] == "api-1")
        );
        assert!(attrs.iter().any(|a| a["key"] == "deployment.environment"));
        let rec = &first["scopeLogs"][0]["logRecords"][0];
        assert_eq!(rec["severityNumber"], 17);
        assert_eq!(rec["severityText"], "ERROR");
        assert_eq!(rec["body"]["stringValue"], "payment failed");
        let la = rec["attributes"].as_array().unwrap();
        assert!(
            la.iter()
                .any(|a| a["key"] == "order_id" && a["value"]["intValue"] == "42")
        );
        assert!(
            la.iter()
                .any(|a| a["key"] == "retry" && a["value"]["boolValue"] == true)
        );
        assert!(rec["timeUnixNano"].is_string());
    }
}
