//! AWS CloudWatch Logs `PutLogEvents` sink.
//!
//! The planner enforces the API contract so requests are never rejected for
//! shape reasons:
//!
//! * ≤ 10,000 events and ≤ 1,048,576 bytes per request, where each event
//!   counts `UTF-8 message bytes + 26`;
//! * events in chronological order, and one request may not span > 24 h;
//! * events older than 14 days or more than 2 h in the future are rejected by
//!   the service, so they are dropped up-front (and counted).
//!
//! The client is a trait: [`HttpCloudWatchLogs`] speaks the real JSON 1.1 wire
//! protocol with SigV4; [`MockCloudWatchLogs`] validates the same rules in
//! memory for tests.

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::Url;
use serde::{Deserialize, Serialize};

use super::AwsError;
use super::sigv4::{self, Credentials, SigningRequest};
use crate::event::LogEvent;
use crate::sinks::local::Encoding;
use crate::sinks::{Sink, SinkError, json_line};

pub const MAX_BATCH_EVENTS: usize = 10_000;
pub const MAX_BATCH_BYTES: usize = 1_048_576;
pub const EVENT_OVERHEAD_BYTES: usize = 26;
/// Conservative per-event cap (the historical 256 KiB limit, minus overhead).
pub const MAX_EVENT_BYTES: usize = 256 * 1024 - EVENT_OVERHEAD_BYTES;
pub const MAX_SPAN_MS: i64 = 24 * 60 * 60 * 1000;
pub const MAX_AGE_MS: i64 = 14 * 24 * 60 * 60 * 1000;
pub const MAX_FUTURE_MS: i64 = 2 * 60 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputLogEvent {
    pub timestamp: i64,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutLogEventsRequest {
    pub log_group_name: String,
    pub log_stream_name: String,
    pub log_events: Vec<InputLogEvent>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RejectedLogEventsInfo {
    pub too_new_log_event_start_index: Option<usize>,
    pub too_old_log_event_end_index: Option<usize>,
    pub expired_log_event_end_index: Option<usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutLogEventsResponse {
    pub next_sequence_token: Option<String>,
    pub rejected_log_events_info: Option<RejectedLogEventsInfo>,
}

#[async_trait]
pub trait CloudWatchLogsApi: Send + Sync {
    async fn put_log_events(
        &self,
        req: &PutLogEventsRequest,
    ) -> Result<PutLogEventsResponse, AwsError>;
    async fn create_log_stream(&self, group: &str, stream: &str) -> Result<(), AwsError>;
}

/// Result of splitting a batch into valid `PutLogEvents` requests.
#[derive(Debug, Default)]
pub struct Plan {
    pub requests: Vec<Vec<InputLogEvent>>,
    pub too_old: usize,
    pub too_new: usize,
    pub truncated: usize,
}

fn event_cost(e: &InputLogEvent) -> usize {
    e.message.len() + EVENT_OVERHEAD_BYTES
}

/// Split events into requests honouring every PutLogEvents rule.
pub fn plan_put_log_events(
    events: impl IntoIterator<Item = InputLogEvent>,
    now: DateTime<Utc>,
) -> Plan {
    let now_ms = now.timestamp_millis();
    let mut plan = Plan::default();
    let mut evs: Vec<InputLogEvent> = Vec::new();
    for mut e in events {
        if e.timestamp < now_ms - MAX_AGE_MS {
            plan.too_old += 1;
            continue;
        }
        if e.timestamp > now_ms + MAX_FUTURE_MS {
            plan.too_new += 1;
            continue;
        }
        if e.message.len() > MAX_EVENT_BYTES {
            e.message = crate::util::truncate_utf8(&e.message, MAX_EVENT_BYTES).to_owned();
            plan.truncated += 1;
        }
        evs.push(e);
    }
    evs.sort_by_key(|e| e.timestamp); // stable: preserves order within a millisecond

    let mut cur: Vec<InputLogEvent> = Vec::new();
    let mut cur_bytes = 0usize;
    for e in evs {
        let cost = event_cost(&e);
        let span_exceeded = cur
            .first()
            .is_some_and(|first| e.timestamp - first.timestamp > MAX_SPAN_MS);
        if !cur.is_empty()
            && (cur.len() >= MAX_BATCH_EVENTS
                || cur_bytes + cost > MAX_BATCH_BYTES
                || span_exceeded)
        {
            plan.requests.push(std::mem::take(&mut cur));
            cur_bytes = 0;
        }
        cur_bytes += cost;
        cur.push(e);
    }
    if !cur.is_empty() {
        plan.requests.push(cur);
    }
    plan
}

/// Validate a request exactly as the service would (used by the mock).
pub fn validate_request(req: &PutLogEventsRequest) -> Result<(), AwsError> {
    let invalid = |m: &str| Err(AwsError::service("InvalidParameterException", m));
    if req.log_events.is_empty() {
        return invalid("logEvents must not be empty");
    }
    if req.log_events.len() > MAX_BATCH_EVENTS {
        return invalid("too many log events in batch");
    }
    let bytes: usize = req.log_events.iter().map(event_cost).sum();
    if bytes > MAX_BATCH_BYTES {
        return invalid("batch too large");
    }
    if req
        .log_events
        .windows(2)
        .any(|w| w[1].timestamp < w[0].timestamp)
    {
        return invalid(
            "Log events in a single PutLogEvents request must be in chronological order.",
        );
    }
    let span = req.log_events.last().map_or(0, |l| l.timestamp) - req.log_events[0].timestamp;
    if span > MAX_SPAN_MS {
        return invalid(
            "A batch of log events in a single request cannot span more than 24 hours.",
        );
    }
    Ok(())
}

// --- in-memory mock ---------------------------------------------------------

/// Validates requests like the service and records them.
#[derive(Default, Clone)]
pub struct MockCloudWatchLogs {
    pub requests: Arc<Mutex<Vec<PutLogEventsRequest>>>,
    pub streams: Arc<Mutex<HashSet<(String, String)>>>,
    /// Errors returned by the next calls, in order.
    pub fail_next: Arc<Mutex<VecDeque<AwsError>>>,
    /// Require `create_log_stream` before puts (like the real service).
    pub require_stream: bool,
}

impl MockCloudWatchLogs {
    pub fn events(&self) -> Vec<InputLogEvent> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .flat_map(|r| r.log_events.clone())
            .collect()
    }
}

#[async_trait]
impl CloudWatchLogsApi for MockCloudWatchLogs {
    async fn put_log_events(
        &self,
        req: &PutLogEventsRequest,
    ) -> Result<PutLogEventsResponse, AwsError> {
        if let Some(e) = self.fail_next.lock().unwrap().pop_front() {
            return Err(e);
        }
        if self.require_stream
            && !self
                .streams
                .lock()
                .unwrap()
                .contains(&(req.log_group_name.clone(), req.log_stream_name.clone()))
        {
            return Err(AwsError::service(
                "ResourceNotFoundException",
                "The specified log stream does not exist.",
            ));
        }
        validate_request(req)?;
        self.requests.lock().unwrap().push(req.clone());
        Ok(PutLogEventsResponse::default())
    }

    async fn create_log_stream(&self, group: &str, stream: &str) -> Result<(), AwsError> {
        self.streams
            .lock()
            .unwrap()
            .insert((group.to_owned(), stream.to_owned()));
        Ok(())
    }
}

// --- real HTTP client -------------------------------------------------------

/// CloudWatch Logs over HTTPS (AWS JSON 1.1 protocol, SigV4).
pub struct HttpCloudWatchLogs {
    client: reqwest::Client,
    endpoint: Url,
    region: String,
    creds: Credentials,
}

impl HttpCloudWatchLogs {
    pub fn new(
        endpoint: Url,
        region: String,
        creds: Credentials,
        timeout: Duration,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            client: crate::sinks::http::client(timeout)?,
            endpoint,
            region,
            creds,
        })
    }

    async fn call(&self, target: &str, body: Vec<u8>) -> Result<String, AwsError> {
        let headers = vec![
            (
                "content-type".to_owned(),
                "application/x-amz-json-1.1".to_owned(),
            ),
            ("x-amz-target".to_owned(), format!("Logs_20140328.{target}")),
        ];
        let signed = sigv4::sign(
            &SigningRequest {
                method: "POST",
                url: &self.endpoint,
                headers: &headers,
                payload_sha256: &sigv4::sha256_hex(&body),
                region: &self.region,
                service: "logs",
                time: Utc::now(),
            },
            &self.creds,
        );
        let mut req = self.client.post(self.endpoint.clone()).body(body);
        for (k, v) in headers.iter().chain(signed.iter()) {
            req = req.header(k, v);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| AwsError::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|e| AwsError::Transport(e.to_string()))?;
        if (200..300).contains(&status) {
            Ok(text)
        } else {
            Err(super::parse_json_error(status, &text))
        }
    }
}

#[async_trait]
impl CloudWatchLogsApi for HttpCloudWatchLogs {
    async fn put_log_events(
        &self,
        req: &PutLogEventsRequest,
    ) -> Result<PutLogEventsResponse, AwsError> {
        let body = serde_json::to_vec(req).expect("serialisable");
        let text = self.call("PutLogEvents", body).await?;
        Ok(serde_json::from_str(&text).unwrap_or_default())
    }

    async fn create_log_stream(&self, group: &str, stream: &str) -> Result<(), AwsError> {
        let body = serde_json::to_vec(&serde_json::json!({
            "logGroupName": group, "logStreamName": stream
        }))
        .expect("serialisable");
        match self.call("CreateLogStream", body).await {
            Err(e) if e.code() == Some("ResourceAlreadyExistsException") => Ok(()),
            other => other.map(|_| ()),
        }
    }
}

// --- sink -------------------------------------------------------------------

fn default_timeout() -> Duration {
    Duration::from_secs(10)
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct CloudWatchConfig {
    pub log_group: String,
    pub log_stream: String,
    pub region: String,
    /// Override (LocalStack, VPC endpoint); default `https://logs.<region>.amazonaws.com`.
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub encoding: Encoding,
    #[serde(default = "default_true")]
    pub create_missing_stream: bool,
    #[serde(default = "default_timeout", with = "humantime_serde")]
    pub timeout: Duration,
}

pub struct CloudWatchSink {
    client: Arc<dyn CloudWatchLogsApi>,
    group: String,
    stream: String,
    encoding: Encoding,
    create_missing_stream: bool,
}

impl CloudWatchSink {
    pub fn new(client: Arc<dyn CloudWatchLogsApi>, cfg: &CloudWatchConfig) -> Self {
        Self {
            client,
            group: cfg.log_group.clone(),
            stream: cfg.log_stream.clone(),
            encoding: cfg.encoding,
            create_missing_stream: cfg.create_missing_stream,
        }
    }

    /// Production client from config; credentials from the environment.
    pub fn from_config(cfg: CloudWatchConfig) -> anyhow::Result<Self> {
        let endpoint = cfg
            .endpoint
            .clone()
            .unwrap_or_else(|| format!("https://logs.{}.amazonaws.com/", cfg.region));
        let creds = Credentials::from_env().ok_or_else(|| {
            anyhow::anyhow!("cloudwatch sink: AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY not set")
        })?;
        let client = HttpCloudWatchLogs::new(
            Url::parse(&endpoint)?,
            cfg.region.clone(),
            creds,
            cfg.timeout,
        )?;
        Ok(Self::new(Arc::new(client), &cfg))
    }

    async fn put(&self, events: Vec<InputLogEvent>) -> Result<(), AwsError> {
        let req = PutLogEventsRequest {
            log_group_name: self.group.clone(),
            log_stream_name: self.stream.clone(),
            log_events: events,
        };
        let resp = match self.client.put_log_events(&req).await {
            Err(e)
                if self.create_missing_stream && e.code() == Some("ResourceNotFoundException") =>
            {
                tracing::info!(group = %self.group, stream = %self.stream, "creating log stream");
                self.client
                    .create_log_stream(&self.group, &self.stream)
                    .await?;
                self.client.put_log_events(&req).await?
            }
            other => other?,
        };
        if let Some(info) = resp.rejected_log_events_info {
            tracing::warn!(
                ?info,
                "CloudWatch rejected some log events (too old/new/expired)"
            );
        }
        Ok(())
    }
}

#[async_trait]
impl Sink for CloudWatchSink {
    async fn send(&mut self, batch: &[LogEvent]) -> Result<(), SinkError> {
        let plan = plan_put_log_events(
            batch.iter().map(|ev| InputLogEvent {
                timestamp: ev.timestamp.timestamp_millis(),
                message: match self.encoding {
                    Encoding::Json => json_line(ev),
                    Encoding::Text => ev.message.clone(),
                },
            }),
            Utc::now(),
        );
        if plan.too_old + plan.too_new > 0 {
            tracing::warn!(
                too_old = plan.too_old,
                too_new = plan.too_new,
                "dropping events outside CloudWatch's accepted time range"
            );
        }
        // Requests are sent sequentially; a failure mid-way retries the whole
        // batch (at-least-once: earlier requests may be duplicated).
        for events in plan.requests {
            self.put(events).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sinks::testing;

    fn ev_at(ms: i64, msg: &str) -> InputLogEvent {
        InputLogEvent {
            timestamp: ms,
            message: msg.into(),
        }
    }

    fn now() -> DateTime<Utc> {
        DateTime::from_timestamp(1_765_360_800, 0).unwrap()
    }

    #[test]
    fn planner_sorts_and_respects_count_limit() {
        let base = now().timestamp_millis() - 1000;
        let events: Vec<_> = (0..25_000).rev().map(|i| ev_at(base + i, "x")).collect();
        let plan = plan_put_log_events(events, now());
        assert_eq!(plan.requests.len(), 3);
        assert_eq!(plan.requests[0].len(), MAX_BATCH_EVENTS);
        for r in &plan.requests {
            assert!(r.windows(2).all(|w| w[0].timestamp <= w[1].timestamp));
        }
        assert!(plan.requests[0].last().unwrap().timestamp <= plan.requests[1][0].timestamp);
    }

    #[test]
    fn planner_respects_byte_limit_with_overhead() {
        let base = now().timestamp_millis();
        // 100 KiB messages: 10 fit (10 * (102400+26) = 1_024_260), the 11th would not
        let big = "a".repeat(100 * 1024);
        let plan = plan_put_log_events((0..25).map(|i| ev_at(base + i, &big)), now());
        assert!(
            plan.requests
                .iter()
                .all(|r| r.iter().map(event_cost).sum::<usize>() <= MAX_BATCH_BYTES)
        );
        assert_eq!(plan.requests[0].len(), 10);
        assert_eq!(plan.requests.iter().map(Vec::len).sum::<usize>(), 25);
    }

    #[test]
    fn planner_splits_on_24h_span_and_drops_out_of_range() {
        let n = now().timestamp_millis();
        let events = vec![
            ev_at(n - 2 * MAX_SPAN_MS, "two days ago"),
            ev_at(n - MAX_SPAN_MS / 2, "12h ago"),
            ev_at(n, "now"),
            ev_at(n - 15 * MAX_SPAN_MS, "15 days ago"),
            ev_at(n + 3 * 60 * 60 * 1000, "3h in future"),
        ];
        let plan = plan_put_log_events(events, now());
        assert_eq!(plan.too_old, 1);
        assert_eq!(plan.too_new, 1);
        assert_eq!(plan.requests.len(), 2);
        assert_eq!(plan.requests[0].len(), 1);
        assert_eq!(plan.requests[1].len(), 2);
        let huge = "é".repeat(MAX_EVENT_BYTES);
        let plan = plan_put_log_events([ev_at(n, &huge)], now());
        assert_eq!(plan.truncated, 1);
        assert!(plan.requests[0][0].message.len() <= MAX_EVENT_BYTES);
    }

    #[test]
    fn validation_matches_service_rules() {
        let req = |evs| PutLogEventsRequest {
            log_group_name: "g".into(),
            log_stream_name: "s".into(),
            log_events: evs,
        };
        assert!(validate_request(&req(vec![ev_at(2, "b"), ev_at(1, "a")])).is_err());
        assert!(validate_request(&req(vec![ev_at(0, "a"), ev_at(MAX_SPAN_MS + 1, "b")])).is_err());
        assert!(validate_request(&req(vec![ev_at(1, "a"), ev_at(1, "b")])).is_ok());
    }

    #[tokio::test]
    async fn sink_creates_stream_and_sends_valid_requests_to_mock() {
        let mock = MockCloudWatchLogs {
            require_stream: true,
            ..MockCloudWatchLogs::default()
        };
        let cfg = CloudWatchConfig {
            log_group: "/eks/shop".into(),
            log_stream: "node-1".into(),
            region: "eu-west-1".into(),
            endpoint: None,
            encoding: Encoding::Text,
            create_missing_stream: true,
            timeout: default_timeout(),
        };
        let mut sink = CloudWatchSink::new(Arc::new(mock.clone()), &cfg);
        let t0 = Utc::now();
        let batch: Vec<LogEvent> = (0..12_000)
            .rev()
            .map(|i| {
                LogEvent::new(format!("line {i}"))
                    .with_timestamp(t0 - chrono::Duration::milliseconds(i))
            })
            .collect();
        sink.send(&batch).await.unwrap();
        let reqs = mock.requests.lock().unwrap().clone();
        assert_eq!(reqs.len(), 2);
        assert_eq!(mock.events().len(), 12_000);
        assert_eq!(reqs[0].log_group_name, "/eks/shop");

        mock.fail_next
            .lock()
            .unwrap()
            .push_back(AwsError::service("ThrottlingException", "Rate exceeded"));
        assert!(matches!(
            sink.send(&batch[..1]).await,
            Err(SinkError::Retriable(_))
        ));
    }

    #[tokio::test]
    async fn http_client_speaks_json11_with_sigv4() {
        let (url, mock) = testing::serve(
            vec![(
                400,
                r#"{"__type":"ResourceNotFoundException","message":"The specified log stream does not exist."}"#,
            )],
            (200, r#"{"nextSequenceToken":"49"}"#),
        )
        .await;
        let creds = Credentials {
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: "secret".into(),
            session_token: Some("token".into()),
        };
        let client = HttpCloudWatchLogs::new(
            Url::parse(&format!("{url}/")).unwrap(),
            "eu-west-1".into(),
            creds,
            default_timeout(),
        )
        .unwrap();
        let cfg = CloudWatchConfig {
            log_group: "g".into(),
            log_stream: "s".into(),
            region: "eu-west-1".into(),
            endpoint: Some(url),
            encoding: Encoding::Json,
            create_missing_stream: true,
            timeout: default_timeout(),
        };
        let mut sink = CloudWatchSink::new(Arc::new(client), &cfg);
        sink.send(&[LogEvent::new("hello")]).await.unwrap();
        let reqs = mock.requests();
        assert_eq!(reqs.len(), 3, "put -> create stream -> put");
        let targets: Vec<_> = reqs
            .iter()
            .map(|r| r.headers["x-amz-target"].to_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            targets,
            [
                "Logs_20140328.PutLogEvents",
                "Logs_20140328.CreateLogStream",
                "Logs_20140328.PutLogEvents"
            ]
        );
        let r = &reqs[2];
        assert_eq!(r.headers["content-type"], "application/x-amz-json-1.1");
        assert_eq!(r.headers["x-amz-security-token"], "token");
        let auth = r.headers["authorization"].to_str().unwrap();
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"));
        assert!(auth.contains("/eu-west-1/logs/aws4_request"));
        assert!(auth.contains(
            "SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target"
        ));
        let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(body["logGroupName"], "g");
        assert!(body["logEvents"][0]["timestamp"].as_i64().is_some());
    }
}
