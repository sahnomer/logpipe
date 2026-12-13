//! Sinks deliver batches of events to a destination.
//!
//! A sink only implements [`Sink::send`] for one batch; batching, retries with
//! exponential backoff, disk-buffer spill/replay, metrics and acknowledgement
//! handling live in the shared [`driver::SinkRunner`]. Adding a destination is
//! one `impl Sink` plus a [`SinkKind`] variant.

pub mod aws;
pub mod buffer;
pub mod driver;
pub mod http;
pub mod local;
pub mod loki;
pub mod otlp;
#[cfg(test)]
pub mod testing;

use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;

use crate::event::LogEvent;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum SinkError {
    /// Transient (network, 429, 5xx): retry / buffer.
    #[error("retriable: {0}")]
    Retriable(String),
    /// Permanent (4xx validation): retrying cannot succeed.
    #[error("rejected: {0}")]
    Rejected(String),
}

#[async_trait]
pub trait Sink: Send {
    /// Deliver one batch (all-or-nothing from the driver's point of view).
    async fn send(&mut self, batch: &[LogEvent]) -> Result<(), SinkError>;

    /// Called once at shutdown after the last batch.
    async fn close(&mut self) -> Result<(), SinkError> {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchConfig {
    pub max_events: usize,
    pub max_bytes: usize,
    #[serde(with = "humantime_serde")]
    pub timeout: Duration,
}

impl BatchConfig {
    pub const fn new(max_events: usize, max_bytes: usize, timeout_ms: u64) -> Self {
        Self {
            max_events,
            max_bytes,
            timeout: Duration::from_millis(timeout_ms),
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetryConfig {
    #[serde(with = "humantime_serde")]
    pub initial_backoff: Duration,
    #[serde(with = "humantime_serde")]
    pub max_backoff: Duration,
    /// Attempts before spilling to the disk buffer (default 3 with a buffer,
    /// unlimited without one — backpressure instead of loss).
    pub max_attempts: Option<u32>,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(30),
            max_attempts: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SinkKind {
    Stdout(local::StdoutConfig),
    File(local::FileSinkConfig),
    Blackhole(local::BlackholeConfig),
    Loki(loki::LokiConfig),
    Otlp(otlp::OtlpConfig),
    Cloudwatch(aws::cloudwatch::CloudWatchConfig),
    S3(aws::s3::S3Config),
}

#[derive(Debug, Clone, Deserialize)]
pub struct SinkConfig {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(flatten)]
    pub kind: SinkKind,
    #[serde(default)]
    pub batch: Option<BatchConfig>,
    #[serde(default)]
    pub retry: RetryConfig,
    #[serde(default)]
    pub buffer: Option<buffer::DiskBufferConfig>,
}

impl SinkKind {
    pub fn name(&self) -> &'static str {
        match self {
            SinkKind::Stdout(_) => "stdout",
            SinkKind::File(_) => "file",
            SinkKind::Blackhole(_) => "blackhole",
            SinkKind::Loki(_) => "loki",
            SinkKind::Otlp(_) => "otlp",
            SinkKind::Cloudwatch(_) => "cloudwatch",
            SinkKind::S3(_) => "s3",
        }
    }

    /// Destination-appropriate batching defaults.
    pub fn default_batch(&self) -> BatchConfig {
        match self {
            SinkKind::Stdout(_) | SinkKind::File(_) | SinkKind::Blackhole(_) => {
                BatchConfig::new(1000, 1 << 20, 100)
            }
            SinkKind::Loki(_) | SinkKind::Otlp(_) => BatchConfig::new(5000, 1 << 20, 1000),
            // the planner splits further to honour PutLogEvents limits
            SinkKind::Cloudwatch(_) => BatchConfig::new(10_000, 1 << 20, 5000),
            SinkKind::S3(_) => BatchConfig::new(200_000, 16 << 20, 60_000),
        }
    }

    pub fn build(&self) -> anyhow::Result<Box<dyn Sink>> {
        Ok(match self {
            SinkKind::Stdout(c) => Box::new(local::StdoutSink::new(c.clone())),
            SinkKind::File(c) => Box::new(local::FileSink::new(c.clone())?),
            SinkKind::Blackhole(_) => Box::new(local::BlackholeSink::default()),
            SinkKind::Loki(c) => Box::new(loki::LokiSink::new(c.clone())?),
            SinkKind::Otlp(c) => Box::new(otlp::OtlpSink::new(c.clone())?),
            SinkKind::Cloudwatch(c) => {
                Box::new(aws::cloudwatch::CloudWatchSink::from_config(c.clone())?)
            }
            SinkKind::S3(c) => Box::new(aws::s3::S3Sink::from_config(c.clone())?),
        })
    }
}

/// Canonical NDJSON line for an event.
pub fn json_line(ev: &LogEvent) -> String {
    serde_json::to_string(&ev.to_json()).expect("JSON values always serialise")
}
