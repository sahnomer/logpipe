//! Local sinks: stdout, file, blackhole.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use serde::Deserialize;
use tokio::io::AsyncWriteExt;

use super::{Sink, SinkError, json_line};
use crate::event::LogEvent;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    /// One JSON object per line.
    #[default]
    Json,
    /// `<timestamp> <LEVEL> <message>` for humans.
    Text,
}

fn encode(ev: &LogEvent, enc: Encoding, out: &mut Vec<u8>) {
    match enc {
        Encoding::Json => out.extend_from_slice(json_line(ev).as_bytes()),
        Encoding::Text => {
            let level = ev.level.map_or("-", |l| l.as_str());
            out.extend_from_slice(
                format!(
                    "{} {:>5} {}",
                    ev.timestamp.format("%Y-%m-%dT%H:%M:%S%.3fZ"),
                    level.to_ascii_uppercase(),
                    ev.message
                )
                .as_bytes(),
            );
        }
    }
    out.push(b'\n');
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct StdoutConfig {
    #[serde(default)]
    pub encoding: Encoding,
}

pub struct StdoutSink {
    cfg: StdoutConfig,
    out: tokio::io::Stdout,
}

impl StdoutSink {
    pub fn new(cfg: StdoutConfig) -> Self {
        Self {
            cfg,
            out: tokio::io::stdout(),
        }
    }
}

#[async_trait]
impl Sink for StdoutSink {
    async fn send(&mut self, batch: &[LogEvent]) -> Result<(), SinkError> {
        let mut buf = Vec::with_capacity(batch.len() * 200);
        for ev in batch {
            encode(ev, self.cfg.encoding, &mut buf);
        }
        self.out
            .write_all(&buf)
            .await
            .map_err(|e| SinkError::Retriable(e.to_string()))?;
        self.out
            .flush()
            .await
            .map_err(|e| SinkError::Retriable(e.to_string()))
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct FileSinkConfig {
    pub path: PathBuf,
    #[serde(default)]
    pub encoding: Encoding,
}

pub struct FileSink {
    cfg: FileSinkConfig,
    file: Option<tokio::fs::File>,
}

impl FileSink {
    pub fn new(cfg: FileSinkConfig) -> anyhow::Result<Self> {
        if let Some(parent) = cfg.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        Ok(Self { cfg, file: None })
    }
}

#[async_trait]
impl Sink for FileSink {
    async fn send(&mut self, batch: &[LogEvent]) -> Result<(), SinkError> {
        let io = |e: std::io::Error| SinkError::Retriable(e.to_string());
        if self.file.is_none() {
            let f = tokio::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.cfg.path)
                .await
                .map_err(io)?;
            self.file = Some(f);
        }
        let mut buf = Vec::with_capacity(batch.len() * 200);
        for ev in batch {
            encode(ev, self.cfg.encoding, &mut buf);
        }
        let f = self.file.as_mut().expect("opened above");
        f.write_all(&buf).await.map_err(io)?;
        f.flush().await.map_err(io)
    }

    async fn close(&mut self) -> Result<(), SinkError> {
        if let Some(f) = self.file.as_mut() {
            f.sync_all()
                .await
                .map_err(|e| SinkError::Retriable(e.to_string()))?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct BlackholeConfig {}

/// Discards everything (benchmarks). Shares its counter for inspection.
#[derive(Default, Clone)]
pub struct BlackholeSink {
    pub events: Arc<AtomicU64>,
}

#[async_trait]
impl Sink for BlackholeSink {
    async fn send(&mut self, batch: &[LogEvent]) -> Result<(), SinkError> {
        self.events.fetch_add(batch.len() as u64, Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Level;

    #[tokio::test]
    async fn file_sink_writes_ndjson_and_text() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out/logs.ndjson");
        let mut s = FileSink::new(FileSinkConfig {
            path: path.clone(),
            encoding: Encoding::Json,
        })
        .unwrap();
        s.send(&[LogEvent::new("hello").with_level(Level::Warn)])
            .await
            .unwrap();
        s.close().await.unwrap();
        let body = std::fs::read_to_string(&path).unwrap();
        let v: serde_json::Value = serde_json::from_str(body.trim()).unwrap();
        assert_eq!(v["message"], "hello");
        assert_eq!(v["level"], "warn");

        let mut buf = Vec::new();
        encode(
            &LogEvent::new("hi").with_level(Level::Error),
            Encoding::Text,
            &mut buf,
        );
        assert!(String::from_utf8(buf).unwrap().contains("ERROR hi"));
    }
}
