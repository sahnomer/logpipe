//! Read newline-delimited logs from standard input (`kubectl logs -f … | logpipe`).
//! EOF ends the source; once every source has ended the pipeline drains and exits.

use async_trait::async_trait;
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, BufReader};

use super::{Source, SourceContext};
use crate::event::LogEvent;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StdinSourceConfig {
    #[serde(default)]
    pub id: Option<String>,
}

pub struct StdinSource {
    _cfg: StdinSourceConfig,
}

impl StdinSource {
    pub fn new(cfg: StdinSourceConfig) -> Self {
        Self { _cfg: cfg }
    }
}

#[async_trait]
impl Source for StdinSource {
    async fn run(self: Box<Self>, ctx: SourceContext) -> anyhow::Result<()> {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        loop {
            let line = tokio::select! {
                _ = ctx.shutdown.cancelled() => break,
                line = lines.next_line() => line?,
            };
            let Some(line) = line else { break };
            if line.is_empty() {
                continue;
            }
            ctx.metrics.source_event(&ctx.id, line.len());
            if ctx.out.send(LogEvent::new(line)).await.is_err() {
                break;
            }
        }
        Ok(())
    }
}
