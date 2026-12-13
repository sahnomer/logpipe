//! Synthetic source producing a realistic production mix — for demos,
//! load tests and end-to-end benchmarks without any real log files.

use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use serde::Deserialize;

use super::{Source, SourceContext};
use crate::synth::MixGenerator;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneratorSourceConfig {
    #[serde(default)]
    pub id: Option<String>,
    /// Events per second; 0 = as fast as the pipeline accepts.
    #[serde(default = "default_rate")]
    pub rate: u64,
    /// Stop after this many events (runs forever if unset).
    #[serde(default)]
    pub count: Option<u64>,
    #[serde(default = "default_seed")]
    pub seed: u64,
}

fn default_rate() -> u64 {
    1000
}
fn default_seed() -> u64 {
    42
}

pub struct GeneratorSource {
    cfg: GeneratorSourceConfig,
}

impl GeneratorSource {
    pub fn new(cfg: GeneratorSourceConfig) -> Self {
        Self { cfg }
    }
}

#[async_trait]
impl Source for GeneratorSource {
    async fn run(self: Box<Self>, ctx: SourceContext) -> anyhow::Result<()> {
        let mut generator = MixGenerator::new(self.cfg.seed);
        let limit = self.cfg.count.unwrap_or(u64::MAX);
        let tick = Duration::from_millis(10);
        let per_tick = if self.cfg.rate == 0 {
            u64::MAX
        } else {
            (self.cfg.rate / 100).max(1)
        };
        let mut interval = tokio::time::interval(tick);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut sent = 0u64;
        while sent < limit {
            if self.cfg.rate > 0 {
                tokio::select! {
                    _ = ctx.shutdown.cancelled() => break,
                    _ = interval.tick() => {}
                }
            } else if ctx.shutdown.is_cancelled() {
                break;
            }
            let now = Utc::now();
            let n = per_tick.min(limit - sent).min(4096);
            for _ in 0..n {
                let ev = generator.next_event(now);
                ctx.metrics.source_event(&ctx.id, ev.message.len());
                if ctx.out.send(ev).await.is_err() {
                    return Ok(());
                }
            }
            sent += n;
        }
        Ok(())
    }
}
