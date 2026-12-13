//! Topology: sources → (bounded channel) → processor [transforms → reduction]
//! → fan-out (bounded channel per sink) → sink runners.
//!
//! * **Backpressure**: every hop is a bounded `mpsc`; a slow sink fills its
//!   channel, the processor blocks on it, the input channel fills, and sources
//!   block on `send` — memory stays bounded.
//! * **Graceful shutdown**: cancelling the token stops sources. Their senders
//!   drop, the processor drains what is queued, flushes pending summaries and
//!   drops the sink senders, sinks flush their last batch and exit, and file
//!   sources write a final checkpoint once the last acknowledgement arrives.
//! * **At-least-once**: see [`ack`].

pub mod ack;

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::Config;
use crate::event::LogEvent;
use crate::metrics::{Metrics, ReductionExporter};
use crate::reduce::{EngineStats, ReductionEngine};
use crate::sinks::buffer::DiskQueue;
use crate::sinks::driver::{SinkRunner, buffer_dir};
use crate::sources::SourceContext;
use crate::transforms::Chain;

/// Summary returned when the pipeline stops.
#[derive(Debug, Default, Clone)]
pub struct RunReport {
    pub events_processed: u64,
    pub events_filtered: u64,
    pub events_forwarded: u64,
    pub reduction: Option<EngineStats>,
}

pub struct Pipeline {
    config: Config,
    metrics: Arc<Metrics>,
}

impl Pipeline {
    pub fn new(config: Config) -> anyhow::Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            metrics: Arc::new(Metrics::new()),
        })
    }

    pub fn metrics(&self) -> Arc<Metrics> {
        self.metrics.clone()
    }

    /// Run until all sources finish (e.g. stdin EOF) or `shutdown` is cancelled.
    pub async fn run(self, shutdown: CancellationToken) -> anyhow::Result<RunReport> {
        let cfg = self.config;
        let metrics = self.metrics;
        std::fs::create_dir_all(&cfg.data_dir)?;

        // --- sinks ----------------------------------------------------------
        let mut outputs = Vec::new();
        let mut sink_tasks: Vec<(String, JoinHandle<anyhow::Result<()>>)> = Vec::new();
        for (sc, id) in cfg.sinks.iter().zip(cfg.sink_ids()) {
            let buffer = match &sc.buffer {
                Some(b) => Some(DiskQueue::open(
                    &buffer_dir(&cfg.data_dir, &id, b.path.as_ref()),
                    b.clone(),
                )?),
                None => None,
            };
            let runner = SinkRunner {
                id: id.clone(),
                sink: sc.kind.build()?,
                batch: sc.batch.unwrap_or_else(|| sc.kind.default_batch()),
                retry: sc.retry,
                buffer,
                metrics: metrics.clone(),
                shutdown: shutdown.clone(),
                replay_interval: Duration::from_secs(1),
            };
            let (tx, rx) = mpsc::channel(cfg.pipeline.sink_channel_capacity);
            outputs.push(tx);
            sink_tasks.push((id, tokio::spawn(runner.run(rx))));
        }

        // --- processor ------------------------------------------------------
        let (src_tx, src_rx) = mpsc::channel(cfg.pipeline.channel_capacity);
        let processor = Processor {
            chain: Chain::build(&cfg.transforms)?,
            engine: cfg
                .reduce
                .enabled
                .then(|| ReductionEngine::new(cfg.reduce.clone())),
            outputs,
            metrics: metrics.clone(),
            batch: cfg.pipeline.processing_batch.max(1),
            max_template_series: cfg.metrics.max_template_series,
            report: RunReport::default(),
        };
        let processor_task = tokio::spawn(processor.run(src_rx));

        // --- metrics endpoint -----------------------------------------------
        let server_stop = CancellationToken::new();
        let server_task = cfg.metrics.enabled.then(|| {
            let (addr, m, stop) = (cfg.metrics.address, metrics.clone(), server_stop.clone());
            tokio::spawn(async move {
                if let Err(e) = crate::metrics::serve(addr, m, stop).await {
                    tracing::error!(error = %e, "metrics endpoint failed");
                }
            })
        });

        // --- sources --------------------------------------------------------
        let mut source_tasks = Vec::new();
        for (sc, id) in cfg.sources.iter().zip(cfg.source_ids()) {
            let source = sc.build()?;
            let ctx = SourceContext {
                id: id.clone(),
                out: src_tx.clone(),
                shutdown: shutdown.clone(),
                data_dir: cfg.data_dir.clone(),
                metrics: metrics.clone(),
                drain_timeout: cfg.pipeline.shutdown_timeout,
            };
            tracing::info!(source = %id, kind = sc.kind(), "starting source");
            source_tasks.push((id, tokio::spawn(source.run(ctx))));
        }
        drop(src_tx);

        for (id, task) in source_tasks {
            match task.await {
                Ok(Ok(())) => tracing::info!(source = %id, "source stopped"),
                Ok(Err(e)) => tracing::error!(source = %id, error = %e, "source failed"),
                Err(e) => tracing::error!(source = %id, error = %e, "source panicked"),
            }
        }
        let report = processor_task.await??;
        for (id, task) in sink_tasks {
            match task.await {
                Ok(Ok(())) => tracing::debug!(sink = %id, "sink stopped"),
                Ok(Err(e)) => tracing::error!(sink = %id, error = %e, "sink failed"),
                Err(e) => tracing::error!(sink = %id, error = %e, "sink panicked"),
            }
        }
        server_stop.cancel();
        if let Some(t) = server_task {
            let _ = t.await;
        }
        Ok(report)
    }
}

struct Processor {
    chain: Chain,
    engine: Option<ReductionEngine>,
    outputs: Vec<mpsc::Sender<LogEvent>>,
    metrics: Arc<Metrics>,
    batch: usize,
    max_template_series: usize,
    report: RunReport,
}

impl Processor {
    async fn run(mut self, mut rx: mpsc::Receiver<LogEvent>) -> anyhow::Result<RunReport> {
        let mut inbox = Vec::with_capacity(self.batch);
        let mut out = Vec::with_capacity(self.batch * 2);
        let mut exporter = ReductionExporter::default();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                n = rx.recv_many(&mut inbox, self.batch) => {
                    if n == 0 {
                        break; // every source is done
                    }
                    for mut ev in inbox.drain(..) {
                        self.report.events_processed += 1;
                        if !self.chain.apply(&mut ev) {
                            self.report.events_filtered += 1;
                            self.metrics.drop_event("filtered", 1);
                            continue;
                        }
                        match self.engine.as_mut() {
                            Some(engine) => engine.process(ev, &mut out),
                            None => out.push(ev),
                        }
                    }
                    self.fan_out(&mut out).await;
                }
                _ = tick.tick() => {
                    if let Some(engine) = self.engine.as_mut() {
                        engine.tick(Utc::now(), &mut out);
                        exporter.export(engine, &self.metrics, self.max_template_series);
                    }
                    self.fan_out(&mut out).await;
                }
            }
        }
        if let Some(engine) = self.engine.as_mut() {
            engine.flush(&mut out);
            exporter.export(engine, &self.metrics, self.max_template_series);
            self.report.reduction = Some(*engine.stats());
        }
        self.fan_out(&mut out).await;
        Ok(self.report)
    }

    /// Clone each event to every sink but the last, which gets the original.
    /// `send().await` on a full channel is where backpressure kicks in.
    async fn fan_out(&mut self, out: &mut Vec<LogEvent>) {
        let n = self.outputs.len();
        for ev in out.drain(..) {
            self.report.events_forwarded += 1;
            for tx in &self.outputs[..n - 1] {
                if tx.send(ev.clone()).await.is_err() {
                    tracing::error!("sink task is gone; event dropped for that sink");
                }
            }
            if self.outputs[n - 1].send(ev).await.is_err() {
                tracing::error!("sink task is gone; event dropped for that sink");
            }
        }
    }
}
