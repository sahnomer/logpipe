//! The generic sink driver: batching, retries, disk buffer, metrics, acks.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::buffer::{BufferError, DiskQueue};
use super::{BatchConfig, RetryConfig, Sink, SinkError, json_line};
use crate::event::LogEvent;
use crate::metrics::Metrics;
use crate::util::Rng;

pub struct SinkRunner {
    pub id: String,
    pub sink: Box<dyn Sink>,
    pub batch: BatchConfig,
    pub retry: RetryConfig,
    pub buffer: Option<DiskQueue>,
    pub metrics: Arc<Metrics>,
    /// Fires when the agent is shutting down: stop retrying forever.
    pub shutdown: CancellationToken,
    pub replay_interval: Duration,
}

/// Encode a batch for the disk buffer (NDJSON).
fn encode_batch(batch: &[LogEvent]) -> Vec<u8> {
    let mut out = Vec::with_capacity(batch.len() * 256);
    for ev in batch {
        out.extend_from_slice(json_line(ev).as_bytes());
        out.push(b'\n');
    }
    out
}

fn decode_batch(bytes: &[u8]) -> Vec<LogEvent> {
    bytes
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .filter_map(|l| serde_json::from_slice(l).ok())
        .filter_map(LogEvent::from_json)
        .collect()
}

pub fn buffer_dir(
    data_dir: &std::path::Path,
    sink_id: &str,
    configured: Option<&PathBuf>,
) -> PathBuf {
    configured
        .cloned()
        .unwrap_or_else(|| data_dir.join("buffers").join(sink_id))
}

impl SinkRunner {
    pub async fn run(mut self, mut rx: mpsc::Receiver<LogEvent>) -> anyhow::Result<()> {
        let mut pending: Vec<LogEvent> = Vec::new();
        let mut pending_bytes = 0usize;
        let mut deadline: Option<Instant> = None;
        let mut replay = tokio::time::interval(self.replay_interval);
        replay.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        self.report_buffer();

        loop {
            let has_buffered = self.buffer.as_ref().is_some_and(|b| !b.is_empty());
            tokio::select! {
                biased;
                msg = rx.recv() => match msg {
                    Some(ev) => {
                        pending_bytes += ev.estimated_size();
                        if pending.is_empty() {
                            deadline = Some(Instant::now() + self.batch.timeout);
                        }
                        pending.push(ev);
                        if pending.len() >= self.batch.max_events || pending_bytes >= self.batch.max_bytes {
                            self.flush(std::mem::take(&mut pending)).await;
                            pending_bytes = 0;
                            deadline = None;
                        }
                    }
                    None => break,
                },
                _ = tokio::time::sleep_until(deadline.unwrap_or_else(Instant::now)), if deadline.is_some() => {
                    self.flush(std::mem::take(&mut pending)).await;
                    pending_bytes = 0;
                    deadline = None;
                }
                _ = replay.tick(), if has_buffered => self.replay_buffer().await,
            }
        }
        if !pending.is_empty() {
            self.flush(pending).await;
        }
        if let Err(e) = self.sink.close().await {
            tracing::warn!(sink = %self.id, error = %e, "error closing sink");
        }
        Ok(())
    }

    fn labels(&self) -> crate::metrics::ComponentLabels {
        Metrics::component(&self.id)
    }

    fn report_buffer(&self) {
        if let Some(b) = &self.buffer {
            self.metrics
                .buffer_bytes
                .get_or_create(&self.labels())
                .set(b.bytes() as i64);
        }
    }

    async fn send_once(&mut self, batch: &[LogEvent]) -> Result<(), SinkError> {
        let started = std::time::Instant::now();
        let res = self.sink.send(batch).await;
        self.metrics
            .sink_latency
            .get_or_create(&self.labels())
            .observe(started.elapsed().as_secs_f64());
        match &res {
            Ok(()) => {
                let bytes: usize = batch.iter().map(LogEvent::estimated_size).sum();
                self.metrics
                    .sink_events
                    .get_or_create(&self.labels())
                    .inc_by(batch.len() as u64);
                self.metrics
                    .sink_bytes
                    .get_or_create(&self.labels())
                    .inc_by(bytes as u64);
            }
            Err(_) => {
                self.metrics.sink_errors.get_or_create(&self.labels()).inc();
            }
        }
        res
    }

    /// Deliver a batch: retry transient errors with exponential backoff + jitter;
    /// spill to disk after the retry budget; never silently lose data.
    async fn flush(&mut self, batch: Vec<LogEvent>) {
        if batch.is_empty() {
            return;
        }
        let max_attempts = self
            .retry
            .max_attempts
            .unwrap_or(if self.buffer.is_some() { 3 } else { u32::MAX })
            .max(1);
        let mut backoff = self.retry.initial_backoff;
        let mut rng = Rng::new(batch.len() as u64 ^ 0x5eed);
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            match self.send_once(&batch).await {
                Ok(()) => return, // dropping `batch` acknowledges every event
                Err(SinkError::Rejected(msg)) => {
                    tracing::error!(sink = %self.id, events = batch.len(), error = %msg, "batch rejected");
                    self.metrics.drop_event("rejected", batch.len() as u64);
                    for ev in &batch {
                        ev.finalizers.mark_rejected();
                    }
                    return;
                }
                Err(SinkError::Retriable(msg)) => {
                    tracing::warn!(sink = %self.id, attempt, error = %msg, "send failed");
                    let shutting_down = self.shutdown.is_cancelled();
                    if attempt >= max_attempts || shutting_down {
                        if let Some(buf) = self.buffer.as_mut() {
                            match buf.push(&encode_batch(&batch)) {
                                Ok(()) => {
                                    tracing::info!(sink = %self.id, events = batch.len(), "spilled batch to disk buffer");
                                    self.metrics
                                        .buffered_events
                                        .get_or_create(&self.labels())
                                        .inc_by(batch.len() as u64);
                                    self.report_buffer();
                                    return; // durably stored => ack
                                }
                                Err(BufferError::Full { .. }) if !shutting_down => {
                                    tracing::warn!(sink = %self.id, "disk buffer full; applying backpressure");
                                }
                                Err(e) => {
                                    tracing::error!(sink = %self.id, error = %e, "disk buffer write failed");
                                }
                            }
                        }
                        if shutting_down && attempt >= 2 {
                            tracing::warn!(sink = %self.id, events = batch.len(), "giving up at shutdown; events will be re-read on restart");
                            self.metrics
                                .drop_event("shutdown_undelivered", batch.len() as u64);
                            for ev in &batch {
                                ev.finalizers.mark_errored();
                            }
                            return;
                        }
                    }
                    let jitter = 0.5 + rng.f64(); // 50%..150%
                    let sleep = backoff.mul_f64(jitter);
                    tokio::select! {
                        _ = tokio::time::sleep(sleep) => {}
                        _ = self.shutdown.cancelled(), if !shutting_down => {}
                    }
                    backoff = (backoff * 2).min(self.retry.max_backoff);
                }
            }
        }
    }

    /// Try to deliver the oldest buffered segment.
    async fn replay_buffer(&mut self) {
        let seg = match self.buffer.as_mut().map(DiskQueue::oldest) {
            Some(Ok(Some(seg))) => seg,
            Some(Err(e)) => {
                tracing::error!(sink = %self.id, error = %e, "cannot read disk buffer");
                return;
            }
            _ => return,
        };
        for record in &seg.records {
            let batch = decode_batch(record);
            match self.send_once(&batch).await {
                Ok(()) => {}
                Err(SinkError::Rejected(msg)) => {
                    tracing::error!(sink = %self.id, error = %msg, "buffered batch rejected; discarding");
                    self.metrics.drop_event("rejected", batch.len() as u64);
                }
                Err(SinkError::Retriable(_)) => return, // still down; retry on next tick
            }
        }
        if let Some(buf) = self.buffer.as_mut() {
            if let Err(e) = buf.ack(seg.id) {
                tracing::error!(sink = %self.id, error = %e, "cannot delete replayed segment");
            }
            tracing::info!(sink = %self.id, segment = seg.id, "replayed buffered segment");
        }
        self.report_buffer();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::ack::{AckTracker, DeliveryStatus, EventFinalizers, Finalizer};
    use crate::sinks::buffer::DiskBufferConfig;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Test sink: fails while `down` is set, records delivered messages.
    #[derive(Clone, Default)]
    struct Flaky {
        down: Arc<AtomicBool>,
        reject: Arc<AtomicBool>,
        got: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait::async_trait]
    impl Sink for Flaky {
        async fn send(&mut self, batch: &[LogEvent]) -> Result<(), SinkError> {
            if self.reject.load(Ordering::SeqCst) {
                return Err(SinkError::Rejected("400".into()));
            }
            if self.down.load(Ordering::SeqCst) {
                return Err(SinkError::Retriable("503".into()));
            }
            self.got
                .lock()
                .unwrap()
                .extend(batch.iter().map(|e| e.message.clone()));
            Ok(())
        }
    }

    fn runner(sink: Flaky, buffer: Option<DiskQueue>, shutdown: CancellationToken) -> SinkRunner {
        SinkRunner {
            id: "test".into(),
            sink: Box::new(sink),
            batch: BatchConfig::new(2, 1 << 20, 20),
            retry: RetryConfig {
                initial_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(5),
                max_attempts: None,
            },
            buffer,
            metrics: Arc::new(Metrics::new()),
            shutdown,
            replay_interval: Duration::from_millis(10),
        }
    }

    fn tracked(
        msg: &str,
        seq: u64,
        tx: &std::sync::mpsc::Sender<crate::pipeline::ack::Ack>,
    ) -> LogEvent {
        let mut ev = LogEvent::new(msg);
        ev.finalizers = EventFinalizers::single(Finalizer::new(0, seq, tx.clone()));
        ev
    }

    #[tokio::test]
    async fn batches_by_size_and_timeout_and_acks_after_delivery() {
        let sink = Flaky::default();
        let (tx, rx) = mpsc::channel(16);
        let (atx, arx) = std::sync::mpsc::channel();
        let h = tokio::spawn(runner(sink.clone(), None, CancellationToken::new()).run(rx));
        for (i, m) in ["a", "b", "c"].iter().enumerate() {
            tx.send(tracked(m, i as u64, &atx)).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await; // "c" flushed by timeout
        assert_eq!(*sink.got.lock().unwrap(), vec!["a", "b", "c"]);
        let mut t = AckTracker::starting_at(0);
        for s in 0..3 {
            t.register(s + 1);
        }
        while let Ok(a) = arx.try_recv() {
            t.ack(a.seq, a.status);
        }
        assert_eq!(t.committed(), 3);
        drop(tx);
        h.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn retries_until_sink_recovers_without_buffer() {
        let sink = Flaky::default();
        sink.down.store(true, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel(16);
        let h = tokio::spawn(runner(sink.clone(), None, CancellationToken::new()).run(rx));
        tx.send(LogEvent::new("x")).await.unwrap();
        tx.send(LogEvent::new("y")).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(sink.got.lock().unwrap().is_empty());
        sink.down.store(false, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(*sink.got.lock().unwrap(), vec!["x", "y"]);
        drop(tx);
        h.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn spills_to_disk_then_replays() {
        let dir = tempfile::tempdir().unwrap();
        let q = DiskQueue::open(
            dir.path(),
            DiskBufferConfig {
                sync: false,
                ..DiskBufferConfig::default()
            },
        )
        .unwrap();
        let sink = Flaky::default();
        sink.down.store(true, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel(16);
        let (atx, arx) = std::sync::mpsc::channel();
        let h = tokio::spawn(runner(sink.clone(), Some(q), CancellationToken::new()).run(rx));
        tx.send(tracked("p", 0, &atx)).await.unwrap();
        tx.send(tracked("q", 1, &atx)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        // acknowledged because durably buffered, though not delivered yet
        let acks: Vec<_> = arx.try_iter().collect();
        assert_eq!(acks.len(), 2);
        assert!(acks.iter().all(|a| a.status == DeliveryStatus::Delivered));
        assert!(sink.got.lock().unwrap().is_empty());
        assert!(std::fs::read_dir(dir.path()).unwrap().count() > 0);
        sink.down.store(false, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(*sink.got.lock().unwrap(), vec!["p", "q"]);
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "segment deleted"
        );
        drop(tx);
        h.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn rejected_batches_are_marked_and_shutdown_abandons_as_errored() {
        let sink = Flaky::default();
        sink.reject.store(true, Ordering::SeqCst);
        let shutdown = CancellationToken::new();
        let (tx, rx) = mpsc::channel(16);
        let (atx, arx) = std::sync::mpsc::channel();
        let h = tokio::spawn(runner(sink.clone(), None, shutdown.clone()).run(rx));
        tx.send(tracked("bad1", 0, &atx)).await.unwrap();
        tx.send(tracked("bad2", 1, &atx)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(arx.try_iter().all(|a| a.status == DeliveryStatus::Rejected));

        sink.reject.store(false, Ordering::SeqCst);
        sink.down.store(true, Ordering::SeqCst);
        tx.send(tracked("late", 2, &atx)).await.unwrap();
        drop(tx);
        tokio::time::sleep(Duration::from_millis(30)).await;
        shutdown.cancel();
        h.await.unwrap().unwrap();
        let acks: Vec<_> = arx.try_iter().collect();
        assert_eq!(acks.len(), 1);
        assert_eq!(acks[0].status, DeliveryStatus::Errored);
    }
}
