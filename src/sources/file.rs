//! File tailing with glob discovery, rotation/truncation handling and
//! persisted, acknowledgement-driven offsets.
//!
//! Runs on a blocking thread (file I/O is blocking anyway) and talks to the
//! async pipeline through `blocking_send`, which provides backpressure.
//!
//! * **Discovery**: include/exclude globs re-evaluated every `glob_interval`.
//! * **Identity**: `(dev, inode)`, so `app.log -> app.log.1` renames keep
//!   their offset and the open handle is drained to EOF before closing.
//! * **Truncation** (copytruncate): file shorter than our read position →
//!   restart at 0.
//! * **Checkpoints**: only offsets whose events were acknowledged by every sink
//!   are persisted (see [`crate::pipeline::ack`]).

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::Deserialize;
use tokio::sync::mpsc as tmpsc;

use super::checkpoint::{CheckpointStore, FileId};
use super::{Source, SourceContext};
use crate::event::LogEvent;
use crate::metrics::Metrics;
use crate::pipeline::ack::{AckReceiver, AckSender, AckTracker, EventFinalizers, Finalizer};

/// Turns raw lines into events. One instance per file, so decoders may keep
/// per-file state (e.g. CRI partial-line reassembly).
pub trait LineDecoder: Send {
    /// `None` = line consumed but nothing to emit (yet).
    fn decode(&mut self, line: &str) -> Option<LogEvent>;
}

pub type DecoderFactory = Arc<dyn Fn(&Path) -> Box<dyn LineDecoder> + Send + Sync>;

struct PlainDecoder {
    file: String,
}

impl LineDecoder for PlainDecoder {
    fn decode(&mut self, line: &str) -> Option<LogEvent> {
        Some(LogEvent::new(line).with_field("file", self.file.clone()))
    }
}

/// Each line becomes one event with a `file` field.
pub fn plain_decoder() -> DecoderFactory {
    Arc::new(|path: &Path| {
        Box::new(PlainDecoder {
            file: path.display().to_string(),
        }) as Box<dyn LineDecoder>
    })
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadFrom {
    /// New files (without a checkpoint) are read from the start.
    #[default]
    Beginning,
    /// Files present at startup without a checkpoint start at EOF; files
    /// created later are still read from the start.
    End,
}

fn default_poll() -> Duration {
    Duration::from_millis(200)
}
fn default_glob() -> Duration {
    Duration::from_secs(1)
}
fn default_ckpt() -> Duration {
    Duration::from_secs(1)
}
fn default_rotate_wait() -> Duration {
    Duration::from_secs(5)
}
fn default_max_line() -> usize {
    256 * 1024
}

#[derive(Debug, Clone, Deserialize)]
pub struct FileSourceConfig {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub read_from: ReadFrom,
    #[serde(default = "default_poll", with = "humantime_serde")]
    pub poll_interval: Duration,
    #[serde(default = "default_glob", with = "humantime_serde")]
    pub glob_interval: Duration,
    #[serde(default = "default_ckpt", with = "humantime_serde")]
    pub checkpoint_interval: Duration,
    /// How long a rotated/deleted file is kept open after its last read.
    #[serde(default = "default_rotate_wait", with = "humantime_serde")]
    pub rotate_wait: Duration,
    #[serde(default = "default_max_line")]
    pub max_line_bytes: usize,
}

impl FileSourceConfig {
    pub fn new(include: Vec<String>) -> Self {
        Self {
            id: None,
            include,
            exclude: Vec::new(),
            read_from: ReadFrom::Beginning,
            poll_interval: default_poll(),
            glob_interval: default_glob(),
            checkpoint_interval: default_ckpt(),
            rotate_wait: default_rotate_wait(),
            max_line_bytes: default_max_line(),
        }
    }
}

pub struct FileSource {
    cfg: FileSourceConfig,
    decoder: DecoderFactory,
}

impl FileSource {
    pub fn new(cfg: FileSourceConfig, decoder: DecoderFactory) -> Self {
        Self { cfg, decoder }
    }
}

#[async_trait]
impl Source for FileSource {
    async fn run(self: Box<Self>, ctx: SourceContext) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.cfg.include.is_empty(),
            "file source `{}`: `include` must not be empty",
            ctx.id
        );
        let store = CheckpointStore::open(&ctx.data_dir.join("checkpoints"), &ctx.id)?;
        let exclude = self
            .cfg
            .exclude
            .iter()
            .map(|p| glob::Pattern::new(p))
            .collect::<Result<Vec<_>, _>>()?;
        let (ack_tx, ack_rx) = mpsc::channel();
        let tailer = Tailer {
            cfg: self.cfg,
            exclude,
            decoder: self.decoder,
            id: ctx.id,
            out: Some(ctx.out),
            shutdown: ctx.shutdown,
            metrics: ctx.metrics,
            drain_timeout: ctx.drain_timeout,
            store,
            files: HashMap::new(),
            streams: HashMap::new(),
            next_stream: 0,
            ack_tx: Some(ack_tx),
            ack_rx,
            first_scan: true,
        };
        tokio::task::spawn_blocking(move || tailer.run()).await?
    }
}

struct TailedFile {
    path: PathBuf,
    file: File,
    /// Bytes consumed from the file (including the partial line in `buf`).
    read_pos: u64,
    buf: Vec<u8>,
    tracker: AckTracker,
    stream: u64,
    decoder: Box<dyn LineDecoder>,
    rotated: bool,
    idle_since: Option<Instant>,
}

struct Tailer {
    cfg: FileSourceConfig,
    exclude: Vec<glob::Pattern>,
    decoder: DecoderFactory,
    id: String,
    out: Option<tmpsc::Sender<LogEvent>>,
    shutdown: tokio_util::sync::CancellationToken,
    metrics: Arc<Metrics>,
    drain_timeout: Duration,
    store: CheckpointStore,
    files: HashMap<FileId, TailedFile>,
    streams: HashMap<u64, FileId>,
    next_stream: u64,
    ack_tx: Option<AckSender>,
    ack_rx: AckReceiver,
    first_scan: bool,
}

/// The pipeline is gone: stop reading.
struct Closed;

impl Tailer {
    fn run(mut self) -> anyhow::Result<()> {
        let mut last_glob: Option<Instant> = None;
        let mut last_ckpt = Instant::now();
        while !self.shutdown.is_cancelled() {
            if self.out.as_ref().is_none_or(tmpsc::Sender::is_closed) {
                break; // pipeline is gone (e.g. aborted)
            }
            if last_glob.is_none_or(|t| t.elapsed() >= self.cfg.glob_interval) {
                self.scan();
                last_glob = Some(Instant::now());
            }
            let mut progressed = false;
            let ids: Vec<FileId> = self.files.keys().copied().collect();
            for id in ids {
                match self.read_file(id) {
                    Ok(n) => progressed |= n > 0,
                    Err(Some(Closed)) => return self.finish(),
                    Err(None) => {}
                }
            }
            self.drain_acks();
            if last_ckpt.elapsed() >= self.cfg.checkpoint_interval {
                self.checkpoint();
                last_ckpt = Instant::now();
            }
            self.reap();
            if !progressed {
                std::thread::sleep(self.cfg.poll_interval);
            }
        }
        self.finish()
    }

    /// Stop producing, wait for outstanding acks (bounded), write the final checkpoint.
    fn finish(mut self) -> anyhow::Result<()> {
        self.out = None;
        self.ack_tx = None; // channel disconnects once every finalizer is dropped
        let deadline = Instant::now() + self.drain_timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.ack_rx.recv_timeout(left) {
                Ok(a) => self.apply_ack(a),
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {
                    let pending: usize = self.files.values().map(|f| f.tracker.in_flight()).sum();
                    tracing::warn!(source = %self.id, pending, "shutdown: unacknowledged events will be re-read on restart");
                    break;
                }
            }
        }
        self.checkpoint();
        Ok(())
    }

    fn excluded(&self, path: &Path) -> bool {
        self.exclude.iter().any(|p| p.matches_path(path))
    }

    fn scan(&mut self) {
        let mut current: HashMap<PathBuf, FileId> = HashMap::new();
        for pattern in &self.cfg.include {
            let paths = match glob::glob(pattern) {
                Ok(p) => p,
                Err(e) => {
                    tracing::error!(source = %self.id, %pattern, error = %e, "bad glob");
                    continue;
                }
            };
            for path in paths.flatten() {
                if self.excluded(&path) {
                    continue;
                }
                let Ok(meta) = fs::metadata(&path) else {
                    continue;
                };
                if meta.is_file() {
                    current.insert(path, FileId::of(&meta, Path::new("")));
                }
            }
        }

        for (path, id) in &current {
            if let Some(f) = self.files.get_mut(id) {
                if f.path != *path {
                    // renamed to another matching name
                    f.path.clone_from(path);
                }
                continue;
            }
            if let Err(e) = self.open(path, *id) {
                tracing::warn!(source = %self.id, path = %path.display(), error = %e, "cannot open file");
            }
        }

        // anything whose path no longer points at it was rotated away or deleted
        let live: HashSet<FileId> = current.values().copied().collect();
        for (id, f) in &mut self.files {
            if !live.contains(id) && !f.rotated {
                tracing::debug!(source = %self.id, path = %f.path.display(), "file rotated or removed; draining");
                f.rotated = true;
            }
        }
        self.first_scan = false;
    }

    fn open(&mut self, path: &Path, id: FileId) -> std::io::Result<()> {
        let mut file = File::open(path)?;
        let len = file.metadata()?.len();
        let start = match self.store.get(&id) {
            Some(ck) if ck.offset <= len => ck.offset,
            Some(_) => 0, // shorter than checkpoint: truncated while we were down
            None if self.first_scan && self.cfg.read_from == ReadFrom::End => len,
            None => 0,
        };
        file.seek(SeekFrom::Start(start))?;
        let stream = self.next_stream;
        self.next_stream += 1;
        tracing::info!(source = %self.id, path = %path.display(), offset = start, "tailing file");
        self.streams.insert(stream, id);
        self.files.insert(
            id,
            TailedFile {
                path: path.to_path_buf(),
                file,
                read_pos: start,
                buf: Vec::new(),
                tracker: AckTracker::starting_at(start),
                stream,
                decoder: (self.decoder)(path),
                rotated: false,
                idle_since: None,
            },
        );
        Ok(())
    }

    /// Read what is available (bounded per call for fairness). `Err(Some(Closed))`
    /// means the pipeline shut down; `Err(None)` an I/O problem with this file.
    fn read_file(&mut self, id: FileId) -> Result<usize, Option<Closed>> {
        let Some(f) = self.files.get_mut(&id) else {
            return Ok(0);
        };
        let len = match f.file.metadata() {
            Ok(m) => m.len(),
            Err(_) => return Err(None),
        };
        if len < f.read_pos {
            tracing::warn!(source = %self.id, path = %f.path.display(), "file truncated; restarting at offset 0");
            if f.file.seek(SeekFrom::Start(0)).is_err() {
                return Err(None);
            }
            f.read_pos = 0;
            f.buf.clear();
            f.tracker.reset(0);
        }
        if len == f.read_pos {
            f.idle_since.get_or_insert_with(Instant::now);
            return Ok(0);
        }
        f.idle_since = None;

        let mut chunk = [0u8; 64 * 1024];
        let mut total = 0;
        let emitter = Emitter {
            out: self.out.as_ref().ok_or(Some(Closed))?,
            ack_tx: self.ack_tx.as_ref().ok_or(Some(Closed))?,
            metrics: &self.metrics,
            source: &self.id,
            max_line: self.cfg.max_line_bytes,
        };
        for _ in 0..4 {
            let n = match f.file.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => return Err(None),
            };
            f.read_pos += n as u64;
            f.buf.extend_from_slice(&chunk[..n]);
            total += n;
            emitter.drain_lines(f).map_err(Some)?;
        }
        Ok(total)
    }

    fn apply_ack(&mut self, a: crate::pipeline::ack::Ack) {
        if let Some(id) = self.streams.get(&a.stream)
            && let Some(f) = self.files.get_mut(id)
        {
            f.tracker.ack(a.seq, a.status);
        }
    }

    fn drain_acks(&mut self) {
        while let Ok(a) = self.ack_rx.try_recv() {
            self.apply_ack(a);
        }
    }

    fn checkpoint(&mut self) {
        for (id, f) in &self.files {
            self.store.set(*id, &f.path, f.tracker.committed());
            let consumed = f.read_pos - f.buf.len() as u64;
            self.metrics
                .checkpoint_lag_bytes
                .get_or_create(&Metrics::component(&self.id))
                .set(consumed.saturating_sub(f.tracker.committed()) as i64);
        }
        if let Err(e) = self.store.persist() {
            tracing::error!(source = %self.id, error = %e, "failed to persist checkpoint");
        }
    }

    /// Close rotated files that are drained and fully acknowledged.
    fn reap(&mut self) {
        let wait = self.cfg.rotate_wait;
        let done: Vec<FileId> = self
            .files
            .iter()
            .filter(|(_, f)| {
                f.rotated
                    && f.tracker.in_flight() == 0
                    && f.idle_since.is_some_and(|t| t.elapsed() >= wait)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in done {
            if let Some(f) = self.files.remove(&id) {
                tracing::info!(source = %self.id, path = %f.path.display(), "closed rotated file");
                self.streams.remove(&f.stream);
                self.store.remove(&id);
            }
        }
    }
}

struct Emitter<'a> {
    out: &'a tmpsc::Sender<LogEvent>,
    ack_tx: &'a AckSender,
    metrics: &'a Metrics,
    source: &'a str,
    max_line: usize,
}

impl Emitter<'_> {
    /// Emit every complete line in `f.buf`; keep the partial tail.
    fn drain_lines(&self, f: &mut TailedFile) -> Result<(), Closed> {
        let base = f.read_pos - f.buf.len() as u64; // file offset of buf[0]
        let mut start = 0;
        while let Some(rel) = memchr(b'\n', &f.buf[start..]) {
            let end = start + rel;
            let offset_end = base + end as u64 + 1;
            self.emit(f, start, end, offset_end)?;
            start = end + 1;
        }
        // Overlong line without newline: force it out to bound memory.
        if f.buf.len() - start > self.max_line {
            let end = f.buf.len();
            self.emit(f, start, end, base + end as u64)?;
            start = end;
        }
        f.buf.drain(..start);
        Ok(())
    }

    fn emit(
        &self,
        f: &mut TailedFile,
        start: usize,
        end: usize,
        offset_end: u64,
    ) -> Result<(), Closed> {
        let mut raw = &f.buf[start..end];
        if raw.last() == Some(&b'\r') {
            raw = &raw[..raw.len() - 1];
        }
        if raw.len() > self.max_line {
            raw = &raw[..self.max_line];
        }
        if raw.is_empty() {
            return Ok(());
        }
        let line = String::from_utf8_lossy(raw);
        let Some(mut ev) = f.decoder.decode(&line) else {
            return Ok(());
        };
        self.metrics.source_event(self.source, raw.len());
        let seq = f.tracker.register(offset_end);
        ev.finalizers = EventFinalizers::single(Finalizer::new(f.stream, seq, self.ack_tx.clone()));
        self.out.blocking_send(ev).map_err(|_| Closed)
    }
}

fn memchr(needle: u8, haystack: &[u8]) -> Option<usize> {
    haystack.iter().position(|&b| b == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tokio_util::sync::CancellationToken;

    struct Harness {
        dir: tempfile::TempDir,
        rx: tmpsc::Receiver<LogEvent>,
        shutdown: CancellationToken,
        handle: tokio::task::JoinHandle<anyhow::Result<()>>,
    }

    fn start(dir: tempfile::TempDir, read_from: ReadFrom) -> Harness {
        let (tx, rx) = tmpsc::channel(1024);
        let shutdown = CancellationToken::new();
        let mut cfg = FileSourceConfig::new(vec![dir.path().join("*.log").display().to_string()]);
        cfg.read_from = read_from;
        cfg.poll_interval = Duration::from_millis(10);
        cfg.glob_interval = Duration::from_millis(20);
        cfg.checkpoint_interval = Duration::from_millis(20);
        cfg.rotate_wait = Duration::from_millis(50);
        let ctx = SourceContext {
            id: "t".into(),
            out: tx,
            shutdown: shutdown.clone(),
            data_dir: dir.path().join("data"),
            metrics: Arc::new(Metrics::new()),
            drain_timeout: Duration::from_millis(500),
        };
        let src = Box::new(FileSource::new(cfg, plain_decoder()));
        let handle = tokio::spawn(src.run(ctx));
        Harness {
            dir,
            rx,
            shutdown,
            handle,
        }
    }

    async fn recv_n(rx: &mut tmpsc::Receiver<LogEvent>, n: usize) -> Vec<LogEvent> {
        let mut v = Vec::new();
        while v.len() < n {
            let ev = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("timed out waiting for events")
                .expect("channel open");
            v.push(ev);
        }
        v
    }

    fn append(path: &Path, s: &str) {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        f.write_all(s.as_bytes()).unwrap();
    }

    fn read_ckpt(dir: &Path) -> serde_json::Value {
        serde_json::from_slice(&fs::read(dir.join("data/checkpoints/t.json")).unwrap()).unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tails_handles_partial_lines_rotation_and_checkpoints() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("app.log");
        append(&log, "one\ntwo\npart");
        let mut h = start(dir, ReadFrom::Beginning);
        let evs = recv_n(&mut h.rx, 2).await;
        assert_eq!(evs[0].message, "one");
        assert_eq!(evs[1].message, "two");
        assert!(evs[0].get_str("file").unwrap().ends_with("app.log"));
        append(&log, "ial\n");
        let evs2 = recv_n(&mut h.rx, 1).await;
        assert_eq!(evs2[0].message, "partial");

        // rotate: rename + recreate
        fs::rename(&log, h.dir.path().join("app.log.1")).unwrap();
        append(&log, "fresh\n");
        let evs3 = recv_n(&mut h.rx, 1).await;
        assert_eq!(evs3[0].message, "fresh");

        drop((evs, evs2, evs3)); // ack everything
        tokio::time::sleep(Duration::from_millis(300)).await;
        h.shutdown.cancel();
        drop(h.rx);
        h.handle.await.unwrap().unwrap();
        let ck = read_ckpt(h.dir.path());
        let files = ck["files"].as_array().unwrap();
        assert_eq!(files.len(), 1, "rotated file reaped: {ck}");
        assert_eq!(files[0]["offset"], 6);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resumes_from_acknowledged_offset_only() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("app.log");
        append(&log, "a\nb\nc\n");
        let mut h = start(dir, ReadFrom::Beginning);
        let mut evs = recv_n(&mut h.rx, 3).await;
        // ack only the first event; keep b and c in flight (crash simulation)
        let first = evs.remove(0);
        drop(first);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let ck = read_ckpt(h.dir.path());
        assert_eq!(ck["files"][0]["offset"], 2);
        // unclean stop: b and c are never acknowledged
        std::mem::forget(evs);
        h.shutdown.cancel();
        drop(h.rx);
        h.handle.await.unwrap().unwrap();
        assert_eq!(read_ckpt(h.dir.path())["files"][0]["offset"], 2);
        let dir = h.dir;

        let mut h2 = start(dir, ReadFrom::Beginning);
        let again = recv_n(&mut h2.rx, 2).await;
        assert_eq!(again[0].message, "b", "unacked events are re-delivered");
        assert_eq!(again[1].message, "c");
        h2.shutdown.cancel();
        drop(again);
        drop(h2.rx);
        h2.handle.await.unwrap().unwrap();
        assert_eq!(read_ckpt(h2.dir.path())["files"][0]["offset"], 6);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn truncation_restarts_and_read_from_end() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("app.log");
        append(&log, "old line that existed before start\n");
        let mut h = start(dir, ReadFrom::End);
        tokio::time::sleep(Duration::from_millis(100)).await;
        append(&log, "new\n");
        let evs = recv_n(&mut h.rx, 1).await;
        assert_eq!(
            evs[0].message, "new",
            "existing content skipped with read_from=end"
        );
        // copytruncate
        fs::write(&log, "").unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        append(&log, "after\n");
        let evs = recv_n(&mut h.rx, 1).await;
        assert_eq!(evs[0].message, "after");
        h.shutdown.cancel();
        drop(evs);
        drop(h.rx);
        h.handle.await.unwrap().unwrap();
    }
}
