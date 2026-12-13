//! Disk-backed overflow buffer: a simple segmented FIFO queue.
//!
//! When a sink stays down past its retry budget, batches are appended here and
//! acknowledged upstream (so file offsets keep advancing and memory stays
//! bounded). A background replay drains the oldest segment back into the sink
//! once it recovers.
//!
//! On-disk layout: `<dir>/<id:020>.seg`, each a sequence of records
//! `[len: u32 LE][crc32: u32 LE][payload]`. A torn tail (crash mid-write) is
//! detected by the length/CRC check and truncated on read. Segments are deleted
//! only after every record in them was delivered (at-least-once; a segment can
//! be replayed twice if the agent dies mid-replay).

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DiskBufferConfig {
    /// Total size cap; when full, the sink applies backpressure instead.
    pub max_bytes: u64,
    pub segment_bytes: u64,
    /// Defaults to `<data_dir>/buffers/<sink id>`.
    pub path: Option<PathBuf>,
    /// fsync after every append (durable, slower).
    pub sync: bool,
}

impl Default for DiskBufferConfig {
    fn default() -> Self {
        Self {
            max_bytes: 256 * 1024 * 1024,
            segment_bytes: 8 * 1024 * 1024,
            path: None,
            sync: true,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BufferError {
    #[error("disk buffer full ({used} of {max} bytes)")]
    Full { used: u64, max: u64 },
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

struct Writer {
    id: u64,
    file: BufWriter<File>,
    bytes: u64,
}

/// A sealed segment handed out for replay.
#[derive(Debug)]
pub struct Segment {
    pub id: u64,
    pub records: Vec<Vec<u8>>,
}

pub struct DiskQueue {
    dir: PathBuf,
    cfg: DiskBufferConfig,
    segments: std::collections::BTreeMap<u64, u64>, // id -> size
    writer: Option<Writer>,
    next_id: u64,
}

const HEADER: usize = 8;

impl DiskQueue {
    pub fn open(dir: &Path, cfg: DiskBufferConfig) -> std::io::Result<Self> {
        fs::create_dir_all(dir)?;
        let mut segments = std::collections::BTreeMap::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(id) = name
                .to_str()
                .and_then(|n| n.strip_suffix(".seg"))
                .and_then(|n| n.parse::<u64>().ok())
            else {
                continue;
            };
            segments.insert(id, entry.metadata()?.len());
        }
        let next_id = segments.keys().next_back().map_or(0, |id| id + 1);
        Ok(Self {
            dir: dir.to_path_buf(),
            cfg,
            segments,
            writer: None,
            next_id,
        })
    }

    fn seg_path(&self, id: u64) -> PathBuf {
        self.dir.join(format!("{id:020}.seg"))
    }

    pub fn bytes(&self) -> u64 {
        self.segments.values().sum()
    }

    pub fn is_empty(&self) -> bool {
        self.segments.values().all(|&s| s == 0)
    }

    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// Append one record (typically one encoded batch).
    pub fn push(&mut self, payload: &[u8]) -> Result<(), BufferError> {
        let need = (payload.len() + HEADER) as u64;
        let used = self.bytes();
        if used + need > self.cfg.max_bytes {
            return Err(BufferError::Full {
                used,
                max: self.cfg.max_bytes,
            });
        }
        if self
            .writer
            .as_ref()
            .is_some_and(|w| w.bytes + need > self.cfg.segment_bytes && w.bytes > 0)
        {
            self.seal()?;
        }
        if self.writer.is_none() {
            let id = self.next_id;
            self.next_id += 1;
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.seg_path(id))?;
            self.segments.insert(id, 0);
            self.writer = Some(Writer {
                id,
                file: BufWriter::new(file),
                bytes: 0,
            });
        }
        let w = self.writer.as_mut().expect("just created");
        w.file.write_all(&(payload.len() as u32).to_le_bytes())?;
        w.file.write_all(&crc32fast::hash(payload).to_le_bytes())?;
        w.file.write_all(payload)?;
        w.file.flush()?;
        if self.cfg.sync {
            w.file.get_ref().sync_data()?;
        }
        w.bytes += need;
        self.segments.insert(w.id, w.bytes);
        Ok(())
    }

    fn seal(&mut self) -> std::io::Result<()> {
        if let Some(mut w) = self.writer.take() {
            w.file.flush()?;
        }
        Ok(())
    }

    /// Read the oldest segment (sealing it first if it is the active one).
    pub fn oldest(&mut self) -> std::io::Result<Option<Segment>> {
        let Some((&id, _)) = self.segments.iter().next() else {
            return Ok(None);
        };
        if self.writer.as_ref().is_some_and(|w| w.id == id) {
            self.seal()?;
        }
        let mut bytes = Vec::new();
        File::open(self.seg_path(id))?.read_to_end(&mut bytes)?;
        let mut records = Vec::new();
        let mut i = 0;
        while i + HEADER <= bytes.len() {
            let len = u32::from_le_bytes(bytes[i..i + 4].try_into().expect("4 bytes")) as usize;
            let crc = u32::from_le_bytes(bytes[i + 4..i + 8].try_into().expect("4 bytes"));
            let start = i + HEADER;
            if start + len > bytes.len() || crc32fast::hash(&bytes[start..start + len]) != crc {
                tracing::warn!(
                    segment = id,
                    offset = i,
                    "disk buffer: torn/corrupt record; discarding tail"
                );
                break;
            }
            records.push(bytes[start..start + len].to_vec());
            i = start + len;
        }
        Ok(Some(Segment { id, records }))
    }

    /// Delete a fully delivered segment.
    pub fn ack(&mut self, id: u64) -> std::io::Result<()> {
        if self.writer.as_ref().is_some_and(|w| w.id == id) {
            self.writer = None;
        }
        self.segments.remove(&id);
        match fs::remove_file(self.seg_path(id)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(max: u64, seg: u64) -> DiskBufferConfig {
        DiskBufferConfig {
            max_bytes: max,
            segment_bytes: seg,
            path: None,
            sync: false,
        }
    }

    #[test]
    fn fifo_across_segments_and_restarts() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut q = DiskQueue::open(dir.path(), cfg(1 << 20, 64)).unwrap();
            for i in 0..10 {
                q.push(format!("batch-{i:02}-padding-padding").as_bytes())
                    .unwrap();
            }
            assert!(q.segment_count() > 1, "rotates segments");
        }
        // reopen: data survives
        let mut q = DiskQueue::open(dir.path(), cfg(1 << 20, 64)).unwrap();
        let mut seen = Vec::new();
        while let Some(seg) = q.oldest().unwrap() {
            for r in &seg.records {
                seen.push(String::from_utf8(r.clone()).unwrap());
            }
            q.ack(seg.id).unwrap();
        }
        assert_eq!(seen.len(), 10);
        assert!(seen[0].starts_with("batch-00") && seen[9].starts_with("batch-09"));
        assert!(q.is_empty());
        assert_eq!(q.bytes(), 0);
    }

    #[test]
    fn full_buffer_rejects() {
        let dir = tempfile::tempdir().unwrap();
        let mut q = DiskQueue::open(dir.path(), cfg(40, 1024)).unwrap();
        q.push(&[0u8; 20]).unwrap();
        assert!(matches!(q.push(&[0u8; 20]), Err(BufferError::Full { .. })));
    }

    #[test]
    fn torn_tail_is_discarded() {
        let dir = tempfile::tempdir().unwrap();
        let mut q = DiskQueue::open(dir.path(), cfg(1 << 20, 1 << 20)).unwrap();
        q.push(b"good").unwrap();
        q.push(b"also good").unwrap();
        drop(q);
        let seg = fs::read_dir(dir.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let mut f = OpenOptions::new().append(true).open(&seg).unwrap();
        f.write_all(&[99, 0, 0, 0, 1, 2]).unwrap(); // partial header+garbage
        let mut q = DiskQueue::open(dir.path(), cfg(1 << 20, 1 << 20)).unwrap();
        let s = q.oldest().unwrap().unwrap();
        assert_eq!(s.records, vec![b"good".to_vec(), b"also good".to_vec()]);
    }
}
