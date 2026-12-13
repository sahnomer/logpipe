//! End-to-end acknowledgements (at-least-once delivery).
//!
//! Every record read from a checkpointable source gets a [`Finalizer`]: a
//! reference-counted handle that reports back to the source when the *last*
//! clone is dropped. Clones are created when an event fans out to several sinks;
//! the reduction engine *moves* the finalizers of aggregated events into the
//! summary record that represents them. A sink drops the finalizers only after a
//! batch is durably handed off (HTTP 2xx, file write, or disk-buffer append).
//!
//! The source keeps an [`AckTracker`] per stream (file) that turns out-of-order
//! acknowledgements into a contiguous low watermark — the byte offset that is
//! safe to persist as a checkpoint. On crash, everything after the watermark is
//! re-read, so delivery is at-least-once.

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc;

/// Final outcome reported for a source record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryStatus {
    /// Delivered, durably buffered, or intentionally dropped/aggregated by policy.
    Delivered,
    /// A sink permanently rejected the record (e.g. HTTP 400). It is counted and
    /// logged; retrying would not help, so the checkpoint still advances.
    Rejected,
    /// Delivery was abandoned (sink down at shutdown, no disk buffer). The
    /// checkpoint must NOT advance past it, so it is re-read on restart.
    Errored,
}

/// Message sent to the owning source when a record is finalised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ack {
    pub stream: u64,
    pub seq: u64,
    pub status: DeliveryStatus,
}

pub type AckSender = mpsc::Sender<Ack>;
pub type AckReceiver = mpsc::Receiver<Ack>;

struct FinalizerInner {
    stream: u64,
    seq: u64,
    /// 0 = delivered, 1 = rejected, 2 = errored (the worst outcome wins).
    status: AtomicU8,
    tx: AckSender,
}

impl Drop for FinalizerInner {
    fn drop(&mut self) {
        let status = match self.status.load(Ordering::Acquire) {
            0 => DeliveryStatus::Delivered,
            1 => DeliveryStatus::Rejected,
            _ => DeliveryStatus::Errored,
        };
        // The source may already be gone during shutdown; that's fine.
        let _ = self.tx.send(Ack {
            stream: self.stream,
            seq: self.seq,
            status,
        });
    }
}

/// Shared acknowledgement handle for one source record.
#[derive(Clone)]
pub struct Finalizer(Arc<FinalizerInner>);

impl Finalizer {
    pub fn new(stream: u64, seq: u64, tx: AckSender) -> Self {
        Self(Arc::new(FinalizerInner {
            stream,
            seq,
            status: AtomicU8::new(0),
            tx,
        }))
    }
}

impl fmt::Debug for Finalizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Finalizer({}:{})", self.0.stream, self.0.seq)
    }
}

/// The set of finalizers carried by one event. Empty (and allocation-free) for
/// sources without checkpoints such as stdin.
#[derive(Debug, Clone, Default)]
pub struct EventFinalizers(Vec<Finalizer>);

impl EventFinalizers {
    pub fn single(f: Finalizer) -> Self {
        Self(vec![f])
    }

    pub fn merge(&mut self, mut other: EventFinalizers) {
        if self.0.is_empty() {
            self.0 = std::mem::take(&mut other.0);
        } else {
            self.0.append(&mut other.0);
        }
    }

    pub fn take(&mut self) -> EventFinalizers {
        EventFinalizers(std::mem::take(&mut self.0))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Mark every underlying record as permanently rejected.
    pub fn mark_rejected(&self) {
        for f in &self.0 {
            f.0.status.fetch_max(1, Ordering::AcqRel);
        }
    }

    /// Mark every underlying record as not delivered (re-read after restart).
    pub fn mark_errored(&self) {
        for f in &self.0 {
            f.0.status.fetch_max(2, Ordering::AcqRel);
        }
    }
}

/// Converts out-of-order acks for one stream into a committed offset.
///
/// Sequence numbers are dense and increasing, so a `VecDeque` indexed by
/// `seq - base_seq` gives O(1) register/ack.
#[derive(Debug, Default)]
pub struct AckTracker {
    base_seq: u64,
    pending: VecDeque<(u64, bool)>,
    committed: u64,
    rejected: u64,
}

impl AckTracker {
    /// Start tracking from an already-committed offset (e.g. from a checkpoint).
    pub fn starting_at(offset: u64) -> Self {
        Self {
            committed: offset,
            ..Self::default()
        }
    }

    /// Register a record whose bytes end at `offset_end`; returns its sequence number.
    pub fn register(&mut self, offset_end: u64) -> u64 {
        let seq = self.base_seq + self.pending.len() as u64;
        self.pending.push_back((offset_end, false));
        seq
    }

    pub fn ack(&mut self, seq: u64, status: DeliveryStatus) {
        match status {
            DeliveryStatus::Rejected => self.rejected += 1,
            // Leave the slot pending: the watermark stops here for this run.
            DeliveryStatus::Errored => return,
            DeliveryStatus::Delivered => {}
        }
        let Some(idx) = seq.checked_sub(self.base_seq) else {
            return; // stale ack from before a reset
        };
        if let Some(slot) = self.pending.get_mut(idx as usize) {
            slot.1 = true;
        }
        while let Some(&(offset, true)) = self.pending.front() {
            self.committed = offset;
            self.pending.pop_front();
            self.base_seq += 1;
        }
    }

    /// Forget in-flight records and restart at `offset` (file truncated).
    /// Sequence numbers keep increasing so late acks for the old content are ignored.
    pub fn reset(&mut self, offset: u64) {
        self.base_seq += self.pending.len() as u64;
        self.pending.clear();
        self.committed = offset;
    }

    pub fn committed(&self) -> u64 {
        self.committed
    }

    pub fn in_flight(&self) -> usize {
        self.pending.len()
    }

    pub fn rejected(&self) -> u64 {
        self.rejected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watermark_advances_only_contiguously() {
        let mut t = AckTracker::starting_at(0);
        let a = t.register(10);
        let b = t.register(20);
        let c = t.register(30);
        t.ack(c, DeliveryStatus::Delivered);
        assert_eq!(t.committed(), 0);
        t.ack(a, DeliveryStatus::Delivered);
        assert_eq!(t.committed(), 10);
        t.ack(b, DeliveryStatus::Rejected);
        assert_eq!(t.committed(), 30);
        assert_eq!(t.in_flight(), 0);
        assert_eq!(t.rejected(), 1);
    }

    #[test]
    fn errored_blocks_the_watermark() {
        let mut t = AckTracker::starting_at(0);
        let a = t.register(10);
        let b = t.register(20);
        t.ack(a, DeliveryStatus::Errored);
        t.ack(b, DeliveryStatus::Delivered);
        assert_eq!(t.committed(), 0);
        let (tx, rx) = mpsc::channel();
        let fins = EventFinalizers::single(Finalizer::new(0, 0, tx));
        fins.mark_errored();
        fins.mark_rejected(); // cannot downgrade
        drop(fins);
        assert_eq!(rx.try_recv().unwrap().status, DeliveryStatus::Errored);
    }

    #[test]
    fn reset_ignores_stale_acks() {
        let mut t = AckTracker::starting_at(0);
        let a = t.register(10);
        t.reset(0);
        let b = t.register(5);
        t.ack(a, DeliveryStatus::Delivered);
        assert_eq!(t.committed(), 0);
        t.ack(b, DeliveryStatus::Delivered);
        assert_eq!(t.committed(), 5);
    }

    #[test]
    fn finalizer_acks_when_last_clone_dropped() {
        let (tx, rx) = mpsc::channel();
        let f = Finalizer::new(7, 3, tx);
        let mut fins = EventFinalizers::single(f);
        let clone = fins.clone();
        drop(fins.take());
        assert!(rx.try_recv().is_err(), "a clone is still alive");
        clone.mark_rejected();
        drop(clone);
        assert_eq!(
            rx.try_recv().unwrap(),
            Ack {
                stream: 7,
                seq: 3,
                status: DeliveryStatus::Rejected
            }
        );
    }
}
