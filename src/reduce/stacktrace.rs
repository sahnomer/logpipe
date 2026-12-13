//! Stack-trace de-duplication.
//!
//! Errors must never be dropped, but the same 40-frame trace repeated on every
//! request is pure byte volume. We fingerprint the *frames* (not the first line,
//! which often carries request-specific detail) and replace repeats with a short
//! reference. The full trace is re-emitted every `refresh` interval so it is
//! always present within any backend retention window.

use std::collections::HashMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::Value;

use crate::event::LogEvent;
use crate::util::fnv1a64;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StacktraceConfig {
    pub enabled: bool,
    /// Fields (dotted paths are not supported here; top-level keys) that may hold a trace.
    pub fields: Vec<String>,
    /// Also inspect multi-line `message` bodies.
    pub include_message: bool,
    /// Minimum number of frame lines for something to count as a trace.
    pub min_frames: usize,
    /// Re-emit the full trace at least this often per fingerprint.
    #[serde(with = "humantime_serde")]
    pub refresh: Duration,
    /// Max fingerprints remembered.
    pub cache_size: usize,
}

impl Default for StacktraceConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            fields: vec![
                "stack_trace".into(),
                "stacktrace".into(),
                "stack".into(),
                "exception".into(),
                "error.stack".into(),
            ],
            include_message: true,
            min_frames: 3,
            refresh: Duration::from_secs(300),
            cache_size: 4096,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Seen {
    last_full: DateTime<Utc>,
    count: u64,
}

/// Outcome of inspecting one event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceOutcome {
    NoTrace,
    /// First time (or refresh): full trace kept and tagged with its id.
    Full,
    /// Repeat: trace body replaced by a reference.
    Elided {
        bytes_saved: usize,
    },
}

#[derive(Debug)]
pub struct StacktraceDeduper {
    cfg: StacktraceConfig,
    seen: HashMap<u64, Seen>,
}

/// Lines that look like stack frames in Java/Kotlin, Python, Go, Node, .NET, Rust.
fn is_frame(line: &str) -> bool {
    let l = line.trim_start();
    l.starts_with("at ")
        || l.starts_with("File \"")
        || l.starts_with("... ")
        || l.starts_with("Caused by:")
        || (l.starts_with('/') && l.contains(".go:"))
        || l.starts_with("goroutine ")
        || (line.starts_with(char::is_whitespace) && l.contains(".rs:"))
}

impl StacktraceDeduper {
    pub fn new(cfg: StacktraceConfig) -> Self {
        Self {
            cfg,
            seen: HashMap::new(),
        }
    }

    /// Fingerprint of the frame lines, if `text` looks like a stack trace.
    pub fn fingerprint(&self, text: &str) -> Option<(u64, usize)> {
        let mut frames = 0usize;
        let mut h = Vec::with_capacity(text.len());
        for line in text.lines().filter(|l| is_frame(l)) {
            frames += 1;
            h.extend_from_slice(line.trim().as_bytes());
            h.push(b'\n');
        }
        (frames >= self.cfg.min_frames).then(|| (fnv1a64(&h), frames))
    }

    pub fn is_trace(&self, text: &str) -> bool {
        self.fingerprint(text).is_some()
    }

    /// True if the event carries a stack trace in any configured location.
    pub fn has_trace(&self, ev: &LogEvent) -> bool {
        self.cfg
            .fields
            .iter()
            .filter_map(|f| ev.fields.get(f).and_then(Value::as_str))
            .any(|s| self.is_trace(s))
            || (self.cfg.include_message && ev.message.contains('\n') && self.is_trace(&ev.message))
    }

    /// `Some(true)` if the event carries a trace whose fingerprint was already
    /// forwarded, `Some(false)` for an unseen trace, `None` without a trace.
    pub fn trace_known(&self, ev: &LogEvent) -> Option<bool> {
        if !self.cfg.enabled {
            return None;
        }
        let fp = self
            .cfg
            .fields
            .iter()
            .filter_map(|f| ev.fields.get(f).and_then(Value::as_str))
            .find_map(|s| self.fingerprint(s))
            .or_else(|| {
                (self.cfg.include_message && ev.message.contains('\n'))
                    .then(|| self.fingerprint(&ev.message))
                    .flatten()
            })?;
        Some(self.seen.contains_key(&fp.0))
    }

    pub fn process(&mut self, ev: &mut LogEvent) -> TraceOutcome {
        if !self.cfg.enabled {
            return TraceOutcome::NoTrace;
        }
        // Locate the first field (or the message) that holds a trace.
        let mut found: Option<(Option<String>, u64, usize)> = None;
        for f in &self.cfg.fields {
            if let Some(Value::String(s)) = ev.fields.get(f)
                && let Some((fp, frames)) = self.fingerprint(s)
            {
                found = Some((Some(f.clone()), fp, frames));
                break;
            }
        }
        if found.is_none() && self.cfg.include_message && ev.message.contains('\n') {
            found = self
                .fingerprint(&ev.message)
                .map(|(fp, frames)| (None, fp, frames));
        }
        let Some((field, fp, frames)) = found else {
            return TraceOutcome::NoTrace;
        };

        let now = ev.timestamp;
        let id = format!("{fp:016x}");
        let refresh = chrono::Duration::from_std(self.cfg.refresh).unwrap_or(chrono::Duration::MAX);
        let repeat = match self.seen.get_mut(&fp) {
            Some(seen) if now - seen.last_full < refresh => {
                seen.count += 1;
                Some(seen.count)
            }
            Some(seen) => {
                seen.count += 1;
                seen.last_full = now;
                None
            }
            None => {
                if self.seen.len() >= self.cfg.cache_size {
                    self.evict_oldest_half();
                }
                self.seen.insert(
                    fp,
                    Seen {
                        last_full: now,
                        count: 1,
                    },
                );
                None
            }
        };

        let Some(count) = repeat else {
            ev.meta_mut().insert("stack_id".into(), Value::String(id));
            return TraceOutcome::Full;
        };

        let text = match &field {
            Some(f) => match ev.fields.get_mut(f) {
                Some(Value::String(s)) => s,
                _ => unreachable!("field was a string a moment ago"),
            },
            None => &mut ev.message,
        };
        let header = text.lines().find(|l| !is_frame(l)).unwrap_or("").trim_end();
        let replacement = format!(
            "{header}\n\t... {frames} frames elided: identical to stack {id} (seen {count} times)"
        );
        let saved = text.len().saturating_sub(replacement.len());
        *text = replacement;
        let meta = ev.meta_mut();
        meta.insert("stack_ref".into(), Value::String(id));
        meta.insert("stack_repeat".into(), Value::from(count));
        TraceOutcome::Elided { bytes_saved: saved }
    }

    fn evict_oldest_half(&mut self) {
        let mut ages: Vec<(DateTime<Utc>, u64)> =
            self.seen.iter().map(|(k, v)| (v.last_full, *k)).collect();
        ages.sort_unstable();
        for (_, k) in ages.into_iter().take(self.seen.len() / 2 + 1) {
            self.seen.remove(&k);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn java_trace(order: u32) -> String {
        let mut s = format!(
            "java.lang.NullPointerException: Cannot invoke \"Address.getCountry()\" for order {order}\n"
        );
        for i in 0..20 {
            s.push_str(&format!(
                "\tat com.example.orders.Service.method{i}(Service.java:{})\n",
                100 + i
            ));
        }
        s
    }

    fn ev(order: u32, secs: i64) -> LogEvent {
        LogEvent::new("request failed")
            .with_timestamp(DateTime::from_timestamp(1_765_000_000 + secs, 0).unwrap())
            .with_field("stack_trace", java_trace(order))
    }

    #[test]
    fn first_trace_kept_repeats_elided_then_refreshed() {
        let mut d = StacktraceDeduper::new(StacktraceConfig::default());
        let mut a = ev(1, 0);
        assert_eq!(d.process(&mut a), TraceOutcome::Full);
        let id = a.get_str("logpipe.stack_id").unwrap().into_owned();

        let mut b = ev(2, 10);
        let original = b.get_str("stack_trace").unwrap().len();
        match d.process(&mut b) {
            TraceOutcome::Elided { bytes_saved } => assert!(bytes_saved > original / 2),
            other => panic!("expected elided, got {other:?}"),
        }
        let body = b.get_str("stack_trace").unwrap();
        assert!(
            body.starts_with("java.lang.NullPointerException"),
            "header kept: {body}"
        );
        assert!(body.contains("for order 2"), "request detail kept");
        assert!(body.contains(&id));
        assert_eq!(b.get_str("logpipe.stack_ref").unwrap(), id);

        let mut c = ev(3, 301);
        assert_eq!(d.process(&mut c), TraceOutcome::Full, "refresh after 5m");
    }

    #[test]
    fn multiline_message_traces_and_non_traces() {
        let mut d = StacktraceDeduper::new(StacktraceConfig::default());
        let py = "Traceback (most recent call last):\n  File \"app.py\", line 10, in main\n  File \"app.py\", line 5, in run\n  File \"db.py\", line 2, in q\nKeyError: 'id'";
        let mut a = LogEvent::new(py);
        let mut b = LogEvent::new(py);
        assert_eq!(d.process(&mut a), TraceOutcome::Full);
        assert!(matches!(d.process(&mut b), TraceOutcome::Elided { .. }));
        let mut plain = LogEvent::new("line one\nline two");
        assert_eq!(d.process(&mut plain), TraceOutcome::NoTrace);
        assert!(!d.has_trace(&plain));
    }
}
