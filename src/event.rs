//! The in-flight log record and its delivery bookkeeping.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::pipeline::ack::EventFinalizers;

/// Normalised severity. Ordering is meaningful: `Trace < Debug < … < Fatal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

impl Level {
    pub const ALL: [Level; 6] = [
        Level::Trace,
        Level::Debug,
        Level::Info,
        Level::Warn,
        Level::Error,
        Level::Fatal,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Level::Trace => "trace",
            Level::Debug => "debug",
            Level::Info => "info",
            Level::Warn => "warn",
            Level::Error => "error",
            Level::Fatal => "fatal",
        }
    }

    /// OpenTelemetry `SeverityNumber` (the first number of each range).
    pub fn otel_severity_number(self) -> u8 {
        match self {
            Level::Trace => 1,
            Level::Debug => 5,
            Level::Info => 9,
            Level::Warn => 13,
            Level::Error => 17,
            Level::Fatal => 21,
        }
    }

    /// Parse the many spellings found in the wild: `WARNING`, `Err`, `E`, `crit`,
    /// syslog numeric severities (`0`–`7`), bunyan/pino numeric levels (`10`–`60`).
    pub fn parse_lenient(raw: &str) -> Option<Level> {
        let s = raw
            .trim()
            .trim_matches(|c| c == '[' || c == ']' || c == ':');
        if s.is_empty() {
            return None;
        }
        if let Ok(n) = s.parse::<u16>() {
            return match n {
                // syslog: 0 emerg .. 7 debug
                0..=2 => Some(Level::Fatal),
                3 => Some(Level::Error),
                4 => Some(Level::Warn),
                5 | 6 => Some(Level::Info),
                7 => Some(Level::Debug),
                // pino / bunyan
                10 => Some(Level::Trace),
                20 => Some(Level::Debug),
                30 => Some(Level::Info),
                40 => Some(Level::Warn),
                50 => Some(Level::Error),
                60 => Some(Level::Fatal),
                _ => None,
            };
        }
        let lower = s.to_ascii_lowercase();
        Some(match lower.as_str() {
            "trace" | "trc" | "t" | "verbose" | "finest" | "finer" => Level::Trace,
            "debug" | "dbg" | "d" | "fine" | "config" => Level::Debug,
            "info" | "inf" | "i" | "information" | "informational" | "notice" | "log" => {
                Level::Info
            }
            "warn" | "warning" | "wrn" | "w" => Level::Warn,
            "error" | "err" | "e" | "severe" | "eror" => Level::Error,
            "fatal" | "critical" | "crit" | "f" | "c" | "panic" | "emerg" | "emergency"
            | "alert" => Level::Fatal,
            _ => return None,
        })
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Level {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Level::parse_lenient(s).ok_or_else(|| format!("unknown log level `{s}`"))
    }
}

/// A single log record moving through the pipeline.
///
/// `fields` holds structured attributes (parsed JSON keys, Kubernetes metadata,
/// reduction metadata under `logpipe.*`). `finalizers` carries the delivery
/// acknowledgement handles of every source record this event represents; they
/// are never serialised.
#[derive(Debug, Clone, Default)]
pub struct LogEvent {
    pub timestamp: DateTime<Utc>,
    pub message: String,
    pub level: Option<Level>,
    pub fields: Map<String, Value>,
    pub finalizers: EventFinalizers,
}

impl LogEvent {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            timestamp: Utc::now(),
            message: message.into(),
            ..Self::default()
        }
    }

    pub fn with_timestamp(mut self, ts: DateTime<Utc>) -> Self {
        self.timestamp = ts;
        self
    }

    pub fn with_level(mut self, level: Level) -> Self {
        self.level = Some(level);
        self
    }

    pub fn with_field(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.fields.insert(key.into(), value.into());
        self
    }

    /// Look up a field by dotted path (`k8s.pod_name`). A literal key containing
    /// dots wins over a nested lookup, matching how flattened attributes are stored.
    pub fn get_path(&self, path: &str) -> Option<&Value> {
        if let Some(v) = self.fields.get(path) {
            return Some(v);
        }
        let mut parts = path.split('.');
        let mut cur = self.fields.get(parts.next()?)?;
        for p in parts {
            cur = cur.as_object()?.get(p)?;
        }
        Some(cur)
    }

    /// String view of a well-known attribute or field, used by policies and labels.
    pub fn get_str(&self, path: &str) -> Option<std::borrow::Cow<'_, str>> {
        use std::borrow::Cow;
        match path {
            "message" => Some(Cow::Borrowed(self.message.as_str())),
            "level" => self.level.map(|l| Cow::Borrowed(l.as_str())),
            _ => self.get_path(path).map(|v| match v {
                Value::String(s) => Cow::Borrowed(s.as_str()),
                other => Cow::Owned(other.to_string()),
            }),
        }
    }

    /// Mutable access to the `logpipe` metadata object, created on demand.
    pub fn meta_mut(&mut self) -> &mut Map<String, Value> {
        let entry = self
            .fields
            .entry("logpipe")
            .or_insert_with(|| Value::Object(Map::new()));
        if !entry.is_object() {
            *entry = Value::Object(Map::new());
        }
        entry.as_object_mut().expect("just ensured object")
    }

    /// Add a flag (e.g. `new_template`) to `logpipe.flags`.
    pub fn add_flag(&mut self, flag: &str) {
        let meta = self.meta_mut();
        let flags = meta
            .entry("flags")
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Value::Array(arr) = flags
            && !arr.iter().any(|v| v == flag)
        {
            arr.push(Value::String(flag.to_owned()));
        }
    }

    pub fn has_flag(&self, flag: &str) -> bool {
        self.get_path("logpipe")
            .and_then(|m| m.get("flags"))
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|v| v == flag))
    }

    /// Cheap estimate of the JSON-encoded size in bytes, used for batching and
    /// volume accounting on the hot path (exact encoding is only done by sinks).
    pub fn estimated_size(&self) -> usize {
        // {"timestamp":"2026-01-01T00:00:00.000000000Z","level":"error","message":"…"}
        64 + self.message.len() + map_size(&self.fields)
    }

    /// Canonical JSON representation used by the stdout/file/S3 sinks.
    pub fn to_json(&self) -> Value {
        let mut obj = Map::with_capacity(self.fields.len() + 3);
        obj.insert(
            "timestamp".into(),
            Value::String(
                self.timestamp
                    .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
            ),
        );
        if let Some(level) = self.level {
            obj.insert("level".into(), Value::String(level.as_str().into()));
        }
        obj.insert("message".into(), Value::String(self.message.clone()));
        for (k, v) in &self.fields {
            obj.insert(k.clone(), v.clone());
        }
        Value::Object(obj)
    }

    /// Inverse of [`LogEvent::to_json`]; also accepts the scenario-catalog record
    /// shape `{ts, source, level, message, ...}`.
    pub fn from_json(value: Value) -> Option<LogEvent> {
        let Value::Object(mut obj) = value else {
            return None;
        };
        let message = match obj.remove("message").or_else(|| obj.remove("msg")) {
            Some(Value::String(s)) => s,
            Some(other) => other.to_string(),
            None => String::new(),
        };
        let timestamp = obj
            .remove("timestamp")
            .or_else(|| obj.remove("ts"))
            .and_then(|v| v.as_str().and_then(parse_timestamp))
            .unwrap_or_else(Utc::now);
        let level = obj
            .remove("level")
            .and_then(|v| v.as_str().and_then(Level::parse_lenient));
        Some(LogEvent {
            timestamp,
            message,
            level,
            fields: obj,
            finalizers: EventFinalizers::default(),
        })
    }
}

fn value_size(v: &Value) -> usize {
    match v {
        Value::Null | Value::Bool(_) => 5,
        Value::Number(_) => 8,
        Value::String(s) => s.len() + 2,
        Value::Array(a) => 2 + a.iter().map(|x| value_size(x) + 1).sum::<usize>(),
        Value::Object(m) => map_size(m),
    }
}

fn map_size(m: &Map<String, Value>) -> usize {
    2 + m
        .iter()
        .map(|(k, v)| k.len() + 4 + value_size(v))
        .sum::<usize>()
}

/// Parse RFC 3339 / ISO 8601 timestamps and unix epoch seconds/millis.
pub fn parse_timestamp(s: &str) -> Option<DateTime<Utc>> {
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&Utc));
    }
    if let Ok(t) = chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f") {
        return Some(t.and_utc());
    }
    if let Ok(t) = chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f") {
        return Some(t.and_utc());
    }
    if let Ok(f) = s.parse::<f64>() {
        // Heuristic: values above ~year 2286 in seconds are millis.
        let (secs, nanos) = if f > 1e11 {
            ((f / 1000.0).trunc(), ((f % 1000.0) * 1e6) as u32)
        } else {
            (f.trunc(), (f.fract() * 1e9) as u32)
        };
        return DateTime::from_timestamp(secs as i64, nanos);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lenient_level_parsing() {
        assert_eq!(Level::parse_lenient("WARNING"), Some(Level::Warn));
        assert_eq!(Level::parse_lenient("[ERROR]"), Some(Level::Error));
        assert_eq!(Level::parse_lenient("crit"), Some(Level::Fatal));
        assert_eq!(Level::parse_lenient("I"), Some(Level::Info));
        assert_eq!(Level::parse_lenient("3"), Some(Level::Error));
        assert_eq!(Level::parse_lenient("30"), Some(Level::Info));
        assert_eq!(Level::parse_lenient("bogus"), None);
        assert!(Level::Debug < Level::Warn);
    }

    #[test]
    fn dotted_paths_and_flags() {
        let mut ev = LogEvent::new("hello").with_field(
            "k8s",
            serde_json::json!({"pod_name": "api-1", "namespace": "shop"}),
        );
        assert_eq!(ev.get_str("k8s.pod_name").as_deref(), Some("api-1"));
        ev.add_flag("new_template");
        ev.add_flag("new_template");
        assert!(ev.has_flag("new_template"));
        assert_eq!(
            ev.get_path("logpipe.flags")
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn json_roundtrip_and_catalog_shape() {
        let raw = serde_json::json!({
            "ts": "2026-12-01T10:02:12Z", "source": "shop/api/app",
            "level": "WARN", "message": "gc pause 812ms"
        });
        let ev = LogEvent::from_json(raw).unwrap();
        assert_eq!(ev.level, Some(Level::Warn));
        assert_eq!(ev.get_str("source").as_deref(), Some("shop/api/app"));
        let back = LogEvent::from_json(ev.to_json()).unwrap();
        assert_eq!(back.timestamp, ev.timestamp);
        assert_eq!(back.message, ev.message);
    }

    #[test]
    fn timestamps() {
        assert!(parse_timestamp("2026-12-10T10:00:00.123456789Z").is_some());
        assert!(parse_timestamp("2026-12-10 10:00:00").is_some());
        let ms = parse_timestamp("1765360800000").unwrap();
        let s = parse_timestamp("1765360800").unwrap();
        assert_eq!(ms, s);
    }
}
