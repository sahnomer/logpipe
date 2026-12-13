//! Structured parsers: JSON, logfmt and regex (named captures).
//!
//! All parsers read a source field (default `message`), merge the extracted
//! keys into `fields`, and *promote* well-known keys: the message
//! (`msg`/`message`/`log`), level (`level`/`severity`/`lvl`) and timestamp
//! (`time`/`timestamp`/`ts`/`@timestamp`).

use serde::Deserialize;
use serde_json::{Map, Value};

use super::Transform;
use crate::event::{Level, LogEvent, parse_timestamp};
use crate::util::SerdeRegex;

const MESSAGE_KEYS: &[&str] = &["message", "msg", "log", "MESSAGE"];
const LEVEL_KEYS: &[&str] = &[
    "level",
    "severity",
    "lvl",
    "log.level",
    "levelname",
    "loglevel",
];
const TIME_KEYS: &[&str] = &["timestamp", "time", "ts", "@timestamp", "datetime"];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnError {
    /// Leave the event untouched.
    #[default]
    Keep,
    /// Drop events that fail to parse.
    Drop,
}

fn default_field() -> String {
    "message".into()
}

fn read_source(ev: &LogEvent, field: &str) -> Option<String> {
    if field == "message" {
        Some(ev.message.clone())
    } else {
        ev.get_str(field).map(|s| s.into_owned())
    }
}

/// Merge parsed keys into the event, promoting message / level / timestamp.
fn merge(ev: &mut LogEvent, mut obj: Map<String, Value>, target: Option<&str>) {
    for k in MESSAGE_KEYS {
        if let Some(v) = obj.remove(*k) {
            ev.message = match v {
                Value::String(s) => s,
                other => other.to_string(),
            };
            break;
        }
    }
    for k in LEVEL_KEYS {
        if let Some(l) = obj
            .get(*k)
            .and_then(Value::as_str)
            .and_then(Level::parse_lenient)
        {
            ev.level = Some(l);
            obj.remove(*k);
            break;
        }
        if let Some(l) = obj
            .get(*k)
            .and_then(Value::as_u64)
            .and_then(|n| Level::parse_lenient(&n.to_string()))
        {
            ev.level = Some(l);
            obj.remove(*k);
            break;
        }
    }
    for k in TIME_KEYS {
        let parsed = match obj.get(*k) {
            Some(Value::String(s)) => parse_timestamp(s),
            Some(Value::Number(n)) => parse_timestamp(&n.to_string()),
            _ => None,
        };
        if let Some(ts) = parsed {
            ev.timestamp = ts;
            obj.remove(*k);
            break;
        }
    }
    match target {
        Some(t) => {
            ev.fields.insert(t.to_owned(), Value::Object(obj));
        }
        None => ev.fields.extend(obj),
    }
}

// --- JSON -------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParseJsonConfig {
    #[serde(default = "default_field")]
    pub field: String,
    /// Nest parsed keys under this field instead of merging at the root.
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub on_error: OnError,
}

pub struct ParseJson(pub ParseJsonConfig);

impl Transform for ParseJson {
    fn name(&self) -> &'static str {
        "parse_json"
    }

    fn apply(&mut self, ev: &mut LogEvent) -> bool {
        let Some(src) = read_source(ev, &self.0.field) else {
            return self.0.on_error == OnError::Keep;
        };
        let trimmed = src.trim_start();
        if !trimmed.starts_with('{') {
            return self.0.on_error == OnError::Keep;
        }
        match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Object(obj)) => {
                merge(ev, obj, self.0.target.as_deref());
                true
            }
            _ => self.0.on_error == OnError::Keep,
        }
    }
}

// --- logfmt -----------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParseLogfmtConfig {
    #[serde(default = "default_field")]
    pub field: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub on_error: OnError,
}

pub struct ParseLogfmt(pub ParseLogfmtConfig);

/// Parse `key=value key2="quoted \"value\"" flag` into a map. Returns `None`
/// if the line contains no `key=value` pair at all.
pub fn parse_logfmt(line: &str) -> Option<Map<String, Value>> {
    let mut out = Map::new();
    let b = line.as_bytes();
    let mut i = 0;
    let mut pairs = 0;
    while i < b.len() {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let ks = i;
        while i < b.len() && b[i] != b'=' && !b[i].is_ascii_whitespace() {
            i += 1;
        }
        let key = &line[ks..i];
        if key.is_empty() {
            i += 1;
            continue;
        }
        if i < b.len() && b[i] == b'=' {
            i += 1;
            let value = if i < b.len() && b[i] == b'"' {
                i += 1;
                let mut v = String::new();
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' && i + 1 < b.len() {
                        i += 1;
                    }
                    // push the full UTF-8 char
                    let ch = line[i..].chars().next().expect("in bounds");
                    v.push(ch);
                    i += ch.len_utf8();
                }
                i += 1; // closing quote
                v
            } else {
                let vs = i;
                while i < b.len() && !b[i].is_ascii_whitespace() {
                    i += 1;
                }
                line[vs..i].to_owned()
            };
            pairs += 1;
            out.insert(key.to_owned(), Value::String(value));
        } else {
            out.insert(key.to_owned(), Value::Bool(true));
        }
    }
    (pairs > 0).then_some(out)
}

impl Transform for ParseLogfmt {
    fn name(&self) -> &'static str {
        "parse_logfmt"
    }

    fn apply(&mut self, ev: &mut LogEvent) -> bool {
        match read_source(ev, &self.0.field)
            .as_deref()
            .and_then(parse_logfmt)
        {
            Some(obj) => {
                merge(ev, obj, self.0.target.as_deref());
                true
            }
            None => self.0.on_error == OnError::Keep,
        }
    }
}

// --- regex ------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParseRegexConfig {
    #[serde(default = "default_field")]
    pub field: String,
    /// Pattern with named groups; `message`, `level`, `timestamp` are promoted.
    pub pattern: SerdeRegex,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub on_error: OnError,
}

pub struct ParseRegex(pub ParseRegexConfig);

impl Transform for ParseRegex {
    fn name(&self) -> &'static str {
        "parse_regex"
    }

    fn apply(&mut self, ev: &mut LogEvent) -> bool {
        let Some(src) = read_source(ev, &self.0.field) else {
            return self.0.on_error == OnError::Keep;
        };
        let re = &self.0.pattern;
        let Some(caps) = re.captures(&src) else {
            return self.0.on_error == OnError::Keep;
        };
        let mut obj = Map::new();
        for name in re.capture_names().flatten() {
            if let Some(m) = caps.name(name) {
                obj.insert(name.to_owned(), Value::String(m.as_str().to_owned()));
            }
        }
        merge(ev, obj, self.0.target.as_deref());
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_promotes_well_known_keys() {
        let mut t = ParseJson(ParseJsonConfig {
            field: "message".into(),
            target: None,
            on_error: OnError::Keep,
        });
        let mut ev = LogEvent::new(
            r#"{"msg":"order placed","level":"WARNING","ts":"2026-12-10T10:00:00Z","order_id":42}"#,
        );
        assert!(t.apply(&mut ev));
        assert_eq!(ev.message, "order placed");
        assert_eq!(ev.level, Some(Level::Warn));
        assert_eq!(ev.timestamp.to_rfc3339(), "2026-12-10T10:00:00+00:00");
        assert_eq!(ev.fields["order_id"], 42);

        let mut bad = LogEvent::new("not json");
        assert!(t.apply(&mut bad));
        t.0.on_error = OnError::Drop;
        assert!(!t.apply(&mut bad));
    }

    #[test]
    fn json_with_numeric_pino_level_and_target() {
        let mut t = ParseJson(ParseJsonConfig {
            field: "message".into(),
            target: Some("app".into()),
            on_error: OnError::Keep,
        });
        let mut ev = LogEvent::new(r#"{"level":50,"time":1765360800000,"msg":"boom","pid":7}"#);
        t.apply(&mut ev);
        assert_eq!(ev.level, Some(Level::Error));
        assert_eq!(ev.fields["app"]["pid"], 7);
        assert_eq!(ev.timestamp.timestamp(), 1_765_360_800);
    }

    #[test]
    fn logfmt_parsing() {
        let m =
            parse_logfmt(r#"level=info msg="user logged in" user=alice dur=12ms cached"#).unwrap();
        assert_eq!(m["msg"], "user logged in");
        assert_eq!(m["user"], "alice");
        assert_eq!(m["cached"], true);
        let esc = parse_logfmt(r#"msg="say \"hi\" ünïcode" k=v"#).unwrap();
        assert_eq!(esc["msg"], "say \"hi\" ünïcode");
        assert!(parse_logfmt("just some words").is_none());

        let mut t = ParseLogfmt(ParseLogfmtConfig {
            field: "message".into(),
            target: None,
            on_error: OnError::Keep,
        });
        let mut ev =
            LogEvent::new(r#"time=2026-12-10T10:00:00Z level=error msg="db down" db=orders"#);
        t.apply(&mut ev);
        assert_eq!(ev.message, "db down");
        assert_eq!(ev.level, Some(Level::Error));
        assert_eq!(ev.fields["db"], "orders");
    }

    #[test]
    fn regex_named_groups() {
        let mut t = ParseRegex(ParseRegexConfig {
            field: "message".into(),
            pattern: SerdeRegex::new(
                r#"^(?P<client>\S+) \S+ \S+ \[[^\]]+\] "(?P<method>\S+) (?P<path>\S+) [^"]*" (?P<status>\d{3})"#,
            )
            .unwrap(),
            target: Some("http".into()),
            on_error: OnError::Keep,
        });
        let mut ev = LogEvent::new(
            r#"10.0.0.1 - - [01/Dec/2026:10:00:01 +0000] "GET /healthz HTTP/1.1" 200 2 "-" "kube-probe/1.29""#,
        );
        assert!(t.apply(&mut ev));
        assert_eq!(ev.fields["http"]["path"], "/healthz");
        assert_eq!(ev.fields["http"]["status"], "200");
    }
}
