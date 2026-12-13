//! Level normalisation: one canonical `level` regardless of how the app spelled it.

use serde::Deserialize;
use serde_json::Value;

use super::Transform;
use crate::event::{Level, LogEvent};

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NormalizeLevelConfig {
    /// Fields to look in (first hit wins); removed once promoted.
    pub fields: Vec<String>,
    /// Infer from the message prefix: `ERROR ...`, `[warn] ...`, `level=debug`,
    /// klog `E1210 10:00:00.000 ...`.
    pub infer_from_message: bool,
    /// Level for events where nothing was found.
    pub default: Option<Level>,
}

impl Default for NormalizeLevelConfig {
    fn default() -> Self {
        Self {
            fields: [
                "level",
                "severity",
                "lvl",
                "loglevel",
                "levelname",
                "log.level",
            ]
            .map(String::from)
            .to_vec(),
            infer_from_message: true,
            default: None,
        }
    }
}

pub struct NormalizeLevel(pub NormalizeLevelConfig);

/// Best-effort level detection from the start of a message.
pub fn infer_level(message: &str) -> Option<Level> {
    let head = message.get(..message.len().min(64)).unwrap_or(message);
    // klog: E1210 10:00:00.000000 ...
    let b = head.as_bytes();
    if b.len() > 5
        && matches!(b[0], b'I' | b'W' | b'E' | b'F')
        && b[1..5].iter().all(u8::is_ascii_digit)
        && b[5] == b' '
    {
        return Level::parse_lenient(&head[..1]);
    }
    for tok in head.split_whitespace().take(4) {
        let tok = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '=');
        if let Some(v) = tok
            .strip_prefix("level=")
            .or_else(|| tok.strip_prefix("lvl="))
            .or_else(|| tok.strip_prefix("severity="))
        {
            return Level::parse_lenient(v);
        }
        // only accept spelled-out names here: single letters are too ambiguous
        if tok.len() >= 4
            && tok.chars().all(|c| c.is_ascii_alphabetic())
            && let Some(l) = Level::parse_lenient(tok)
            && tok.chars().all(|c| c.is_ascii_uppercase())
        {
            return Some(l);
        }
    }
    None
}

impl Transform for NormalizeLevel {
    fn name(&self) -> &'static str {
        "normalize_level"
    }

    fn apply(&mut self, ev: &mut LogEvent) -> bool {
        if ev.level.is_none() {
            for f in &self.0.fields {
                let parsed = match ev.fields.get(f) {
                    Some(Value::String(s)) => Level::parse_lenient(s),
                    Some(Value::Number(n)) => Level::parse_lenient(&n.to_string()),
                    _ => None,
                };
                if let Some(l) = parsed {
                    ev.level = Some(l);
                    ev.fields.remove(f);
                    break;
                }
            }
        }
        if ev.level.is_none() && self.0.infer_from_message {
            ev.level = infer_level(&ev.message);
        }
        if ev.level.is_none() {
            ev.level = self.0.default;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infers_from_common_prefixes() {
        assert_eq!(infer_level("ERROR failed to connect"), Some(Level::Error));
        assert_eq!(infer_level("[WARN] disk 91% full"), Some(Level::Warn));
        assert_eq!(
            infer_level("2026-12-10 10:00:00 INFO started"),
            Some(Level::Info)
        );
        assert_eq!(infer_level("ts=1 level=debug msg=x"), Some(Level::Debug));
        assert_eq!(
            infer_level("E1210 10:00:00.123456 1 reflector.go:1] boom"),
            Some(Level::Error)
        );
        assert_eq!(
            infer_level("Information about the user"),
            None,
            "not upper-case"
        );
        assert_eq!(infer_level("the error was handled"), None);
    }

    #[test]
    fn promotes_field_then_default() {
        let mut t = NormalizeLevel(NormalizeLevelConfig {
            default: Some(Level::Info),
            ..NormalizeLevelConfig::default()
        });
        let mut ev = LogEvent::new("x").with_field("severity", "CRITICAL");
        t.apply(&mut ev);
        assert_eq!(ev.level, Some(Level::Fatal));
        assert!(!ev.fields.contains_key("severity"));
        let mut ev = LogEvent::new("plain");
        t.apply(&mut ev);
        assert_eq!(ev.level, Some(Level::Info));
    }
}
