//! Synchronous, per-event transforms (parsing, normalisation, filtering, redaction).
//!
//! Adding a transform = implement [`Transform`] and add a variant to
//! [`TransformConfig`]; the pipeline treats them uniformly.

pub mod filter;
pub mod level;
pub mod parse;
pub mod redact;

use serde::Deserialize;

use crate::event::LogEvent;

/// A CPU-only event transformation. Returning `false` drops the event.
pub trait Transform: Send {
    fn name(&self) -> &'static str;
    fn apply(&mut self, ev: &mut LogEvent) -> bool;
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TransformConfig {
    ParseJson(parse::ParseJsonConfig),
    ParseLogfmt(parse::ParseLogfmtConfig),
    ParseRegex(parse::ParseRegexConfig),
    NormalizeLevel(level::NormalizeLevelConfig),
    Filter(filter::FilterConfig),
    Fields(filter::FieldsConfig),
    Redact(redact::RedactConfig),
}

impl TransformConfig {
    pub fn build(&self) -> anyhow::Result<Box<dyn Transform>> {
        Ok(match self.clone() {
            TransformConfig::ParseJson(c) => Box::new(parse::ParseJson(c)),
            TransformConfig::ParseLogfmt(c) => Box::new(parse::ParseLogfmt(c)),
            TransformConfig::ParseRegex(c) => Box::new(parse::ParseRegex(c)),
            TransformConfig::NormalizeLevel(c) => Box::new(level::NormalizeLevel(c)),
            TransformConfig::Filter(c) => Box::new(filter::Filter(c)),
            TransformConfig::Fields(c) => Box::new(filter::Fields(c)),
            TransformConfig::Redact(c) => Box::new(redact::Redact::new(c)?),
        })
    }
}

/// An ordered chain of transforms.
#[derive(Default)]
pub struct Chain(Vec<Box<dyn Transform>>);

impl Chain {
    pub fn build(cfgs: &[TransformConfig]) -> anyhow::Result<Self> {
        cfgs.iter()
            .map(TransformConfig::build)
            .collect::<anyhow::Result<Vec<_>>>()
            .map(Chain)
    }

    /// Apply all transforms; `false` if any dropped the event.
    pub fn apply(&mut self, ev: &mut LogEvent) -> bool {
        self.0.iter_mut().all(|t| t.apply(ev))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Level;

    #[test]
    fn chain_from_yaml() {
        let cfgs: Vec<TransformConfig> = serde_norway::from_str(
            r#"
- type: parse_json
- type: normalize_level
  default: info
- type: redact
- type: filter
  min_level: info
"#,
        )
        .unwrap();
        let mut chain = Chain::build(&cfgs).unwrap();
        assert_eq!(chain.len(), 4);
        let mut ev = LogEvent::new(r#"{"msg":"login by bob@example.com","severity":"warning"}"#);
        assert!(chain.apply(&mut ev));
        assert_eq!(ev.message, "login by [EMAIL]");
        assert_eq!(ev.level, Some(Level::Warn));
        let mut dbg = LogEvent::new(r#"{"msg":"x","level":"debug"}"#);
        assert!(!chain.apply(&mut dbg));
    }
}
