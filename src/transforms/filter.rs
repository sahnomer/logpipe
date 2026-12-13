//! Field filtering: drop events by level/field matches and remove/add fields.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

use super::Transform;
use crate::event::{Level, LogEvent};
use crate::util::SerdeRegex;

/// Matches a field (dotted path, or `message` / `level`) by equality or regex.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldMatch {
    pub field: String,
    #[serde(default)]
    pub equals: Option<String>,
    #[serde(default)]
    pub matches: Option<SerdeRegex>,
}

impl FieldMatch {
    pub fn is_match(&self, ev: &LogEvent) -> bool {
        let Some(v) = ev.get_str(&self.field) else {
            return false;
        };
        self.equals.as_deref().is_none_or(|e| v == e)
            && self.matches.as_ref().is_none_or(|re| re.is_match(&v))
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FilterConfig {
    /// Drop events below this level (events without a level pass).
    pub min_level: Option<Level>,
    /// Drop events matching any of these.
    pub exclude: Vec<FieldMatch>,
    /// If non-empty, keep only events matching at least one of these.
    pub include: Vec<FieldMatch>,
}

pub struct Filter(pub FilterConfig);

impl Transform for Filter {
    fn name(&self) -> &'static str {
        "filter"
    }

    fn apply(&mut self, ev: &mut LogEvent) -> bool {
        if let (Some(min), Some(l)) = (self.0.min_level, ev.level)
            && l < min
        {
            return false;
        }
        if self.0.exclude.iter().any(|m| m.is_match(ev)) {
            return false;
        }
        self.0.include.is_empty() || self.0.include.iter().any(|m| m.is_match(ev))
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FieldsConfig {
    /// Top-level fields to remove.
    pub remove: Vec<String>,
    /// Static fields to add (e.g. `cluster: prod-eks-1`).
    pub add: BTreeMap<String, String>,
}

pub struct Fields(pub FieldsConfig);

impl Transform for Fields {
    fn name(&self) -> &'static str {
        "fields"
    }

    fn apply(&mut self, ev: &mut LogEvent) -> bool {
        for f in &self.0.remove {
            ev.fields.remove(f);
        }
        for (k, v) in &self.0.add {
            ev.fields
                .entry(k.clone())
                .or_insert_with(|| Value::String(v.clone()));
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_by_level_and_fields() {
        let cfg: FilterConfig = serde_norway::from_str(
            "min_level: info\nexclude:\n  - { field: message, matches: '^GET /metrics' }\n  - { field: k8s.namespace, equals: kube-system }\n",
        )
        .unwrap();
        let mut f = Filter(cfg);
        assert!(!f.apply(&mut LogEvent::new("x").with_level(Level::Debug)));
        assert!(f.apply(&mut LogEvent::new("x").with_level(Level::Info)));
        assert!(f.apply(&mut LogEvent::new("no level")));
        assert!(!f.apply(&mut LogEvent::new("GET /metrics 200")));
        let mut sys =
            LogEvent::new("x").with_field("k8s", serde_json::json!({"namespace": "kube-system"}));
        assert!(!f.apply(&mut sys));
    }

    #[test]
    fn include_list_and_field_edits() {
        let mut f = Filter(FilterConfig {
            include: vec![FieldMatch {
                field: "level".into(),
                equals: Some("error".into()),
                matches: None,
            }],
            ..FilterConfig::default()
        });
        assert!(f.apply(&mut LogEvent::new("x").with_level(Level::Error)));
        assert!(!f.apply(&mut LogEvent::new("x").with_level(Level::Info)));

        let mut e = Fields(FieldsConfig {
            remove: vec!["password".into()],
            add: BTreeMap::from([("cluster".into(), "prod".into())]),
        });
        let mut ev = LogEvent::new("x").with_field("password", "hunter2");
        e.apply(&mut ev);
        assert!(!ev.fields.contains_key("password"));
        assert_eq!(ev.fields["cluster"], "prod");
    }
}
