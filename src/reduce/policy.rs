//! Config-driven per-template reduction policy.
//!
//! Rules are evaluated top to bottom; the first rule whose `when` matches decides
//! the action. Two guarantees sit *above* the rules and cannot be configured
//! away by accident (see [`super::engine`]): the first occurrence of a template
//! is always kept, and events at or above `protect_min_level` (default `warn`)
//! never reach these rules: they are kept, or, when their template repeats
//! above the `error_spam` rate, counted in an error-spam summary.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::event::{Level, LogEvent};
use crate::util::SerdeRegex;

/// What to do with an event.
///
/// In config: `keep`, `drop`, `aggregate`, or `{ sample: { one_in: 100 } }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "ActionRepr")]
pub enum Action {
    /// Forward unchanged.
    Keep,
    /// Discard (counted in metrics).
    Drop,
    /// Forward 1 in `one_in` (deterministic, per template). Kept events carry
    /// `logpipe.sample_rate` so downstream can re-weight counts.
    Sample { one_in: u32 },
    /// Fold into a periodic summary record per template and window.
    Aggregate,
}

/// Wire format for [`Action`]: YAML-friendly (no `!tags` needed).
#[derive(Deserialize)]
#[serde(untagged)]
enum ActionRepr {
    Name(String),
    Sample { sample: SampleArgs },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SampleArgs {
    one_in: u32,
}

impl TryFrom<ActionRepr> for Action {
    type Error = String;
    fn try_from(r: ActionRepr) -> Result<Self, Self::Error> {
        match r {
            ActionRepr::Name(n) => match n.as_str() {
                "keep" => Ok(Action::Keep),
                "drop" => Ok(Action::Drop),
                "aggregate" => Ok(Action::Aggregate),
                "sample" => Err("`sample` needs a rate: `{ sample: { one_in: N } }`".into()),
                other => Err(format!(
                    "unknown action `{other}` (expected keep, drop, aggregate or sample)"
                )),
            },
            ActionRepr::Sample { sample } if sample.one_in == 0 => {
                Err("sample.one_in must be >= 1".into())
            }
            ActionRepr::Sample { sample } => Ok(Action::Sample {
                one_in: sample.one_in,
            }),
        }
    }
}

impl Action {
    pub fn name(&self) -> &'static str {
        match self {
            Action::Keep => "keep",
            Action::Drop => "drop",
            Action::Sample { .. } => "sample",
            Action::Aggregate => "aggregate",
        }
    }
}

/// Conditions are ANDed; an empty condition matches everything.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Condition {
    /// Event level is one of these (events without level never match).
    pub levels: Option<Vec<Level>>,
    /// Event level ≥ this.
    pub min_level: Option<Level>,
    /// Event level ≤ this (events without a level count as `info`).
    pub max_level: Option<Level>,
    /// Template string matches this regex.
    pub template: Option<SerdeRegex>,
    /// Raw message matches this regex.
    pub message: Option<SerdeRegex>,
    /// Field (dotted path) equals value, e.g. `k8s.namespace: kube-system`.
    pub fields: BTreeMap<String, String>,
    /// Template has occurred at least this many times in the current window
    /// (including this event). Expresses "high-frequency".
    pub min_window_count: Option<u64>,
}

/// Inputs to policy evaluation for one event.
#[derive(Debug, Clone, Copy)]
pub struct PolicyInput<'a> {
    pub event: &'a LogEvent,
    pub template: &'a str,
    pub window_count: u64,
}

impl Condition {
    pub fn matches(&self, input: &PolicyInput<'_>) -> bool {
        let level = input.event.level;
        if let Some(levels) = &self.levels
            && !level.is_some_and(|l| levels.contains(&l))
        {
            return false;
        }
        if let Some(min) = self.min_level
            && !level.is_some_and(|l| l >= min)
        {
            return false;
        }
        if let Some(max) = self.max_level
            && level.unwrap_or(Level::Info) > max
        {
            return false;
        }
        if let Some(min) = self.min_window_count
            && input.window_count < min
        {
            return false;
        }
        if let Some(re) = &self.template
            && !re.is_match(input.template)
        {
            return false;
        }
        if let Some(re) = &self.message
            && !re.is_match(&input.event.message)
        {
            return false;
        }
        self.fields.iter().all(|(k, v)| {
            input
                .event
                .get_str(k)
                .is_some_and(|actual| actual == v.as_str())
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    pub name: String,
    #[serde(default)]
    pub when: Condition,
    pub action: Action,
}

/// Ordered rule list plus a default action.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub rules: Vec<PolicyRule>,
    pub default_action: Action,
}

impl Default for Policy {
    /// Out of the box: fold debug/trace chatter into summaries, let the first
    /// two occurrences of an info template per window through and aggregate the
    /// rest; keep everything else. (warn+ and first-seen templates are protected
    /// by the engine before rules run.)
    fn default() -> Self {
        Self {
            rules: vec![
                PolicyRule {
                    name: "aggregate-debug".into(),
                    when: Condition {
                        max_level: Some(Level::Debug),
                        ..Condition::default()
                    },
                    action: Action::Aggregate,
                },
                PolicyRule {
                    name: "aggregate-chatty-info".into(),
                    when: Condition {
                        max_level: Some(Level::Info),
                        min_window_count: Some(3),
                        ..Condition::default()
                    },
                    action: Action::Aggregate,
                },
            ],
            default_action: Action::Keep,
        }
    }
}

impl Policy {
    /// Returns the decided action and the name of the rule that decided it.
    pub fn decide<'p>(&'p self, input: &PolicyInput<'_>) -> (Action, &'p str) {
        self.rules
            .iter()
            .find(|r| r.when.matches(input))
            .map_or((self.default_action, "default"), |r| {
                (r.action, r.name.as_str())
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input<'a>(ev: &'a LogEvent, template: &'a str, n: u64) -> PolicyInput<'a> {
        PolicyInput {
            event: ev,
            template,
            window_count: n,
        }
    }

    #[test]
    fn default_policy_aggregates_only_frequent_low_severity() {
        let p = Policy::default();
        let info = LogEvent::new("x").with_level(Level::Info);
        let err = LogEvent::new("x").with_level(Level::Error);
        assert_eq!(p.decide(&input(&info, "x", 2)).0, Action::Keep);
        assert_eq!(p.decide(&input(&info, "x", 3)).0, Action::Aggregate);
        let dbg = LogEvent::new("x").with_level(Level::Debug);
        assert_eq!(p.decide(&input(&dbg, "x", 1)).0, Action::Aggregate);
        assert_eq!(p.decide(&input(&err, "x", 600)).0, Action::Keep);
        let nolevel = LogEvent::new("x");
        assert_eq!(p.decide(&input(&nolevel, "x", 10)).0, Action::Aggregate);
    }

    #[test]
    fn rules_are_config_driven_and_first_match_wins() {
        let yaml = r#"
rules:
  - name: drop-probes
    when: { template: "kube-probe", max_level: info }
    action: drop
  - name: sample-debug
    when: { levels: [debug, trace] }
    action: { sample: { one_in: 100 } }
  - name: ns
    when: { fields: { k8s.namespace: kube-system } }
    action: aggregate
default_action: keep
"#;
        let p: Policy = serde_norway::from_str(yaml).unwrap();
        let probe = LogEvent::new("GET /healthz").with_level(Level::Info);
        assert_eq!(
            p.decide(&input(&probe, "GET /healthz <*> kube-probe/<NUM>", 1)),
            (Action::Drop, "drop-probes")
        );
        let dbg = LogEvent::new("cache hit").with_level(Level::Debug);
        assert_eq!(
            p.decide(&input(&dbg, "cache hit", 1)).0,
            Action::Sample { one_in: 100 }
        );
        let sys = LogEvent::new("x")
            .with_level(Level::Info)
            .with_field("k8s", serde_json::json!({"namespace": "kube-system"}));
        assert_eq!(p.decide(&input(&sys, "x", 1)).1, "ns");
        let other = LogEvent::new("y").with_level(Level::Info);
        assert_eq!(p.decide(&input(&other, "y", 1)), (Action::Keep, "default"));
    }

    #[test]
    fn invalid_actions_are_rejected_at_load() {
        assert!(serde_norway::from_str::<Action>("explode").is_err());
        assert!(serde_norway::from_str::<Action>("sample").is_err());
        assert!(serde_norway::from_str::<Action>("{ sample: { one_in: 0 } }").is_err());
        let a: Action =
            toml::from_str::<toml::Table>("a = { sample = { one_in = 5 } }").unwrap()["a"]
                .clone()
                .try_into()
                .unwrap();
        assert_eq!(a, Action::Sample { one_in: 5 });
    }
}
