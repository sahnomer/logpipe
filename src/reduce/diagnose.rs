//! Culprit naming: turn template statistics into a root-cause hypothesis.
//!
//! "One symptom, many root causes": a log-volume explosion looks the same on the
//! bill whether DEBUG was left on, a DNS server logs every query, a dependency
//! is failing and every retry logs, a kubelet loops on one error, probes
//! dominate access logs, or every request logs a stack trace. The reduction
//! engine already knows *which templates* carry the volume; the rules here
//! (config-driven, defaults embedded from `default_diagnosis.yaml`) map that
//! evidence to
//!
//! * a stable `category` slug (the root-cause family, used for scoring),
//! * a specific `cause` slug inside that family (`dns-query-logging`,
//!   `kubelet-orphaned-pod-volumes`, …),
//! * evidence (shares, sources, rate, anomalies, what the match means), and
//! * a specific fix plus general remediation.
//!
//! Every template is attributed to the **first** rule that matches it, so rules
//! are ordered from most to least specific (a probe access line is
//! `healthcheck-noise`, not generic `access-logging`). Categories then compete
//! on the share of input bytes their templates explain.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::engine::{AnomalyKind, AnomalyRecord, TemplateReport};
use crate::event::Level;
use crate::util::SerdeRegex;

const DEFAULT_RULES: &str = include_str!("default_diagnosis.yaml");

/// A refinement inside a rule: when `when` matches the culprit's text
/// (template, dominant instance, example and sampled variable values), the
/// first hint with a `cause`/`fix` overrides the rule's; every matching hint's
/// `note` is added to the remediation.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hint {
    pub when: SerdeRegex,
    #[serde(default)]
    pub cause: Option<String>,
    #[serde(default)]
    pub fix: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosisRule {
    /// Stable root-cause family slug, e.g. `retry-storm`.
    pub category: String,
    /// Specific cause slug within the family (defaults to `category`).
    #[serde(default)]
    pub cause: Option<String>,
    pub description: String,
    /// Template (or its dominant instance or example) must match.
    #[serde(default)]
    pub template: Option<SerdeRegex>,
    /// Sources matching this regex must emit at least half of the template's
    /// events (`source` field, else `service`/`host`/`file`).
    #[serde(default)]
    pub source: Option<SerdeRegex>,
    /// Template's dominant level must be one of these (empty = any).
    #[serde(default)]
    pub levels: Vec<Level>,
    /// Template must carry stack traces.
    #[serde(default)]
    pub requires_stacktrace: bool,
    /// Templates attributed to the category must hold at least this share of
    /// input bytes.
    #[serde(default = "default_min_share")]
    pub min_share: f64,
    /// What a match means, reported as evidence (`one log line per DNS query`).
    #[serde(default)]
    pub signal: Option<String>,
    /// The specific fix. `{source}` expands to the culprit's top source.
    #[serde(default)]
    pub fix: Option<String>,
    #[serde(default)]
    pub hints: Vec<Hint>,
    #[serde(default)]
    pub remediation: Vec<String>,
}

fn default_min_share() -> f64 {
    0.3
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosisRules {
    pub rules: Vec<DiagnosisRule>,
}

impl Default for DiagnosisRules {
    fn default() -> Self {
        serde_norway::from_str(DEFAULT_RULES).expect("embedded default_diagnosis.yaml is valid")
    }
}

/// One candidate explanation.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub category: String,
    /// Specific cause within the category.
    pub cause: String,
    pub description: String,
    /// Share of input bytes explained by templates attributed to the category.
    pub byte_share: f64,
    /// The single largest attributed template — the culprit to fix.
    pub culprit_template: String,
    pub culprit_template_id: u64,
    pub culprit_example: String,
    pub matching_templates: usize,
    /// Facts behind the hypothesis, most important first.
    pub evidence: Vec<String>,
    /// The specific fix for this cause.
    pub fix: String,
    pub remediation: Vec<String>,
}

impl DiagnosisRule {
    fn matches(&self, t: &TemplateReport) -> bool {
        if self.requires_stacktrace && !t.has_stacktrace {
            return false;
        }
        if !self.levels.is_empty() && !t.dominant_level.is_some_and(|l| self.levels.contains(&l)) {
            return false;
        }
        if let Some(re) = &self.source {
            let share: f64 = t
                .sources
                .iter()
                .filter(|(s, _)| re.is_match(s))
                .map(|(_, sh)| sh)
                .sum();
            if share < 0.5 {
                return false;
            }
        }
        match &self.template {
            Some(re) => {
                re.is_match(&t.template)
                    || re.is_match(&t.dominant_instance)
                    || re.is_match(&t.example)
            }
            None => true,
        }
    }
}

/// Text hints are matched against: template, dominant instance, example and
/// the most frequent sampled variable values.
fn hint_text(t: &TemplateReport) -> String {
    let mut s = format!("{}\n{}\n{}", t.template, t.dominant_instance, t.example);
    for slot in &t.slots {
        for (v, _) in &slot.top_values {
            s.push('\n');
            s.push_str(v);
        }
    }
    s
}

fn shorten(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        format!("{}…", s.chars().take(max - 1).collect::<String>())
    }
}

fn expand(text: &str, t: &TemplateReport) -> String {
    let source = t.sources.first().map_or("the source", |(s, _)| s.as_str());
    text.replace("{source}", source)
}

/// Generic evidence about the culprit template.
fn culprit_evidence(
    t: &TemplateReport,
    share: f64,
    templates: usize,
    anomalies: &[AnomalyRecord],
) -> Vec<String> {
    let mut ev = vec![format!(
        "{:.1}% of input bytes in {templates} template(s); the culprit has {} events ({:.1}% of bytes){}",
        share * 100.0,
        t.counters.events_in,
        t.byte_share * 100.0,
        t.dominant_level
            .map_or(String::new(), |l| format!(" at level {l}"))
    )];
    ev.push(format!("culprit: {}", shorten(&t.dominant_instance, 180)));
    if !t.sources.is_empty() {
        let top: Vec<String> = t
            .sources
            .iter()
            .take(3)
            .map(|(s, sh)| format!("{s} {:.0}%", sh * 100.0))
            .collect();
        let more = if t.source_count >= 16 { "+" } else { "" };
        ev.push(format!(
            "from {}{more} source(s): {}",
            t.source_count,
            top.join(", ")
        ));
    }
    let secs = (t.last_seen - t.first_seen).num_seconds();
    if secs >= 60 && t.counters.events_in > 1 {
        let per_min = t.counters.events_in as f64 * 60.0 / secs as f64;
        let mut line = format!(
            "{per_min:.0}/min from {} to {}",
            t.first_seen.format("%H:%M:%S"),
            t.last_seen.format("%H:%M:%S")
        );
        if t.source_count > 1 && t.source_count < 16 {
            line.push_str(&format!(
                " (≈{:.1}/min per source)",
                per_min / t.source_count as f64
            ));
        }
        ev.push(line);
    }
    for a in anomalies.iter().filter(|a| a.template_id == t.id) {
        match a.kind {
            AnomalyKind::RateSpike => ev.push(format!(
                "rate spike at {}: {} in one window vs baseline {:.1}",
                a.at.format("%H:%M:%S"),
                a.window_count,
                a.baseline
            )),
            AnomalyKind::NewTemplate => ev.push(format!(
                "new template after warm-up: first seen at {} (behaviour changed then)",
                a.at.format("%H:%M:%S")
            )),
        }
    }
    ev
}

impl DiagnosisRules {
    pub fn from_yaml(s: &str) -> Result<Self, serde_norway::Error> {
        serde_norway::from_str(s)
    }

    /// [`DiagnosisRules::diagnose_with`] without anomaly evidence.
    pub fn diagnose(&self, templates: &[TemplateReport]) -> Vec<Finding> {
        self.diagnose_with(templates, &[])
    }

    /// Attribute every template to its first matching rule, sum shares per
    /// category, and return findings sorted by explained byte share (highest
    /// first). Falls back to a generic `noisy-template` finding when one
    /// template alone dominates but no rule explains it.
    pub fn diagnose_with(
        &self,
        templates: &[TemplateReport],
        anomalies: &[AnomalyRecord],
    ) -> Vec<Finding> {
        // category -> (rule index -> attributed templates)
        let mut by_category: BTreeMap<&str, BTreeMap<usize, Vec<&TemplateReport>>> =
            BTreeMap::new();
        for t in templates {
            if let Some((i, rule)) = self.rules.iter().enumerate().find(|(_, r)| r.matches(t)) {
                by_category
                    .entry(rule.category.as_str())
                    .or_default()
                    .entry(i)
                    .or_default()
                    .push(t);
            }
        }
        let mut findings: Vec<Finding> = by_category
            .into_values()
            .filter_map(|per_rule| self.finding(&per_rule, anomalies))
            .collect();
        findings.sort_by(|a, b| b.byte_share.total_cmp(&a.byte_share));
        if findings.is_empty()
            && let Some(top) = templates.first().filter(|t| t.byte_share >= 0.3)
        {
            findings.push(Finding {
                category: "noisy-template".into(),
                cause: "noisy-template".into(),
                description: "A single log template dominates volume".into(),
                byte_share: top.byte_share,
                culprit_template: top.template.clone(),
                culprit_template_id: top.id,
                culprit_example: top.example.clone(),
                matching_templates: 1,
                evidence: culprit_evidence(top, top.byte_share, 1, anomalies),
                fix: "Lower the level of this log line or add a reduction policy for it".into(),
                remediation: Vec::new(),
            });
        }
        findings
    }

    fn finding(
        &self,
        per_rule: &BTreeMap<usize, Vec<&TemplateReport>>,
        anomalies: &[AnomalyRecord],
    ) -> Option<Finding> {
        let rule_share = |ts: &Vec<&TemplateReport>| ts.iter().map(|t| t.byte_share).sum::<f64>();
        let share: f64 = per_rule.values().map(rule_share).sum();
        // the rule explaining most of the category speaks for it
        let (&ri, attributed) = per_rule
            .iter()
            .max_by(|a, b| rule_share(a.1).total_cmp(&rule_share(b.1)))?;
        let rule = &self.rules[ri];
        if share < rule.min_share {
            return None;
        }
        let top = per_rule
            .values()
            .flatten()
            .max_by_key(|t| (t.counters.bytes_in, std::cmp::Reverse(t.id)))?;
        let culprit = attributed
            .iter()
            .max_by_key(|t| (t.counters.bytes_in, std::cmp::Reverse(t.id)))
            .copied()
            .unwrap_or(top);
        let matching: usize = per_rule.values().map(Vec::len).sum();

        let text = hint_text(culprit);
        let matched: Vec<&Hint> = rule
            .hints
            .iter()
            .filter(|h| h.when.is_match(&text))
            .collect();
        let decisive = matched
            .iter()
            .find(|h| h.cause.is_some() || h.fix.is_some());
        let cause = decisive
            .and_then(|h| h.cause.clone())
            .or_else(|| rule.cause.clone())
            .unwrap_or_else(|| rule.category.clone());
        let fix = decisive
            .and_then(|h| h.fix.as_deref())
            .or(rule.fix.as_deref())
            .or(rule.remediation.first().map(String::as_str))
            .map(|f| expand(f, culprit))
            .unwrap_or_default();

        let mut evidence = culprit_evidence(culprit, share, matching, anomalies);
        if let Some(signal) = &rule.signal {
            evidence.insert(2, format!("matched: {}", expand(signal, culprit)));
        }
        let mut remediation: Vec<String> = matched
            .iter()
            .filter_map(|h| h.note.as_deref())
            .map(|n| expand(n, culprit))
            .collect();
        remediation.extend(rule.remediation.iter().map(|r| expand(r, culprit)));
        // General advice the specific fix already gives.
        remediation.retain(|r| !fix.starts_with(r.as_str()));

        Some(Finding {
            category: rule.category.clone(),
            cause,
            description: rule.description.clone(),
            byte_share: share,
            culprit_template: culprit.template.clone(),
            culprit_template_id: culprit.id,
            culprit_example: culprit.example.clone(),
            matching_templates: matching,
            evidence,
            fix,
            remediation,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reduce::engine::{SlotReport, TemplateCounters};
    use std::collections::BTreeMap;

    fn t(id: u64, template: &str, level: Level, share: f64, trace: bool) -> TemplateReport {
        TemplateReport {
            id,
            template: template.into(),
            counters: TemplateCounters {
                bytes_in: (share * 1000.0) as u64,
                events_in: 100,
                ..TemplateCounters::default()
            },
            levels: BTreeMap::from([(level, 1)]),
            dominant_level: Some(level),
            has_stacktrace: trace,
            first_seen: chrono::DateTime::from_timestamp(1_796_119_200, 0).unwrap(),
            example: template.into(),
            byte_share: share,
            event_share: share,
            dominant_instance: template.into(),
            slots: Vec::new(),
            last_seen: chrono::DateTime::from_timestamp(1_796_119_800, 0).unwrap(),
            sources: Vec::new(),
            source_count: 0,
        }
    }

    fn from(mut r: TemplateReport, source: &str) -> TemplateReport {
        r.sources = vec![(source.into(), 1.0)];
        r.source_count = 1;
        r
    }

    fn diagnose_one(r: TemplateReport) -> Finding {
        let f = DiagnosisRules::default().diagnose(std::slice::from_ref(&r));
        assert!(!f.is_empty(), "no finding for {}", r.template);
        assert_eq!(f[0].culprit_template_id, r.id);
        f[0].clone()
    }

    #[test]
    fn default_rules_name_categories_and_causes() {
        let cases = [
            (
                t(1, "cache lookup key=<*> hit=<*>", Level::Debug, 0.7, false),
                "debug-logging-enabled",
                "log-level-debug",
            ),
            (
                t(
                    2,
                    "retrying request to inventory attempt=<NUM>",
                    Level::Info,
                    0.6,
                    false,
                ),
                "retry-storm",
                "retry-per-attempt",
            ),
            (
                t(
                    3,
                    "<IP> - - \"GET /healthz HTTP/1.1\" <NUM> \"kube-probe/1.29\"",
                    Level::Info,
                    0.8,
                    false,
                ),
                "healthcheck-noise",
                "probe-access-logs",
            ),
            (
                t(
                    4,
                    "Unhandled exception processing <*>",
                    Level::Error,
                    0.9,
                    true,
                ),
                "stacktrace-per-request",
                "stacktrace-per-request",
            ),
            (
                t(
                    5,
                    "[INFO] <IP> - <NUM> \"A IN api.example.com. udp <NUM> false <NUM>\" NOERROR qr,rd,ra <NUM> <NUM>",
                    Level::Info,
                    0.7,
                    false,
                ),
                "debug-logging-enabled",
                "dns-query-logging",
            ),
            (
                t(
                    6,
                    "<IP> - - [<TS> <NUM>] \"GET /api/v1/products/<NUM> HTTP/1.1\" <NUM> <NUM> \"-\" \"Mozilla/5.0\"",
                    Level::Info,
                    0.6,
                    false,
                ),
                "access-logging",
                "http-access-log",
            ),
            (
                t(
                    7,
                    "LOG: duration: <NUM> ms statement: SELECT * FROM orders WHERE id = <NUM>",
                    Level::Info,
                    0.6,
                    false,
                ),
                "debug-logging-enabled",
                "sql-statement-logging",
            ),
            (
                t(
                    8,
                    "[Consumer clientId=consumer-orders-1, groupId=orders] Node <NUM> disconnected.",
                    Level::Info,
                    0.5,
                    false,
                ),
                "chatty-client-library",
                "kafka-client-logging",
            ),
            (
                t(
                    9,
                    "payment provider rejected request: invalid merchant account <*>",
                    Level::Error,
                    0.5,
                    false,
                ),
                "error-loop",
                "repeated-error",
            ),
        ];
        for (tpl, category, cause) in cases {
            let f = diagnose_one(tpl.clone());
            assert_eq!(f.category, category, "template {}", tpl.template);
            assert_eq!(f.cause, cause, "template {}", tpl.template);
            assert!(!f.fix.is_empty(), "{category} has a fix");
            assert!(f.evidence.len() >= 2, "{category} has evidence");
        }
    }

    #[test]
    fn source_based_rules_and_hints_give_a_specific_cause_and_fix() {
        let r = from(
            t(
                1,
                "E<MMDD> <TS> <NUM> kubelet_pods.go:1189] \"Failed to clean up orphaned pod volumes\" err=\"orphaned pod \\\"<UUID>\\\" found, but volume paths are still present on disk\"",
                Level::Error,
                0.7,
                false,
            ),
            "node/ip-10-1-2-3/kubelet",
        );
        let f = diagnose_one(r);
        assert_eq!(f.category, "system-component-error-loop");
        assert_eq!(f.cause, "kubelet-orphaned-pod-volumes");
        assert!(f.fix.contains("/var/lib/kubelet/pods"), "{}", f.fix);
        assert!(
            f.evidence
                .iter()
                .any(|e| e.contains("node/ip-10-1-2-3/kubelet"))
        );

        // same template shape without a source still classifies via the klog header
        let r = t(
            2,
            "E<MMDD> <TS> <NUM> pod_workers.go:1301] \"Error syncing pod, skipping\" err=\"failed to \\\"StartContainer\\\" with CrashLoopBackOff\"",
            Level::Error,
            0.6,
            false,
        );
        let f = diagnose_one(r);
        assert_eq!(f.category, "system-component-error-loop");
        assert_eq!(f.cause, "crashlooping-pod");
    }

    #[test]
    fn a_collector_reading_its_own_output_is_a_feedback_loop() {
        let nested = r#"[0] kube.var.log: {"log"=>"{\\\"log\\\":\\\"[0] kube.var.log ...\\\"}"}"#;
        let own = from(
            t(1, nested, Level::Info, 0.7, false),
            "logging/fluent-bit-9xk2m/fluent-bit",
        );
        let f = diagnose_one(own);
        assert_eq!(f.category, "collector-feedback-loop");
        assert!(f.fix.contains("Exclude"), "{}", f.fix);

        // A collector that cannot reach its backend is an error loop, not a feedback loop.
        let backend_down = from(
            t(
                1,
                "failed to flush chunk, retry in <NUM> seconds",
                Level::Warn,
                0.7,
                false,
            ),
            "logging/fluent-bit-9xk2m/fluent-bit",
        );
        assert_ne!(
            diagnose_one(backend_down).category,
            "collector-feedback-loop"
        );
        // An application that logs nested JSON is not a collector.
        let app = from(t(1, nested, Level::Info, 0.7, false), "shop/api-1/app");
        assert_ne!(diagnose_one(app).category, "collector-feedback-loop");
    }

    #[test]
    fn dns_hint_adds_ndots_note_from_sampled_values() {
        let mut r = t(
            1,
            "[INFO] <IP> - <NUM> \"<*> IN <*> udp <NUM> false <NUM>\" <*> qr,aa,rd <NUM> <NUM>",
            Level::Info,
            0.8,
            false,
        );
        r.slots = vec![
            SlotReport {
                position: 4,
                top_values: vec![("orders.example.com.svc.cluster.local.".into(), 0.4)],
            },
            SlotReport {
                position: 9,
                top_values: vec![("NXDOMAIN".into(), 0.7)],
            },
        ];
        let f = diagnose_one(r);
        assert_eq!(f.cause, "dns-query-logging");
        assert!(f.fix.contains("Corefile"), "{}", f.fix);
        assert!(
            f.remediation.iter().any(|r| r.contains("ndots")),
            "{:?}",
            f.remediation
        );
    }

    #[test]
    fn first_matching_rule_wins_per_template() {
        // probe lines are also access-log lines; the specific rule claims them
        let probe = t(
            1,
            "<IP> - - [<TS> <NUM>] \"GET /healthz HTTP/1.1\" <NUM> <NUM> \"-\" \"kube-probe/1.31\"",
            Level::Info,
            0.5,
            false,
        );
        let browser = t(
            2,
            "<IP> - - [<TS> <NUM>] \"GET /cart HTTP/1.1\" <NUM> <NUM> \"-\" \"Mozilla/5.0\"",
            Level::Info,
            0.35,
            false,
        );
        let f = DiagnosisRules::default().diagnose(&[probe, browser]);
        assert_eq!(f[0].category, "healthcheck-noise");
        assert!((f[0].byte_share - 0.5).abs() < 1e-9);
        assert_eq!(f[1].category, "access-logging");
    }

    #[test]
    fn rules_load_from_yaml_with_hints() {
        let rules = DiagnosisRules::from_yaml(
            r#"
rules:
  - category: noisy-vendor
    cause: vendor-sdk
    description: A vendor SDK logs every call
    template: '(?i)acme-sdk'
    signal: acme SDK call logging
    fix: Set ACME_LOG=warn on {source}
    hints:
      - when: 'polling'
        cause: vendor-sdk-polling
        note: Increase the poll interval
"#,
        )
        .unwrap();
        let r = from(
            t(1, "acme-sdk polling job <NUM>", Level::Info, 0.6, false),
            "shop/worker-1/app",
        );
        let f = rules.diagnose(&[r]);
        assert_eq!(f[0].category, "noisy-vendor");
        assert_eq!(f[0].cause, "vendor-sdk-polling");
        assert_eq!(f[0].fix, "Set ACME_LOG=warn on shop/worker-1/app");
        assert_eq!(f[0].remediation, vec!["Increase the poll interval"]);
        assert!(f[0].evidence.iter().any(|e| e.contains("acme SDK")));
        assert!(DiagnosisRules::from_yaml("rules: [{category: x}]").is_err());
    }

    #[test]
    fn falls_back_to_noisy_template() {
        let rules = DiagnosisRules::default();
        let f = rules.diagnose(&[t(9, "order <NUM> priced", Level::Info, 0.5, false)]);
        assert_eq!(f[0].category, "noisy-template");
        assert!(
            rules
                .diagnose(&[t(9, "order <NUM> priced", Level::Info, 0.1, false)])
                .is_empty()
        );
    }
}
