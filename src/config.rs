//! Top-level configuration (YAML or TOML, chosen by file extension).
//!
//! `${VAR}` and `${VAR:-default}` are expanded from the environment before
//! parsing, so secrets and per-node values stay out of the file.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use serde::Deserialize;

use crate::metrics::MetricsConfig;
use crate::reduce::ReduceConfig;
use crate::sinks::SinkConfig;
use crate::sources::SourceConfig;
use crate::transforms::TransformConfig;

fn default_data_dir() -> PathBuf {
    PathBuf::from("./data")
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Checkpoints and disk buffers live here.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    pub sources: Vec<SourceConfig>,
    #[serde(default)]
    pub transforms: Vec<TransformConfig>,
    #[serde(default)]
    pub reduce: ReduceConfig,
    pub sinks: Vec<SinkConfig>,
    #[serde(default)]
    pub metrics: MetricsConfig,
    #[serde(default)]
    pub pipeline: PipelineConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PipelineConfig {
    /// Capacity of the source -> processor channel (events).
    pub channel_capacity: usize,
    /// Capacity of each processor -> sink channel (events).
    pub sink_channel_capacity: usize,
    /// Max events the processor takes per wake-up.
    pub processing_batch: usize,
    /// Grace period for draining in-flight data on shutdown.
    #[serde(with = "humantime_serde")]
    pub shutdown_timeout: Duration,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            channel_capacity: 8192,
            sink_channel_capacity: 4096,
            processing_batch: 512,
            shutdown_timeout: Duration::from_secs(30),
        }
    }
}

/// Expand `${VAR}` / `${VAR:-default}`. Unset variables without a default are an error.
pub fn expand_env(input: &str) -> anyhow::Result<String> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after
            .find('}')
            .with_context(|| format!("unterminated `${{` in config near `{}`", &rest[start..]))?;
        let expr = &after[..end];
        let (name, default) = match expr.split_once(":-") {
            Some((n, d)) => (n, Some(d)),
            None => (expr, None),
        };
        match (std::env::var(name), default) {
            (Ok(v), _) => out.push_str(&v),
            (Err(_), Some(d)) => out.push_str(d),
            (Err(_), None) => bail!("environment variable `{name}` is not set"),
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

impl Config {
    pub fn from_path(path: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let text = expand_env(&raw)?;
        let cfg = match path.extension().and_then(|e| e.to_str()) {
            Some("toml") => Self::from_toml(&text)?,
            _ => Self::from_yaml(&text)?,
        };
        Ok(cfg)
    }

    pub fn from_yaml(s: &str) -> anyhow::Result<Self> {
        let cfg: Config = serde_norway::from_str(s).context("parsing YAML config")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_toml(s: &str) -> anyhow::Result<Self> {
        let cfg: Config = toml::from_str(s).context("parsing TOML config")?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Stable component ids: explicit `id`, else `<type>-<index>`.
    pub fn source_ids(&self) -> Vec<String> {
        self.sources
            .iter()
            .enumerate()
            .map(|(i, s)| {
                s.id()
                    .map_or_else(|| format!("{}-{i}", s.kind()), str::to_owned)
            })
            .collect()
    }

    pub fn sink_ids(&self) -> Vec<String> {
        self.sinks
            .iter()
            .enumerate()
            .map(|(i, s)| {
                s.id.clone()
                    .unwrap_or_else(|| format!("{}-{i}", s.kind.name()))
            })
            .collect()
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.sources.is_empty() {
            bail!("config needs at least one source");
        }
        if self.sinks.is_empty() {
            bail!("config needs at least one sink");
        }
        for (kind, ids) in [("source", self.source_ids()), ("sink", self.sink_ids())] {
            let mut seen = HashSet::new();
            for id in ids {
                if !seen.insert(id.clone()) {
                    bail!("duplicate {kind} id `{id}`");
                }
            }
        }
        for s in &self.sources {
            if let SourceConfig::File(f) = s
                && f.include.is_empty()
            {
                bail!("file source needs a non-empty `include`");
            }
        }
        if self.pipeline.channel_capacity == 0 || self.pipeline.sink_channel_capacity == 0 {
            bail!("channel capacities must be > 0");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reduce::Action;
    use crate::sinks::SinkKind;

    const YAML: &str = r#"
data_dir: /tmp/logpipe
sources:
  - type: kubernetes
    exclude_namespaces: [kube-system]
  - type: file
    id: nginx
    include: ["/var/log/nginx/*.log"]
    read_from: end
transforms:
  - type: parse_json
  - type: normalize_level
  - type: redact
reduce:
  window: 10s
  policy:
    rules:
      - name: drop-probes
        when: { template: "kube-probe", max_level: info }
        action: drop
      - name: sample-debug
        when: { levels: [debug] }
        action: { sample: { one_in: 50 } }
sinks:
  - type: loki
    endpoint: http://loki:3100
    batch: { max_events: 2000, max_bytes: 1048576, timeout: 2s }
    buffer: { max_bytes: 104857600 }
  - type: cloudwatch
    log_group: /eks/prod
    log_stream: node-1
    region: eu-west-1
metrics:
  address: 0.0.0.0:9598
"#;

    #[test]
    fn parses_full_yaml() {
        let cfg = Config::from_yaml(YAML).unwrap();
        assert_eq!(cfg.source_ids(), vec!["kubernetes-0", "nginx"]);
        assert_eq!(cfg.sink_ids(), vec!["loki-0", "cloudwatch-1"]);
        assert_eq!(cfg.transforms.len(), 3);
        assert_eq!(
            cfg.reduce.policy.rules[1].action,
            Action::Sample { one_in: 50 }
        );
        assert!(matches!(cfg.sinks[0].kind, SinkKind::Loki(_)));
        assert_eq!(cfg.sinks[0].batch.unwrap().max_events, 2000);
        assert!(cfg.sinks[0].buffer.is_some());
        assert_eq!(cfg.metrics.address.port(), 9598);
    }

    #[test]
    fn parses_toml() {
        let cfg = Config::from_toml(
            r#"
[[sources]]
type = "stdin"

[reduce]
window = "30s"
[reduce.anomaly.spike]
factor = 4.0

[[reduce.policy.rules]]
name = "agg"
when = { max_level = "info", min_window_count = 10 }
action = "aggregate"

[[sinks]]
type = "stdout"
encoding = "text"
"#,
        )
        .unwrap();
        assert_eq!(cfg.reduce.window, Duration::from_secs(30));
        assert_eq!(cfg.reduce.anomaly.spike.factor, 4.0);
        assert_eq!(cfg.reduce.policy.rules[0].action, Action::Aggregate);
    }

    #[test]
    fn validation_errors() {
        assert!(Config::from_yaml("sources: []\nsinks: [{type: stdout}]").is_err());
        assert!(Config::from_yaml("sources: [{type: stdin}]\nsinks: []").is_err());
        let dup = "sources: [{type: stdin, id: a}, {type: stdin, id: a}]\nsinks: [{type: stdout}]";
        assert!(
            Config::from_yaml(dup)
                .unwrap_err()
                .to_string()
                .contains("duplicate")
        );
        let typo = "sources: [{type: stdin}]\nsinks: [{type: stdout}]\nreduce: { windw: 5s }";
        assert!(
            Config::from_yaml(typo).is_err(),
            "unknown keys are rejected"
        );
    }

    #[test]
    fn env_expansion() {
        // SAFETY: test-local variable name, no concurrent readers of it.
        unsafe { std::env::set_var("LOGPIPE_TEST_ENDPOINT", "http://loki:3100") };
        assert_eq!(
            expand_env("a: ${LOGPIPE_TEST_ENDPOINT} b: ${LOGPIPE_UNSET_X:-dflt}").unwrap(),
            "a: http://loki:3100 b: dflt"
        );
        assert!(expand_env("${LOGPIPE_UNSET_Y}").is_err());
        assert!(expand_env("${OOPS").is_err());
    }
}
