//! Kubernetes container logs from the node's `/var/log/containers/*.log`.
//!
//! The kubelet symlinks every container's log there as
//! `<pod>_<namespace>_<container>-<container-id>.log`. Lines are in CRI format
//! (`<RFC3339Nano> <stream> <P|F> <content>`, containerd / CRI-O) or Docker's
//! json-file format (`{"log":"…\n","stream":"stdout","time":"…"}`); both are
//! auto-detected and partial lines (`P`, or Docker lines without `\n`) are
//! reassembled. Events are enriched with pod/namespace/container parsed from
//! the file name — no API server round-trips on the hot path.

use std::path::Path;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Value, json};

use super::file::{DecoderFactory, FileSource, FileSourceConfig, LineDecoder};
use crate::event::{LogEvent, parse_timestamp};

#[derive(Debug, Clone, Deserialize)]
pub struct KubernetesSourceConfig {
    #[serde(flatten)]
    pub file: FileSourceConfig,
    /// Namespaces to skip entirely (turned into exclude globs).
    #[serde(default)]
    pub exclude_namespaces: Vec<String>,
    /// Skip the log file of the pod logpipe itself runs in. A collector that tails its own output
    /// feeds every line it prints back into itself.
    #[serde(default = "default_exclude_self")]
    pub exclude_self: bool,
    /// Upper bound for a reassembled partial line.
    #[serde(default = "default_max_partial")]
    pub max_partial_bytes: usize,
}

fn default_max_partial() -> usize {
    1024 * 1024
}

fn default_exclude_self() -> bool {
    true
}

pub const DEFAULT_GLOB: &str = "/var/log/containers/*.log";

pub fn build(mut cfg: KubernetesSourceConfig) -> FileSource {
    // `POD_NAME` (downward API) also works with hostNetwork, where HOSTNAME is the node's name.
    let own_pod = ["POD_NAME", "HOSTNAME"]
        .iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()));
    apply_globs(&mut cfg, own_pod.as_deref());
    let max_partial = cfg.max_partial_bytes;
    let factory: DecoderFactory = Arc::new(move |path: &Path| {
        Box::new(CriDecoder::new(PodMeta::from_path(path), max_partial)) as Box<dyn LineDecoder>
    });
    FileSource::new(cfg.file, factory)
}

/// Default include, and exclude globs for skipped namespaces and logpipe's own pod.
fn apply_globs(cfg: &mut KubernetesSourceConfig, own_pod: Option<&str>) {
    if cfg.file.include.is_empty() {
        cfg.file.include.push(DEFAULT_GLOB.into());
    }
    let mut skip: Vec<String> = cfg
        .exclude_namespaces
        .iter()
        .map(|ns| format!("*_{ns}_*.log"))
        .collect();
    if cfg.exclude_self
        && let Some(pod) = own_pod
    {
        skip.push(format!("{pod}_*.log"));
    }
    for inc in &cfg.file.include {
        let dir = Path::new(inc).parent().unwrap_or(Path::new("/"));
        cfg.file
            .exclude
            .extend(skip.iter().map(|s| dir.join(s).display().to_string()));
    }
}

/// Pod identity parsed from a `/var/log/containers` file name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodMeta {
    pub pod: String,
    pub namespace: String,
    pub container: String,
    pub container_id: String,
}

impl PodMeta {
    /// `<pod>_<namespace>_<container>-<64 hex id>.log`. Pod names cannot contain
    /// `_` (DNS-1123), so splitting on `_` is unambiguous.
    pub fn from_path(path: &Path) -> Option<Self> {
        let stem = path.file_name()?.to_str()?.strip_suffix(".log")?;
        let mut parts = stem.splitn(3, '_');
        let pod = parts.next()?;
        let namespace = parts.next()?;
        let rest = parts.next()?;
        let (container, id) = rest.rsplit_once('-')?;
        if pod.is_empty() || namespace.is_empty() || container.is_empty() {
            return None;
        }
        Some(Self {
            pod: pod.into(),
            namespace: namespace.into(),
            container: container.into(),
            container_id: id.into(),
        })
    }
}

/// CRI / Docker json-file line decoder with partial-line reassembly.
pub struct CriDecoder {
    meta: Option<PodMeta>,
    partial: String,
    max_partial: usize,
}

impl CriDecoder {
    pub fn new(meta: Option<PodMeta>, max_partial: usize) -> Self {
        Self {
            meta,
            partial: String::new(),
            max_partial,
        }
    }

    fn push_partial(&mut self, s: &str) {
        if self.partial.len() + s.len() <= self.max_partial {
            self.partial.push_str(s);
        }
    }

    fn finish(&mut self, ts: Option<&str>, stream: &str, content: &str) -> LogEvent {
        let message = if self.partial.is_empty() {
            content.to_owned()
        } else {
            let mut m = std::mem::take(&mut self.partial);
            m.push_str(content);
            m
        };
        let mut ev = LogEvent::new(message).with_field("stream", stream.to_owned());
        if let Some(t) = ts.and_then(parse_timestamp) {
            ev.timestamp = t;
        }
        if let Some(m) = &self.meta {
            ev.fields.insert(
                "k8s".into(),
                json!({
                    "pod_name": m.pod,
                    "namespace": m.namespace,
                    "container_name": m.container,
                    "container_id": m.container_id,
                }),
            );
            ev.fields.insert(
                "source".into(),
                Value::String(format!("{}/{}/{}", m.namespace, m.pod, m.container)),
            );
        }
        ev
    }
}

impl LineDecoder for CriDecoder {
    fn decode(&mut self, line: &str) -> Option<LogEvent> {
        if line.starts_with('{') {
            // Docker json-file
            let v: Value = serde_json::from_str(line).ok()?;
            let log = v.get("log")?.as_str()?;
            let stream = v.get("stream").and_then(Value::as_str).unwrap_or("stdout");
            let time = v.get("time").and_then(Value::as_str);
            return match log.strip_suffix('\n') {
                Some(complete) => Some(self.finish(time, stream, complete)),
                None => {
                    self.push_partial(log);
                    None
                }
            };
        }
        // CRI: <ts> <stream> <tag> <content>
        let mut it = line.splitn(4, ' ');
        let (Some(ts), Some(stream), Some(tag)) = (it.next(), it.next(), it.next()) else {
            return Some(self.finish(None, "stdout", line));
        };
        let content = it.next().unwrap_or("");
        let full = tag.split(':').next() != Some("P");
        if full {
            Some(self.finish(Some(ts), stream, content))
        } else {
            self.push_partial(content);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "/var/log/containers/checkout-api-7c9f8d6b5-x2k4p_shop_app-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.log";

    #[test]
    fn parses_pod_metadata_from_filename() {
        let m = PodMeta::from_path(Path::new(FILE)).unwrap();
        assert_eq!(m.pod, "checkout-api-7c9f8d6b5-x2k4p");
        assert_eq!(m.namespace, "shop");
        assert_eq!(m.container, "app");
        assert_eq!(m.container_id.len(), 64);
        assert!(PodMeta::from_path(Path::new("/var/log/syslog")).is_none());
        // containers with dashes in their name
        let m = PodMeta::from_path(Path::new("/x/p-1_ns_istio-proxy-abc123.log")).unwrap();
        assert_eq!(m.container, "istio-proxy");
    }

    #[test]
    fn decodes_cri_with_partials_and_enriches() {
        let mut d = CriDecoder::new(PodMeta::from_path(Path::new(FILE)), 1 << 20);
        assert!(
            d.decode("2026-12-10T10:00:00.123456789Z stdout P hello ")
                .is_none()
        );
        let ev = d
            .decode("2026-12-10T10:00:00.223456789Z stdout F world")
            .unwrap();
        assert_eq!(ev.message, "hello world");
        assert_eq!(ev.get_str("stream").as_deref(), Some("stdout"));
        assert_eq!(ev.get_str("k8s.namespace").as_deref(), Some("shop"));
        assert_eq!(
            ev.get_str("k8s.pod_name").as_deref(),
            Some("checkout-api-7c9f8d6b5-x2k4p")
        );
        assert_eq!(
            ev.get_str("source").as_deref(),
            Some("shop/checkout-api-7c9f8d6b5-x2k4p/app")
        );
        assert_eq!(ev.timestamp.timestamp_subsec_nanos(), 223_456_789);
        let empty = d.decode("2026-12-10T10:00:01Z stderr F").unwrap();
        assert_eq!(empty.message, "");
        assert_eq!(empty.get_str("stream").as_deref(), Some("stderr"));
    }

    #[test]
    fn decodes_docker_json_file() {
        let mut d = CriDecoder::new(None, 1 << 20);
        assert!(
            d.decode(r#"{"log":"partial ","stream":"stderr","time":"2026-12-10T10:00:00Z"}"#)
                .is_none()
        );
        let ev = d
            .decode(r#"{"log":"line\n","stream":"stderr","time":"2026-12-10T10:00:00.5Z"}"#)
            .unwrap();
        assert_eq!(ev.message, "partial line");
        assert_eq!(ev.get_str("stream").as_deref(), Some("stderr"));
    }

    #[test]
    fn excluded_namespaces_and_own_pod_become_globs() {
        let globs = |yaml: &str, own_pod: Option<&str>| {
            let mut cfg: KubernetesSourceConfig = serde_norway::from_str(yaml).unwrap();
            apply_globs(&mut cfg, own_pod);
            cfg.file.exclude
        };
        assert_eq!(
            globs("exclude_namespaces: [kube-system]\n", Some("logpipe-x7k2p")),
            [
                "/var/log/containers/*_kube-system_*.log",
                "/var/log/containers/logpipe-x7k2p_*.log"
            ]
        );
        assert_eq!(
            globs("include: ['/logs/*.log']\n", Some("logpipe-x7k2p")),
            ["/logs/logpipe-x7k2p_*.log"]
        );
        assert!(globs("exclude_self: false\n", Some("logpipe-x7k2p")).is_empty());
        assert!(globs("{}", None).is_empty());
    }
}
