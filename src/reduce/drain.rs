//! Online log template mining with Drain.
//!
//! Implementation of *Drain: An Online Log Parsing Approach with Fixed Depth
//! Tree* (He, Zhu, Zheng, Lyu — ICWS 2017), following the refinements popularised
//! by drain3 (masking, `max_children`, LRU-bounded cluster count).
//!
//! ```text
//!   root ──► length layer (token count) ──► first (depth-2) tokens ──► leaf
//!                                                         (tokens with digits → <*>)
//!   leaf: list of clusters; pick the most similar template, merge if
//!         similarity ≥ threshold (differing positions become <*>), else create.
//! ```
//!
//! Lookups are O(depth) hash probes plus a linear similarity scan over the
//! (usually small) leaf, so cost per message is independent of history size.

use std::borrow::Cow;
use std::collections::HashMap;

use serde::Deserialize;

use super::masking::{Masker, MaskingRule};

pub type ClusterId = u64;

/// Wildcard placeholder in templates.
pub const WILDCARD: &str = "<*>";

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DrainConfig {
    /// Tree depth including root and leaf (minimum 3). Depth 4 routes on the
    /// token count plus the first token.
    pub depth: usize,
    /// Minimum fraction of matching constant tokens to join an existing cluster.
    pub sim_threshold: f64,
    /// Maximum children per internal node before routing to `<*>`.
    pub max_children: usize,
    /// Cap on live clusters; least-recently-used clusters are evicted beyond it.
    pub max_clusters: usize,
    /// Route tokens that contain digits through the `<*>` branch.
    pub parametrize_numeric_tokens: bool,
    /// Extra user-defined maskers applied before tokenisation.
    pub masking: Vec<MaskingRule>,
}

impl Default for DrainConfig {
    fn default() -> Self {
        Self {
            depth: 4,
            sim_threshold: 0.4,
            max_children: 100,
            max_clusters: 10_000,
            parametrize_numeric_tokens: true,
            masking: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Lit(Box<str>),
    Wild,
    /// `key=<*>`: the value varies but the key is constant (logfmt, JSON,
    /// klog `key=value` pairs). `text` is the rendered token, `key_len` the
    /// byte length of `key=`.
    KeyWild {
        text: Box<str>,
        key_len: usize,
    },
}

impl Token {
    fn as_str(&self) -> &str {
        match self {
            Token::Lit(s) => s,
            Token::Wild => WILDCARD,
            Token::KeyWild { text, .. } => text,
        }
    }

    fn is_wild(&self) -> bool {
        !matches!(self, Token::Lit(_))
    }

    /// Generalise this token so it also covers `other`.
    fn generalise(&self, other: &str) -> Option<Token> {
        match self {
            Token::Lit(lit) if **lit == *other => None,
            Token::Lit(lit) => Some(match (kv_key_len(lit), kv_key_len(other)) {
                (Some(a), Some(b)) if a == b && lit[..a] == other[..b] => Token::KeyWild {
                    text: format!("{}{WILDCARD}", &lit[..a]).into(),
                    key_len: a,
                },
                _ => Token::Wild,
            }),
            Token::KeyWild { text, key_len } if other.starts_with(&text[..*key_len]) => None,
            Token::KeyWild { .. } => Some(Token::Wild),
            Token::Wild => None,
        }
    }
}

/// Byte length of the `key=` prefix if `tok` is `key=value` with an
/// identifier-like key and a non-empty value.
fn kv_key_len(tok: &str) -> Option<usize> {
    let eq = tok.find('=')?;
    let key = &tok[..eq];
    let ok = !key.is_empty()
        && eq + 1 < tok.len()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    ok.then_some(eq + 1)
}

/// A mined template and its bookkeeping.
#[derive(Debug, Clone)]
pub struct LogCluster {
    pub id: ClusterId,
    tokens: Vec<Token>,
    /// Number of messages matched (including the first).
    pub size: u64,
    last_seen: u64,
}

impl LogCluster {
    pub fn template(&self) -> String {
        let mut s = String::with_capacity(self.tokens.len() * 8);
        for (i, t) in self.tokens.iter().enumerate() {
            if i > 0 {
                s.push(' ');
            }
            s.push_str(t.as_str());
        }
        s
    }

    /// Template tokens; wildcards render as `<*>`.
    pub fn tokens(&self) -> impl Iterator<Item = &str> {
        self.tokens.iter().map(Token::as_str)
    }

    pub fn token_count(&self) -> usize {
        self.tokens.len()
    }

    pub fn wildcard_count(&self) -> usize {
        self.tokens.iter().filter(|t| t.is_wild()).count()
    }
}

/// What happened to the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchKind {
    /// A new template was created (first-seen pattern).
    Created,
    /// Joined an existing cluster and the template generalised.
    TemplateChanged,
    /// Joined an existing cluster unchanged.
    Existing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainMatch {
    pub cluster_id: ClusterId,
    pub kind: MatchKind,
}

#[derive(Debug, Default)]
struct Node {
    children: HashMap<Box<str>, Node>,
    clusters: Vec<ClusterId>,
}

/// The online template miner. Single-threaded by design: the reduction stage
/// owns one instance, which keeps cluster assignment deterministic.
#[derive(Debug)]
pub struct Drain {
    cfg: DrainConfig,
    masker: Masker,
    max_node_depth: usize,
    by_length: HashMap<usize, Node>,
    clusters: HashMap<ClusterId, LogCluster>,
    next_id: ClusterId,
    clock: u64,
    evicted: u64,
}

impl Drain {
    pub fn new(cfg: DrainConfig) -> Self {
        let depth = cfg.depth.max(3);
        Self {
            masker: Masker::new(&cfg.masking),
            max_node_depth: depth - 2,
            cfg,
            by_length: HashMap::new(),
            clusters: HashMap::new(),
            next_id: 1,
            clock: 0,
            evicted: 0,
        }
    }

    /// Mine a message: match it to a cluster or create one.
    pub fn add(&mut self, message: &str) -> DrainMatch {
        let pre = self.masker.preprocess(message);
        let tokens = self.masker.tokenize(&pre);
        self.add_tokens(&tokens)
    }

    /// Find the cluster a message would match, without learning from it.
    pub fn match_only(&self, message: &str) -> Option<ClusterId> {
        let pre = self.masker.preprocess(message);
        let tokens = self.masker.tokenize(&pre);
        self.tree_search(&tokens)
    }

    /// Tokenise a message exactly as mining does (for parameter extraction).
    pub fn tokenize(&self, message: &str) -> Vec<String> {
        let pre = self.masker.preprocess(message);
        self.masker
            .tokenize(&pre)
            .into_iter()
            .map(Cow::into_owned)
            .collect()
    }

    /// Call `f` with the raw (unmasked) tokens of `message`, aligned
    /// one-to-one with [`Drain::tokenize`], for extracting the actual variable
    /// values behind `<*>` / `<NUM>` positions. Borrows instead of allocating
    /// for plain-text messages.
    pub fn with_raw_tokens<R>(&self, message: &str, f: impl FnOnce(&[Cow<'_, str>]) -> R) -> R {
        let pre = self.masker.preprocess(message);
        f(&self.masker.split(&pre))
    }

    pub fn cluster(&self, id: ClusterId) -> Option<&LogCluster> {
        self.clusters.get(&id)
    }

    pub fn clusters(&self) -> impl Iterator<Item = &LogCluster> {
        self.clusters.values()
    }

    pub fn cluster_count(&self) -> usize {
        self.clusters.len()
    }

    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    fn add_tokens(&mut self, tokens: &[Cow<'_, str>]) -> DrainMatch {
        self.clock += 1;
        let clock = self.clock;
        if let Some(id) = self.tree_search(tokens) {
            let cluster = self.clusters.get_mut(&id).expect("search returns live ids");
            cluster.size += 1;
            cluster.last_seen = clock;
            let mut changed = false;
            for (t, new) in cluster.tokens.iter_mut().zip(tokens) {
                if let Some(g) = t.generalise(new) {
                    *t = g;
                    changed = true;
                }
            }
            return DrainMatch {
                cluster_id: id,
                kind: if changed {
                    MatchKind::TemplateChanged
                } else {
                    MatchKind::Existing
                },
            };
        }

        let id = self.next_id;
        self.next_id += 1;
        let cluster = LogCluster {
            id,
            tokens: tokens
                .iter()
                .map(|t| Token::Lit(t.as_ref().into()))
                .collect(),
            size: 1,
            last_seen: clock,
        };
        self.insert_into_tree(&cluster);
        self.clusters.insert(id, cluster);
        if self.clusters.len() > self.cfg.max_clusters {
            self.evict_lru(id);
        }
        DrainMatch {
            cluster_id: id,
            kind: MatchKind::Created,
        }
    }

    fn has_digit(s: &str) -> bool {
        s.bytes().any(|b| b.is_ascii_digit())
    }

    /// Number of leading tokens used for routing below the length layer.
    fn routed_tokens(&self, len: usize) -> usize {
        self.max_node_depth.min(len).saturating_sub(1)
    }

    fn tree_search(&self, tokens: &[Cow<'_, str>]) -> Option<ClusterId> {
        let mut node = self.by_length.get(&tokens.len())?;
        for tok in &tokens[..self.routed_tokens(tokens.len())] {
            node = node
                .children
                .get(tok.as_ref())
                .or_else(|| node.children.get(WILDCARD))?;
        }
        self.fast_match(&node.clusters, tokens)
    }

    /// Pick the most similar cluster in a leaf (ties: more wildcards wins, as in drain3).
    fn fast_match(&self, ids: &[ClusterId], tokens: &[Cow<'_, str>]) -> Option<ClusterId> {
        let mut best: Option<(f64, usize, ClusterId)> = None;
        for id in ids {
            let Some(c) = self.clusters.get(id) else {
                continue; // evicted
            };
            let (sim, params) = seq_similarity(&c.tokens, tokens);
            let better = match best {
                None => true,
                Some((bs, bp, _)) => sim > bs || (sim == bs && params > bp),
            };
            if better {
                best = Some((sim, params, *id));
            }
        }
        best.filter(|(sim, _, _)| *sim >= self.cfg.sim_threshold)
            .map(|(_, _, id)| id)
    }

    fn insert_into_tree(&mut self, cluster: &LogCluster) {
        let len = cluster.tokens.len();
        let routed = self.routed_tokens(len);
        let max_children = self.cfg.max_children.max(2);
        let parametrize = self.cfg.parametrize_numeric_tokens;
        let live = &self.clusters;
        let mut node = self.by_length.entry(len).or_default();
        if len == 0 {
            node.clusters = vec![cluster.id];
            return;
        }
        for tok in &cluster.tokens[..routed] {
            let key = tok.as_str();
            let next_key: Box<str> = if node.children.contains_key(key) {
                key.into()
            } else if parametrize && Self::has_digit(key) {
                WILDCARD.into()
            } else if node.children.contains_key(WILDCARD) {
                if node.children.len() < max_children {
                    key.into()
                } else {
                    WILDCARD.into()
                }
            } else if node.children.len() + 1 < max_children {
                key.into()
            } else {
                WILDCARD.into()
            };
            node = node.children.entry(next_key).or_default();
        }
        node.clusters.retain(|id| live.contains_key(id));
        node.clusters.push(cluster.id);
    }

    /// Evict roughly 10% least-recently-used clusters (amortised O(1) per insert).
    /// Stale ids left in leaves are skipped on lookup and pruned on insert.
    fn evict_lru(&mut self, keep: ClusterId) {
        let target = self.cfg.max_clusters - self.cfg.max_clusters / 10;
        let mut by_age: Vec<(u64, ClusterId)> = self
            .clusters
            .values()
            .filter(|c| c.id != keep)
            .map(|c| (c.last_seen, c.id))
            .collect();
        by_age.sort_unstable();
        let excess = self.clusters.len().saturating_sub(target.max(1));
        for (_, id) in by_age.into_iter().take(excess) {
            self.clusters.remove(&id);
            self.evicted += 1;
        }
    }
}

/// Drain similarity: fraction of positions where the template's *constant*
/// token equals the message token. Also returns the wildcard count for tie-breaks.
fn seq_similarity(template: &[Token], tokens: &[Cow<'_, str>]) -> (f64, usize) {
    if template.is_empty() {
        return (1.0, 0);
    }
    let mut equal = 0usize;
    let mut params = 0usize;
    for (t, m) in template.iter().zip(tokens) {
        match t {
            Token::Wild => params += 1,
            Token::KeyWild { text, key_len } if m.starts_with(&text[..*key_len]) => params += 1,
            Token::KeyWild { .. } => {}
            Token::Lit(lit) if **lit == **m => equal += 1,
            Token::Lit(_) => {}
        }
    }
    (equal as f64 / template.len() as f64, params)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drain() -> Drain {
        Drain::new(DrainConfig::default())
    }

    #[test]
    fn groups_messages_differing_in_variables() {
        let mut d = drain();
        let a = d.add("connected to 10.0.0.1 in 12ms");
        let b = d.add("connected to 10.0.0.7 in 340ms");
        assert_eq!(a.kind, MatchKind::Created);
        assert_eq!(b.kind, MatchKind::Existing, "masking makes them identical");
        assert_eq!(a.cluster_id, b.cluster_id);
        assert_eq!(
            d.cluster(a.cluster_id).unwrap().template(),
            "connected to <IP> in <NUM>"
        );
        assert_eq!(d.cluster(a.cluster_id).unwrap().size, 2);
    }

    #[test]
    fn generalises_unmasked_variables_into_wildcards() {
        let mut d = drain();
        let a = d.add("user alice logged in from web");
        let b = d.add("user bob logged in from web");
        assert_eq!(a.cluster_id, b.cluster_id);
        assert_eq!(b.kind, MatchKind::TemplateChanged);
        let c = d.add("user carol logged in from web");
        assert_eq!(c.kind, MatchKind::Existing);
        assert_eq!(
            d.cluster(a.cluster_id).unwrap().template(),
            "user <*> logged in from web"
        );
    }

    #[test]
    fn separates_different_events() {
        let mut d = drain();
        let a = d.add("GET /api/orders 200");
        let b = d.add("payment declined for card ending 4242");
        let c = d.add("cache miss key=user:42");
        assert_ne!(a.cluster_id, b.cluster_id);
        assert_ne!(b.cluster_id, c.cluster_id);
        assert_eq!(d.cluster_count(), 3);
    }

    #[test]
    fn same_length_dissimilar_messages_do_not_merge() {
        let mut d = drain();
        let a = d.add("disk full on node alpha");
        let b = d.add("disk quota exceeded for tenant");
        assert_ne!(a.cluster_id, b.cluster_id, "1/5 similar < 0.4 threshold");
    }

    #[test]
    fn match_only_does_not_learn() {
        let mut d = drain();
        let a = d.add("worker 3 started");
        assert_eq!(d.match_only("worker 9 started"), Some(a.cluster_id));
        assert_eq!(d.match_only("totally different line here"), None);
        assert_eq!(d.cluster_count(), 1);
        assert_eq!(d.cluster(a.cluster_id).unwrap().size, 1);
    }

    #[test]
    fn numeric_first_tokens_route_through_wildcard_branch() {
        let mut d = Drain::new(DrainConfig {
            depth: 5,
            ..DrainConfig::default()
        });
        let a = d.add("a1b2 request served ok");
        let b = d.add("c3d4 request served ok");
        assert_eq!(a.cluster_id, b.cluster_id);
    }

    #[test]
    fn max_children_overflow_goes_to_wildcard() {
        let mut d = Drain::new(DrainConfig {
            max_children: 3,
            ..DrainConfig::default()
        });
        for w in ["alpha", "beta", "gamma", "delta", "epsilon"] {
            d.add(&format!("{w} service is healthy now"));
        }
        // Once the node is full, new first tokens share the <*> child, where
        // they merge by similarity (4/5 constant tokens match).
        assert!(d.cluster_count() < 5, "got {}", d.cluster_count());
    }

    #[test]
    fn lru_eviction_bounds_memory() {
        let mut d = Drain::new(DrainConfig {
            max_clusters: 50,
            ..DrainConfig::default()
        });
        let words = ["red", "green", "blue", "cyan", "teal", "pink", "gray"];
        for i in 0..400 {
            // distinct token counts / words to force many clusters
            let w = words[i % words.len()];
            let n = 1 + i % 13;
            let msg = format!("{w} {}", "x ".repeat(n)) + &format!("tail{}", i / 91);
            d.add(&msg);
        }
        assert!(d.cluster_count() <= 50);
        // the hot template survives
        let hot = d.add("hot path event happened");
        for _ in 0..100 {
            d.add("hot path event happened");
            d.add("noise y  filler");
        }
        assert!(d.cluster(hot.cluster_id).is_some());
    }

    #[test]
    fn empty_message_is_its_own_cluster() {
        let mut d = drain();
        let a = d.add("");
        let b = d.add("   ");
        assert_eq!(a.cluster_id, b.cluster_id);
    }

    /// Mine `lines`; every line must land in one cluster. Returns its template.
    fn one_template(lines: &[String]) -> String {
        let mut d = drain();
        let ids: Vec<ClusterId> = lines.iter().map(|l| d.add(l).cluster_id).collect();
        assert!(
            ids.iter().all(|i| *i == ids[0]),
            "split into {} clusters: {:?}",
            d.cluster_count(),
            d.clusters().map(LogCluster::template).collect::<Vec<_>>()
        );
        d.cluster(ids[0]).unwrap().template()
    }

    #[test]
    fn klog_lines_from_one_call_site_share_a_template() {
        let lines: Vec<String> = (0..40)
            .map(|i| {
                format!(
                    "E03{:02} {:02}:{:02}:{:02}.{:06}    {} pod_workers.go:1298] \"Error syncing pod, skipping\" err=\"failed to \\\"StartContainer\\\" for \\\"worker\\\" with CrashLoopBackOff\" pod=\"batch/report-7c9f8b6d5-{}\" podUID=\"{:08x}-8a9e-4f70-b1c2-d3e4f5a6b7c8\"",
                    11 + i / 30,
                    8 + i % 3,
                    i % 60,
                    (i * 7) % 60,
                    i * 1013,
                    1834 + i % 2,
                    ["x2kqp", "m9z7t", "q4w8e"][i % 3],
                    0x6f1d_2c3b_u32 + i as u32
                )
            })
            .collect();
        let t = one_template(&lines);
        assert!(
            t.starts_with(
                "E<MMDD> <TS> <NUM> pod_workers.go:1298] \"Error syncing pod, skipping\""
            ),
            "{t}"
        );
        assert!(t.contains("CrashLoopBackOff\""), "{t}");
        assert!(t.ends_with("podUID=\"<UUID>\""), "{t}");

        // a different call site and severity stays separate
        let mut d = drain();
        let a = d.add(&lines[0]);
        let b = d.add("W0311 08:14:09.000101    1834 reflector.go:561] k8s.io/client-go/informers/factory.go:160: failed to list *v1.Pod: Unauthorized");
        assert_ne!(a.cluster_id, b.cluster_id);
    }

    #[test]
    fn coredns_query_logs_share_one_template_errors_stay_separate() {
        let names = [
            "orders.shop.svc.cluster.local.",
            "api.github.com.shop.svc.cluster.local.",
            "sts.us-east-1.amazonaws.com.",
            "kafka-0.kafka.data.svc.cluster.local.",
        ];
        let lines: Vec<String> = (0..60)
            .map(|i| {
                format!(
                    "[INFO] 10.42.{}.{}:{} - {} \"{} IN {} udp {} false 512\" {} {} {} 0.000{}s",
                    i % 3,
                    10 + i,
                    30000 + i * 17,
                    1000 + i * 31,
                    ["A", "AAAA"][i % 2],
                    names[i % 4],
                    40 + i % 30,
                    ["NOERROR", "NXDOMAIN"][i % 2],
                    ["qr,aa,rd", "qr,rd,ra"][i % 2],
                    90 + i,
                    100 + i
                )
            })
            .collect();
        let t = one_template(&lines);
        assert!(t.starts_with("[INFO] <IP> - <NUM>"), "{t}");
        assert!(t.contains(" IN <*> udp <NUM> false <NUM>\""), "{t}");
        let mut d = drain();
        let q = d.add(&lines[0]);
        let e = d.add("[ERROR] plugin/errors: 2 api.github.com. A: read udp 10.42.0.5:41842->10.0.0.2:53: i/o timeout");
        assert_ne!(q.cluster_id, e.cluster_id);
    }

    #[test]
    fn logfmt_lines_keep_the_message_text() {
        let lines: Vec<String> = (0..30)
            .map(|i| {
                format!(
                    "time=\"2026-03-11T08:{:02}:{:02}Z\" level=error msg=\"failed to renew lease\" component=leader-election lease=kube-system/cluster-autoscaler err=\"context deadline exceeded\" duration={}.{:03}s",
                    14 + i / 60,
                    i % 60,
                    10 + i % 3,
                    i * 7
                )
            })
            .collect();
        let t = one_template(&lines);
        assert_eq!(
            t,
            "time=\"<TS>\" level=error msg=\"failed to renew lease\" component=leader-election lease=kube-system/cluster-autoscaler err=\"context deadline exceeded\" duration=<NUM>"
        );
        // a different msg with the same token count does not merge
        let mut d = drain();
        let a = d.add(&lines[0]);
        let b = d.add("time=\"2026-03-11T08:15:00Z\" level=info msg=\"successfully acquired lease now\" component=leader-election lease=kube-system/cluster-autoscaler err=\"none none none\" duration=0.001s");
        assert_ne!(a.cluster_id, b.cluster_id);
    }

    #[test]
    fn json_lines_cluster_by_structure_and_message() {
        let lines: Vec<String> = (0..50)
            .map(|i| {
                format!(
                    r#"{{"level":"info","ts":{}.{:03},"caller":"server/handler.go:88","msg":"request served","method":"GET","path":"/api/v1/items/{}","status":{},"latency_ms":{}.{}}}"#,
                    1_741_680_842 + i,
                    i * 13 % 1000,
                    1000 + i * 7,
                    [200, 200, 404][i % 3],
                    i % 40,
                    i % 10
                )
            })
            .collect();
        let t = one_template(&lines);
        assert_eq!(
            t,
            "level=info ts=<NUM> caller=server/handler.go:88 msg=request served method=GET path=<*> status=<NUM> latency_ms=<NUM>"
        );
        let mut d = drain();
        let a = d.add(&lines[0]);
        let b = d.add(r#"{"level":"error","ts":1741680842.1,"caller":"db/pool.go:41","msg":"connection refused","host":"10.0.0.7:5432"}"#);
        assert_ne!(a.cluster_id, b.cluster_id);
    }
}
