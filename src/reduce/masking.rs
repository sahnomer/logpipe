//! Variable masking and tokenisation for template mining.
//!
//! Drain clusters on token sequences, so high-cardinality values (request ids,
//! IPs, durations…) must be replaced by stable placeholders first; otherwise every
//! message becomes its own template. The built-in maskers are hand-written byte
//! classifiers (no regex on the hot path); user-defined regex maskers run on the
//! whole message before tokenisation, the same model drain3 uses.

use std::borrow::Cow;

use regex::Regex;
use serde::Deserialize;

use crate::util::SerdeRegex;

pub const MASK_NUM: &str = "<NUM>";
pub const MASK_IP: &str = "<IP>";
pub const MASK_UUID: &str = "<UUID>";
pub const MASK_HEX: &str = "<HEX>";
pub const MASK_TS: &str = "<TS>";

/// A user-defined masking rule: every match of `regex` becomes `mask`.
#[derive(Debug, Clone, Deserialize)]
pub struct MaskingRule {
    pub regex: SerdeRegex,
    pub mask: String,
}

#[derive(Debug, Clone, Default)]
pub struct Masker {
    custom: Vec<(Regex, String)>,
}

/// Characters stripped from token edges before classification, then re-attached.
fn is_edge_punct(c: char) -> bool {
    matches!(
        c,
        '[' | ']' | '(' | ')' | '{' | '}' | '<' | '>' | ',' | ';' | '"' | '\'' | '`' | '!' | '?'
    ) || c == ':'
        || c == '.'
        || c == '\\'
}

impl Masker {
    pub fn new(rules: &[MaskingRule]) -> Self {
        Self {
            custom: rules
                .iter()
                .map(|r| (r.regex.0.clone(), r.mask.clone()))
                .collect(),
        }
    }

    /// Apply user regex rules to the full message.
    pub fn preprocess<'a>(&self, message: &'a str) -> Cow<'a, str> {
        let mut out = Cow::Borrowed(message);
        for (re, mask) in &self.custom {
            if let Cow::Owned(s) = re.replace_all(&out, mask.as_str()) {
                out = Cow::Owned(s);
            }
        }
        out
    }

    /// Split a message into raw (unmasked) tokens: whitespace-delimited, or
    /// `key=value` pairs for a JSON object message (see [`json_tokens`]).
    /// [`Masker::tokenize`] masks exactly these tokens one-to-one, so raw and
    /// masked token lists align by position.
    pub fn split<'a>(&self, message: &'a str) -> Vec<Cow<'a, str>> {
        if let Some(tokens) = json_tokens(message) {
            return tokens.into_iter().map(Cow::Owned).collect();
        }
        message
            .split_ascii_whitespace()
            .map(Cow::Borrowed)
            .collect()
    }

    /// Split (as [`Masker::split`]) and mask each token. A klog header
    /// (`E1204 10:06:03.879575 …`) keeps its severity letter but not the date.
    pub fn tokenize<'a>(&self, message: &'a str) -> Vec<Cow<'a, str>> {
        if let Some(tokens) = json_tokens(message) {
            return tokens
                .into_iter()
                .map(|t| Cow::Owned(mask_token(&t).into_owned()))
                .collect();
        }
        let mut out: Vec<Cow<'a, str>> = message.split_ascii_whitespace().map(mask_token).collect();
        if let Some(first) = out.first_mut()
            && let Some(mask) = klog_header_mask(message)
        {
            *first = Cow::Borrowed(mask);
        }
        out
    }
}

/// klog's `Lmmdd hh:mm:ss.uuuuuu threadid file:line] msg` header: returns the
/// mask for the first token (`E<MMDD>`), so templates survive a date change.
pub fn klog_header_mask(message: &str) -> Option<&'static str> {
    let b = message.as_bytes();
    if b.len() < 15 || b[5] != b' ' || !b[1..5].iter().all(u8::is_ascii_digit) {
        return None;
    }
    // second token must be a clock time
    let rest = message[6..].trim_start();
    let time = rest.split_ascii_whitespace().next()?;
    if !is_clock_time(time.as_bytes()) {
        return None;
    }
    Some(match b[0] {
        b'I' => "I<MMDD>",
        b'W' => "W<MMDD>",
        b'E' => "E<MMDD>",
        b'F' => "F<MMDD>",
        _ => return None,
    })
}

/// Flatten a single-line JSON object message into `key=value` tokens
/// (`{"level":"info","msg":"request served","status":200}` →
/// `level=info msg=request served status=200`). Nested objects use dotted keys;
/// string values with spaces continue as separate tokens; arrays become
/// `key=[…]`. Without this a compact JSON line is one giant token and every
/// line becomes its own template.
pub fn json_tokens(message: &str) -> Option<Vec<String>> {
    let t = message.trim();
    if !(t.len() > 2 && t.starts_with('{') && t.ends_with('}')) {
        return None;
    }
    let serde_json::Value::Object(map) = serde_json::from_str::<serde_json::Value>(t).ok()? else {
        return None;
    };
    let mut out = Vec::with_capacity(map.len() + 4);
    flatten_json("", &map, &mut out);
    Some(out)
}

fn flatten_json(
    prefix: &str,
    map: &serde_json::Map<String, serde_json::Value>,
    out: &mut Vec<String>,
) {
    use serde_json::Value;
    for (k, v) in map {
        let key = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}.{k}")
        };
        match v {
            Value::Object(inner) if !inner.is_empty() => flatten_json(&key, inner, out),
            Value::Object(_) => out.push(format!("{key}={{}}")),
            Value::Array(_) => out.push(format!("{key}=[…]")),
            Value::String(s) => {
                let mut words = s.split_ascii_whitespace();
                out.push(format!("{key}={}", words.next().unwrap_or("")));
                out.extend(words.map(str::to_owned));
            }
            other => out.push(format!("{key}={other}")),
        }
    }
}

/// Mask one whitespace-delimited token.
pub fn mask_token(token: &str) -> Cow<'_, str> {
    if !token.bytes().any(|b| b.is_ascii_digit()) {
        return Cow::Borrowed(token);
    }
    // Classify the token without surrounding punctuation: `(123ms)` -> `(<NUM>)`,
    // `10.0.3.17:8080:` -> `<IP>:`.
    let core = token.trim_matches(is_edge_punct);
    if let Some(m) = classify(core) {
        if core.len() == token.len() {
            return Cow::Borrowed(m);
        }
        let start = offset_in(token, core);
        let (pre, post) = (&token[..start], &token[start + core.len()..]);
        return Cow::Owned(format!("{pre}{m}{post}"));
    }
    // key=value / key:value -> key=<NUM>
    if let Some(pos) = core.find(['=', ':']) {
        let (key, rest) = core.split_at(pos);
        let value = &rest[1..];
        if rest.starts_with(':') && is_source_file(key) && value.bytes().all(|b| b.is_ascii_digit())
        {
            // `kubelet_volumes.go:263` is a code location, not a variable
            return Cow::Borrowed(token);
        }
        if !key.is_empty() && !value.is_empty() && !key.bytes().any(|b| b.is_ascii_digit()) {
            let masked = mask_token(value);
            if masked != value {
                let start = offset_in(token, core);
                let (pre, post) = (&token[..start], &token[start + core.len()..]);
                return Cow::Owned(format!("{pre}{key}{}{masked}{post}", &rest[..1]));
            }
        }
    }
    // ids embedded in paths and names: /var/lib/kubelet/pods/<UUID>/volumes, pvc-<UUID>
    if let Some(masked) = mask_embedded_uuids(token) {
        return Cow::Owned(masked);
    }
    Cow::Borrowed(token)
}

const SOURCE_EXTENSIONS: [&str; 12] = [
    ".go", ".py", ".java", ".rs", ".js", ".ts", ".rb", ".c", ".cc", ".cpp", ".kt", ".scala",
];

fn is_source_file(key: &str) -> bool {
    key.len() > 3 && SOURCE_EXTENSIONS.iter().any(|ext| key.ends_with(ext))
}

/// Replace every UUID inside a longer token with `<UUID>`.
fn mask_embedded_uuids(token: &str) -> Option<String> {
    let b = token.as_bytes();
    if b.len() < 37 || !token.contains('-') {
        return None;
    }
    let mut out: Option<String> = None;
    let mut last = 0;
    let mut i = 0;
    while i + 36 <= b.len() {
        let boundary_before = i == 0 || !b[i - 1].is_ascii_alphanumeric();
        let boundary_after = i + 36 == b.len() || !b[i + 36].is_ascii_alphanumeric();
        if boundary_before && boundary_after && is_uuid(&b[i..i + 36]) {
            let o = out.get_or_insert_with(|| String::with_capacity(token.len()));
            o.push_str(&token[last..i]);
            o.push_str(MASK_UUID);
            last = i + 36;
            i += 36;
        } else {
            i += 1;
        }
    }
    out.map(|mut o| {
        o.push_str(&token[last..]);
        o
    })
}

/// Byte offset of `sub` (a subslice of `s`) within `s`.
fn offset_in(s: &str, sub: &str) -> usize {
    sub.as_ptr() as usize - s.as_ptr() as usize
}

/// Classify a bare token (no surrounding punctuation) into a mask, if any.
pub fn classify(t: &str) -> Option<&'static str> {
    let b = t.as_bytes();
    if b.is_empty() {
        return None;
    }
    if is_uuid(b) {
        return Some(MASK_UUID);
    }
    if is_ipv4(t) || is_ipv6(t) {
        return Some(MASK_IP);
    }
    if is_iso_timestamp(b) || is_clf_timestamp(b) || is_clock_time(b) {
        return Some(MASK_TS);
    }
    if is_numeric(b) {
        return Some(MASK_NUM);
    }
    if is_hex(b) {
        return Some(MASK_HEX);
    }
    None
}

fn is_uuid(b: &[u8]) -> bool {
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

fn is_ipv4(t: &str) -> bool {
    // optional :port suffix
    let host = match t.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|c| c.is_ascii_digit()) => h,
        _ => t,
    };
    let mut parts = 0;
    for p in host.split('.') {
        parts += 1;
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|c| c.is_ascii_digit()) {
            return false;
        }
        if p.parse::<u16>().map_or(true, |v| v > 255) {
            return false;
        }
    }
    parts == 4
}

fn is_ipv6(t: &str) -> bool {
    // `[2001:db8::1]:53` (edge `[` already stripped) or `2001:db8::1]`
    if let Some((addr, port)) = t.rsplit_once("]:") {
        return port.bytes().all(|c| c.is_ascii_digit()) && is_ipv6(addr.trim_start_matches('['));
    }
    let t = t.trim_start_matches('[').trim_end_matches(']');
    let colons = t.bytes().filter(|&c| c == b':').count();
    if !(2..=7).contains(&colons) || t.len() < 3 {
        return false;
    }
    let all_hex = t.bytes().all(|c| c.is_ascii_hexdigit() || c == b':');
    // Distinguish from clock times (`10:00:01`): require `::` or a hex letter.
    all_hex && (t.contains("::") || t.bytes().any(|c| c.is_ascii_alphabetic()))
}

fn is_iso_timestamp(b: &[u8]) -> bool {
    // 2026-12-10, 2026-12-10T10:00:00.123Z, 2026-12-10T10:00:00+01:00
    b.len() >= 10
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
        && b[10..].iter().all(|&c| {
            c.is_ascii_digit() || matches!(c, b'T' | b'Z' | b':' | b'.' | b'+' | b'-' | b'_')
        })
}

/// Clock time `10:06:03`, `10:06:03.879575` (klog, syslog, many app formats).
fn is_clock_time(b: &[u8]) -> bool {
    b.len() >= 8
        && b[..2].iter().all(u8::is_ascii_digit)
        && b[2] == b':'
        && b[3..5].iter().all(u8::is_ascii_digit)
        && b[5] == b':'
        && b[6..8].iter().all(u8::is_ascii_digit)
        && (b.len() == 8
            || (b[8] == b'.' || b[8] == b',')
                && b.len() > 9
                && b[9..].iter().all(u8::is_ascii_digit))
}

/// nginx/Apache `$time_local`: `01/Dec/2026:10:00:01`.
fn is_clf_timestamp(b: &[u8]) -> bool {
    b.len() == 20
        && b[..2].iter().all(u8::is_ascii_digit)
        && b[2] == b'/'
        && b[3..6].iter().all(u8::is_ascii_alphabetic)
        && b[6] == b'/'
        && b[7..11].iter().all(u8::is_ascii_digit)
        && b[11] == b':'
        && b[12..].iter().all(|&c| c.is_ascii_digit() || c == b':')
}

/// Numbers, decimals, times, versions-as-numbers, plus common unit suffixes
/// (`200ms`, `3.5s`, `512MiB`, `99%`, `1.2k`).
fn is_numeric(b: &[u8]) -> bool {
    let mut end = b.len();
    // strip unit suffix (letters or %) of up to 3 chars
    let mut suffix = 0;
    while end > 0 && suffix < 3 && (b[end - 1].is_ascii_alphabetic() || b[end - 1] == b'%') {
        end -= 1;
        suffix += 1;
    }
    if end > 0 && suffix > 0 && end < b.len() && b[end..].iter().any(|c| c.is_ascii_alphabetic()) {
        // only accept known-looking unit suffixes
        let unit = &b[end..];
        let ok = matches!(
            unit.to_ascii_lowercase().as_slice(),
            b"ms"
                | b"s"
                | b"us"
                | b"ns"
                | b"m"
                | b"h"
                | b"d"
                | b"b"
                | b"kb"
                | b"mb"
                | b"gb"
                | b"tb"
                | b"k"
                | b"x"
                | b"kib"
                | b"mib"
                | b"gib"
                | b"rps"
        );
        if !ok {
            return false;
        }
    }
    let core = &b[..end];
    if core.is_empty() {
        return false;
    }
    let start = usize::from(matches!(core[0], b'-' | b'+'));
    let digits = &core[start..];
    !digits.is_empty()
        && digits[0].is_ascii_digit()
        && digits
            .iter()
            .all(|&c| c.is_ascii_digit() || matches!(c, b'.' | b',' | b':' | b'/' | b'_'))
}

fn is_hex(b: &[u8]) -> bool {
    let digits = if b.len() > 2 && (b.starts_with(b"0x") || b.starts_with(b"0X")) {
        return b[2..].iter().all(u8::is_ascii_hexdigit);
    } else {
        b
    };
    digits.len() >= 8
        && digits.iter().all(u8::is_ascii_hexdigit)
        && digits.iter().any(u8::is_ascii_digit)
        && digits.iter().any(|c| c.is_ascii_alphabetic())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toks(s: &str) -> Vec<String> {
        Masker::default()
            .tokenize(s)
            .into_iter()
            .map(Cow::into_owned)
            .collect()
    }

    #[test]
    fn classifies_common_variables() {
        assert_eq!(classify("12345"), Some(MASK_NUM));
        assert_eq!(classify("-3.25"), Some(MASK_NUM));
        assert_eq!(classify("200ms"), Some(MASK_NUM));
        assert_eq!(classify("512MiB"), Some(MASK_NUM));
        assert_eq!(classify("10:00:01"), Some(MASK_TS));
        assert_eq!(classify("10:06:03.879575"), Some(MASK_TS));
        assert_eq!(classify("2001:db8::1]:53214"), Some(MASK_IP));
        assert_eq!(classify("10.0.12.34"), Some(MASK_IP));
        assert_eq!(classify("10.0.12.34:8080"), Some(MASK_IP));
        assert_eq!(classify("fe80::1ff:fe23:4567:890a"), Some(MASK_IP));
        assert_eq!(
            classify("3f2b8c1e-9a4d-4c3b-8e2f-1a2b3c4d5e6f"),
            Some(MASK_UUID)
        );
        assert_eq!(classify("0xdeadbeef"), Some(MASK_HEX));
        assert_eq!(classify("9f86d081884c7d65"), Some(MASK_HEX));
        assert_eq!(classify("2026-12-10T10:00:00.123Z"), Some(MASK_TS));
        assert_eq!(classify("v1.2.3"), None);
        assert_eq!(classify("deadbeef"), None, "no digits: probably a word");
        assert_eq!(classify("http2"), None);
        assert_eq!(
            classify("300.1.1.1"),
            Some(MASK_NUM),
            "not an IP, but numeric"
        );
    }

    #[test]
    fn masks_punctuated_and_kv_tokens() {
        assert_eq!(
            toks("took (123ms) user_id=42 ip=10.1.2.3, status:500"),
            vec![
                "took",
                "(<NUM>)",
                "user_id=<NUM>",
                "ip=<IP>,",
                "status:<NUM>"
            ]
        );
        assert_eq!(toks("[2026-12-10T10:00:00Z]"), vec!["[<TS>]"]);
        assert_eq!(toks("plain words only"), vec!["plain", "words", "only"]);
        assert_eq!(toks("attempt=3/5"), vec!["attempt=<NUM>"]);
        assert_eq!(
            toks("tcp 10.0.3.17:8080: refused"),
            vec!["tcp", "<IP>:", "refused"]
        );
        assert_eq!(
            toks("[01/Dec/2026:10:00:01 +0000]"),
            vec!["[<TS>", "<NUM>]"]
        );
    }

    #[test]
    fn custom_rules_run_before_tokenisation() {
        let rules = vec![MaskingRule {
            regex: SerdeRegex(Regex::new(r"order-[A-Z]+").unwrap()),
            mask: "<ORDER>".into(),
        }];
        let m = Masker::new(&rules);
        let pre = m.preprocess("shipped order-ABC now");
        assert_eq!(m.tokenize(&pre), vec!["shipped", "<ORDER>", "now"]);
    }

    #[test]
    fn klog_header_keeps_severity_drops_date_and_keeps_code_location() {
        let t = toks(
            "E0311 08:14:05.442817    1834 pod_workers.go:1298] \"Error syncing pod, skipping\" podUID=\"6f1d2c3b-8a9e-4f70-b1c2-d3e4f5a6b7c8\"",
        );
        assert_eq!(
            &t[..4],
            ["E<MMDD>", "<TS>", "<NUM>", "pod_workers.go:1298]"]
        );
        assert_eq!(t.last().unwrap(), "podUID=\"<UUID>\"");
        assert_eq!(toks("I1231 23:59:59.000001 1 x.go:1] ok")[0], "I<MMDD>");
        // not a klog header: an error code followed by words
        assert_eq!(toks("E1001 invalid merchant")[0], "E1001");
    }

    #[test]
    fn escaped_quotes_and_embedded_ids_are_masked() {
        assert_eq!(
            toks(r#"pod \"6f1d2c3b-8a9e-4f70-b1c2-d3e4f5a6b7c8\" found"#),
            vec!["pod", r#"\"<UUID>\""#, "found"]
        );
        assert_eq!(
            toks(
                "/var/lib/kubelet/pods/6f1d2c3b-8a9e-4f70-b1c2-d3e4f5a6b7c8/volumes/kubernetes.io~csi/pvc-0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0/mount"
            ),
            vec!["/var/lib/kubelet/pods/<UUID>/volumes/kubernetes.io~csi/pvc-<UUID>/mount"]
        );
    }

    #[test]
    fn coredns_query_log_tokens() {
        let t = toks(
            "[INFO] 10.42.1.9:41230 - 58812 \"AAAA IN api.github.com.shop.svc.cluster.local. udp 61 false 512\" NXDOMAIN qr,aa,rd 154 0.000098s",
        );
        assert_eq!(
            t,
            vec![
                "[INFO]",
                "<IP>",
                "-",
                "<NUM>",
                "\"AAAA",
                "IN",
                "api.github.com.shop.svc.cluster.local.",
                "udp",
                "<NUM>",
                "false",
                "<NUM>\"",
                "NXDOMAIN",
                "qr,aa,rd",
                "<NUM>",
                "<NUM>"
            ]
        );
        assert_eq!(toks("[2001:db8::17]:40112 -")[0], "[<IP>");
    }

    #[test]
    fn logfmt_tokens() {
        assert_eq!(
            toks(
                "time=\"2026-03-11T08:14:02Z\" level=error msg=\"failed to renew lease\" duration=10.002s upstream=10.0.3.4:8080"
            ),
            vec![
                "time=\"<TS>\"",
                "level=error",
                "msg=\"failed",
                "to",
                "renew",
                "lease\"",
                "duration=<NUM>",
                "upstream=<IP>"
            ]
        );
    }

    #[test]
    fn json_messages_are_flattened_into_key_value_tokens() {
        let line = r#"{"level":"info","ts":1741680842.512,"caller":"server/handler.go:88","msg":"request served","http":{"method":"GET","status":200},"tags":["a","b"],"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"}"#;
        assert_eq!(
            toks(line),
            vec![
                "level=info",
                "ts=<NUM>",
                "caller=server/handler.go:88",
                "msg=request",
                "served",
                "http.method=GET",
                "http.status=<NUM>",
                "tags=[…]",
                "trace_id=<HEX>"
            ]
        );
        // raw split aligns one-to-one with the masked tokens
        let m = Masker::default();
        assert_eq!(m.split(line).len(), m.tokenize(line).len());
        assert_eq!(m.split(line)[1], "ts=1741680842.512");
        // not JSON: plain whitespace split
        assert_eq!(toks("{not json}"), vec!["{not", "json}"]);
    }
}
