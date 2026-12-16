//! PII / secret masking with regex rules.
//!
//! Built-in presets cover the usual suspects (emails, card numbers with Luhn
//! validation, AWS keys, bearer tokens, JWTs, `password=` pairs). A `RegexSet`
//! pre-filter means clean events — the vast majority — cost one scan.

use std::borrow::Cow;

use regex::{Captures, Regex, RegexSet};
use serde::Deserialize;
use serde_json::Value;

use super::Transform;
use crate::event::LogEvent;
use crate::util::SerdeRegex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Preset {
    Email,
    CreditCard,
    AwsAccessKey,
    AwsSecretKey,
    BearerToken,
    Jwt,
    PasswordPair,
    Ipv4,
}

impl Preset {
    pub const DEFAULTS: [Preset; 7] = [
        Preset::Email,
        Preset::CreditCard,
        Preset::AwsAccessKey,
        Preset::AwsSecretKey,
        Preset::BearerToken,
        Preset::Jwt,
        Preset::PasswordPair,
    ];

    fn rule(self) -> (&'static str, &'static str, &'static str) {
        // (name, pattern, replacement)
        match self {
            Preset::Email => (
                "email",
                r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
                "[EMAIL]",
            ),
            Preset::CreditCard => ("credit_card", r"\b(?:\d[ -]?){12,18}\d\b", "[CARD]"),
            Preset::AwsAccessKey => (
                "aws_access_key",
                r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b",
                "[AWS_ACCESS_KEY]",
            ),
            Preset::AwsSecretKey => (
                "aws_secret_key",
                r#"(?i)(aws_?secret_?access_?key["']?\s*[:=]\s*["']?)[A-Za-z0-9/+=]{40}"#,
                "${1}[REDACTED]",
            ),
            Preset::BearerToken => (
                "bearer_token",
                r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*",
                "${1}[REDACTED]",
            ),
            Preset::Jwt => (
                "jwt",
                r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b",
                "[JWT]",
            ),
            Preset::PasswordPair => (
                "password_pair",
                r#"(?i)\b(password|passwd|pwd|secret|api_?key|access_?token|client_secret)(["']?\s*[:=]\s*["']?)[^\s"',;&]+"#,
                "${1}${2}[REDACTED]",
            ),
            Preset::Ipv4 => (
                "ipv4",
                r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b",
                "[IP]",
            ),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactRule {
    pub name: String,
    pub pattern: SerdeRegex,
    #[serde(default = "default_replacement")]
    pub replacement: String,
}

fn default_replacement() -> String {
    "[REDACTED]".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RedactConfig {
    pub presets: Vec<Preset>,
    pub rules: Vec<RedactRule>,
    /// Also scan every top-level string field, not just the message.
    pub all_string_fields: bool,
    /// Field *names* whose values are always replaced (case-insensitive).
    pub sensitive_keys: Vec<String>,
}

impl Default for RedactConfig {
    fn default() -> Self {
        Self {
            presets: Preset::DEFAULTS.to_vec(),
            rules: Vec::new(),
            all_string_fields: true,
            sensitive_keys: [
                "password",
                "passwd",
                "secret",
                "token",
                "api_key",
                "apikey",
                "authorization",
                "cookie",
                "set-cookie",
                "private_key",
            ]
            .map(String::from)
            .to_vec(),
        }
    }
}

struct CompiledRule {
    regex: Regex,
    replacement: String,
    luhn: bool,
}

pub struct Redact {
    set: RegexSet,
    rules: Vec<CompiledRule>,
    all_string_fields: bool,
    sensitive_keys: Vec<String>,
    redactions: u64,
}

/// Luhn checksum, so order ids and timestamps are not mistaken for card numbers.
pub fn luhn_valid(digits: &str) -> bool {
    let ds: Vec<u32> = digits.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&ds.len()) {
        return false;
    }
    let sum: u32 = ds
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            if i % 2 == 1 {
                let x = d * 2;
                if x > 9 { x - 9 } else { x }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

impl Redact {
    pub fn new(cfg: RedactConfig) -> Result<Self, regex::Error> {
        let mut rules = Vec::new();
        for p in &cfg.presets {
            let (_, pat, rep) = p.rule();
            rules.push(CompiledRule {
                regex: Regex::new(pat)?,
                replacement: rep.to_owned(),
                luhn: *p == Preset::CreditCard,
            });
        }
        for r in cfg.rules {
            rules.push(CompiledRule {
                regex: r.pattern.0,
                replacement: r.replacement,
                luhn: false,
            });
        }
        let set = RegexSet::new(rules.iter().map(|r| r.regex.as_str()))?;
        Ok(Self {
            set,
            rules,
            all_string_fields: cfg.all_string_fields,
            sensitive_keys: cfg
                .sensitive_keys
                .into_iter()
                .map(|k| k.to_ascii_lowercase())
                .collect(),
            redactions: 0,
        })
    }

    pub fn redactions(&self) -> u64 {
        self.redactions
    }

    /// Redact a string; returns `None` if nothing matched.
    pub fn redact_str(&self, s: &str) -> Option<String> {
        let hits = self.set.matches(s);
        if !hits.matched_any() {
            return None;
        }
        let mut out: Cow<'_, str> = Cow::Borrowed(s);
        let mut changed = false;
        for idx in hits.iter() {
            let rule = &self.rules[idx];
            let replaced = if rule.luhn {
                rule.regex.replace_all(&out, |c: &Captures<'_>| {
                    if luhn_valid(&c[0]) {
                        rule.replacement.clone()
                    } else {
                        c[0].to_owned()
                    }
                })
            } else {
                rule.regex.replace_all(&out, rule.replacement.as_str())
            };
            if let Cow::Owned(new) = replaced
                && new != out
            {
                out = Cow::Owned(new);
                changed = true;
            }
        }
        changed.then(|| out.into_owned())
    }
}

impl Transform for Redact {
    fn name(&self) -> &'static str {
        "redact"
    }

    fn apply(&mut self, ev: &mut LogEvent) -> bool {
        if let Some(new) = self.redact_str(&ev.message) {
            ev.message = new;
            self.redactions += 1;
        }
        for (k, v) in ev.fields.iter_mut() {
            if self
                .sensitive_keys
                .iter()
                .any(|s| k.eq_ignore_ascii_case(s))
            {
                *v = Value::String("[REDACTED]".into());
                self.redactions += 1;
                continue;
            }
            if self.all_string_fields
                && let Value::String(s) = v
                && let Some(new) = self.redact_str(s)
            {
                *s = new;
                self.redactions += 1;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redact() -> Redact {
        Redact::new(RedactConfig::default()).unwrap()
    }

    #[test]
    fn masks_builtin_secrets() {
        let r = redact();
        let cases = [
            ("contact alice@example.com now", "contact [EMAIL] now"),
            ("card 4111 1111 1111 1111 ok", "card [CARD] ok"),
            ("key AKIAIOSFODNN7EXAMPLE used", "key [AWS_ACCESS_KEY] used"),
            (
                "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "aws_secret_access_key=[REDACTED]",
            ),
            (
                "Authorization: Bearer abc.def-123",
                "Authorization: Bearer [REDACTED]",
            ),
            ("password=hunter2 user=bob", "password=[REDACTED] user=bob"),
            (
                "tok eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl end",
                "tok [JWT] end",
            ),
        ];
        for (input, want) in cases {
            assert_eq!(r.redact_str(input).as_deref(), Some(want), "input: {input}");
        }
    }

    #[test]
    fn luhn_avoids_false_positives() {
        let r = redact();
        assert!(luhn_valid("4111111111111111"));
        assert!(!luhn_valid("4111111111111112"));
        assert_eq!(r.redact_str("order 1234567890123456 shipped"), None);
        assert_eq!(r.redact_str("nothing to see here"), None);
    }

    #[test]
    fn redacts_fields_and_sensitive_keys() {
        let mut r = Redact::new(RedactConfig {
            presets: vec![Preset::Email, Preset::Ipv4],
            rules: vec![RedactRule {
                name: "ssn".into(),
                pattern: SerdeRegex::new(r"\b\d{3}-\d{2}-\d{4}\b").unwrap(),
                replacement: "[SSN]".into(),
            }],
            ..RedactConfig::default()
        })
        .unwrap();
        let mut ev = LogEvent::new("login from 10.1.2.3 ssn 123-45-6789")
            .with_field("user", "bob@example.com")
            .with_field("Authorization", "Basic Ym9iOnNlY3JldA==");
        r.apply(&mut ev);
        assert_eq!(ev.message, "login from [IP] ssn [SSN]");
        assert_eq!(ev.fields["user"], "[EMAIL]");
        assert_eq!(ev.fields["Authorization"], "[REDACTED]");
        assert_eq!(r.redactions(), 3);
    }
}
