//! Deterministic fixture generator for `scenarios/observability/log-volume-explosion`.
//!
//! Symptom shared by every variant: log ingestion volume (and the CloudWatch /
//! Loki bill) jumps ~5–10× after minute 5. The root causes differ:
//!
//! | variant                  | root_cause_category       | dominant template                              |
//! |--------------------------|---------------------------|------------------------------------------------|
//! | `debug-left-on`          | `debug-logging-enabled`   | `cache lookup key=user:<NUM> hit=<*> …`        |
//! | `retry-storm`            | `retry-storm`             | `retrying request to inventory-service …`      |
//! | `healthcheck-noise`      | `healthcheck-noise`       | `… "GET /healthz HTTP/1.1" … "kube-probe/1.29"` |
//! | `stacktrace-per-request` | `stacktrace-per-request`  | `Unhandled exception processing POST …`        |
//!
//! Regenerate with `scripts/gen-scenario-fixtures.sh`.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use super::{BROWSER_UAS, JAVA_FRAMES, Rng, clf_time};

/// 2026-12-01T10:00:00Z.
pub const BASE_TS: i64 = 1_796_119_200;
pub const DURATION_SECS: i64 = 15 * 60;
pub const INCIDENT_AT_SECS: i64 = 5 * 60;

pub const SCENARIO_ID: &str = "log-volume-explosion";
pub const VARIANTS: [&str; 4] = [
    "debug-left-on",
    "retry-storm",
    "healthcheck-noise",
    "stacktrace-per-request",
];

#[derive(Debug, Clone)]
pub struct Fixture {
    pub variant: &'static str,
    pub logs: Vec<Value>,
    pub metrics: Value,
    pub expected: Value,
}

impl Fixture {
    pub fn logs_jsonl(&self) -> String {
        let mut s = String::new();
        for l in &self.logs {
            s.push_str(&serde_json::to_string(l).expect("serialisable"));
            s.push('\n');
        }
        s
    }
}

pub fn generate(variant: &str) -> Option<Fixture> {
    let (variant, build): (&'static str, fn(&mut Gen)) = match variant {
        "debug-left-on" => (VARIANTS[0], debug_left_on),
        "retry-storm" => (VARIANTS[1], retry_storm),
        "healthcheck-noise" => (VARIANTS[2], healthcheck_noise),
        "stacktrace-per-request" => (VARIANTS[3], stacktrace_per_request),
        _ => return None,
    };
    let mut g = Gen {
        rng: Rng::new(0x5eed ^ crate::util::fnv1a64(variant.as_bytes())),
        logs: Vec::new(),
        extra_series: Vec::new(),
        source: String::new(),
    };
    build(&mut g);
    g.logs.sort_by_key(|(ms, _)| *ms);
    let logs: Vec<Value> = g.logs.into_iter().map(|(_, v)| v).collect();
    let metrics = ingestion_metrics(&logs, &g.source, g.extra_series);
    let expected = expected(variant);
    Some(Fixture {
        variant,
        logs,
        metrics,
        expected,
    })
}

struct Gen {
    rng: Rng,
    logs: Vec<(i64, Value)>,
    extra_series: Vec<Value>,
    source: String,
}

impl Gen {
    fn ts(ms: i64) -> String {
        DateTime::<Utc>::from_timestamp_millis(BASE_TS * 1000 + ms)
            .expect("valid")
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    }

    fn push(&mut self, ms: i64, level: &str, message: String, extra: &[(&str, Value)]) {
        let mut obj = serde_json::Map::new();
        obj.insert("ts".into(), Self::ts(ms).into());
        obj.insert("source".into(), self.source.clone().into());
        obj.insert("level".into(), level.into());
        obj.insert("message".into(), message.into());
        for (k, v) in extra {
            obj.insert((*k).into(), v.clone());
        }
        self.logs.push((ms, Value::Object(obj)));
    }

    /// Call `f(ms)` at a Poisson-ish rate of `per_sec` events between `from` and `to` seconds.
    fn every(&mut self, from: i64, to: i64, per_sec: f64, mut f: impl FnMut(&mut Self, i64)) {
        let mut acc = 0.0;
        for s in from..to {
            acc += per_sec * (0.5 + self.rng.f64());
            while acc >= 1.0 {
                acc -= 1.0;
                let ms = s * 1000 + self.rng.below(1000) as i64;
                f(self, ms);
            }
        }
    }

    fn series(&mut self, name: &str, labels: Value, f: impl Fn(i64) -> f64) {
        let points: Vec<Value> = (0..DURATION_SECS / 60)
            .map(|m| {
                let v = f(m * 60);
                if v.fract() == 0.0 {
                    json!([BASE_TS + m * 60, v as i64])
                } else {
                    json!([BASE_TS + m * 60, v])
                }
            })
            .collect();
        self.extra_series
            .push(json!({"name": name, "labels": labels, "points": points}));
    }
}

fn ms_ts(ms: i64) -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp_millis(BASE_TS * 1000 + ms).expect("valid")
}

// ---------------------------------------------------------------------------

fn debug_left_on(g: &mut Gen) {
    g.source = "shop/payments-api-6d8f9c7b4-k2x9p/app".into();
    g.every(0, DURATION_SECS, 0.6, |g, ms| {
        let r = &mut g.rng;
        let msg = match r.weighted(&[5, 3, 1]) {
            0 => format!(
                "POST /v1/payments 201 {}ms payment_id={}",
                r.range(20, 180),
                r.uuid()
            ),
            1 => format!(
                "payment {} captured amount={}.{:02} currency=EUR psp=adyen",
                r.uuid(),
                r.range(5, 500),
                r.below(100)
            ),
            _ => format!(
                "settlement batch {} flushed records={}",
                r.range(1000, 9999),
                r.range(10, 400)
            ),
        };
        g.push(ms, "info", msg, &[]);
    });
    // red herring: pre-existing, low-volume slow query warnings
    g.every(0, DURATION_SECS, 0.02, |g, ms| {
        let d = g.rng.range(800, 2400);
        g.push(
            ms,
            "warn",
            format!("slow query detected duration={d}ms table=payments"),
            &[],
        );
    });
    let at = INCIDENT_AT_SECS * 1000;
    g.push(
        at,
        "info",
        "starting payments-api version=2.8.0 commit=4f1c2ab log_level=debug".into(),
        &[],
    );
    g.push(
        at + 15,
        "info",
        "configuration loaded profile=production LOG_LEVEL=debug db_pool_size=20".into(),
        &[],
    );
    g.every(INCIDENT_AT_SECS, DURATION_SECS, 5.0, |g, ms| {
        let r = &mut g.rng;
        let msg = match r.weighted(&[55, 15, 15, 15]) {
            0 => format!(
                "cache lookup key=user:{} hit={} latency_us={}",
                r.range(1, 500_000),
                r.chance(0.8),
                r.range(20, 900)
            ),
            1 => format!(
                "SQL query executed: SELECT * FROM payments WHERE id = $1 params=[{}] rows=1 took {}ms",
                r.uuid(),
                r.range(1, 30)
            ),
            2 => format!(
                "outgoing HTTP request method=POST url=https://psp.example.com/v1/charges status=200 duration={}ms",
                r.range(40, 400)
            ),
            _ => format!(
                "serialized response body bytes={} content_type=application/json",
                r.range(200, 9000)
            ),
        };
        g.push(ms, "debug", msg, &[]);
    });
    g.series(
        "app_log_level_enabled",
        json!({"namespace": "shop", "deployment": "payments-api", "level": "debug"}),
        |s| f64::from(u8::from(s >= INCIDENT_AT_SECS)),
    );
}

fn retry_storm(g: &mut Gen) {
    g.source = "shop/checkout-api-5b7c9d8f6-t7r2w/app".into();
    const REFUSED: &str = "error=\"dial tcp 10.0.3.17:8080: connect: connection refused\"";
    g.every(0, DURATION_SECS, 0.7, |g, ms| {
        let r = &mut g.rng;
        let order = r.range(100_000, 999_999);
        let msg = if r.chance(0.55) {
            format!(
                "POST /api/v1/checkout 200 {}ms order={order}",
                r.range(40, 300)
            )
        } else {
            format!(
                "reserved {} items in inventory-service for order {order}",
                r.range(1, 6)
            )
        };
        g.push(ms, "info", msg, &[]);
    });
    // baseline: rare transient retry -> gives the spike detector a baseline
    g.every(0, INCIDENT_AT_SECS, 0.012, |g, ms| {
        g.push(
            ms,
            "info",
            format!("retrying request to inventory-service attempt=1/5 backoff=100ms {REFUSED}"),
            &[],
        );
    });
    // red herring: certificate expiry warning, unrelated to the incident
    g.every(0, DURATION_SECS, 0.006, |g, ms| {
        g.push(
            ms,
            "warn",
            "TLS certificate for payments.internal.example.com expires in 25 days".into(),
            &[],
        );
    });
    g.push(
        INCIDENT_AT_SECS * 1000 - 2000,
        "info",
        "inventory-sync: starting reconciliation run".into(),
        &[],
    );
    // incident: inventory-service down. Each checkout: 3 rounds x 4 client retries, then fails.
    g.every(INCIDENT_AT_SECS, DURATION_SECS, 0.38, |g, ms| {
        let order = g.rng.range(100_000, 999_999);
        let mut t = ms;
        for round in 1..=3 {
            for attempt in 1..=4 {
                let backoff = 100u64 << (attempt - 1);
                t += backoff as i64 + g.rng.range(1, 20) as i64;
                g.push(
                    t,
                    "info",
                    format!(
                        "retrying request to inventory-service attempt={attempt}/5 backoff={backoff}ms {REFUSED}"
                    ),
                    &[("order_id", order.into()), ("retry_round", round.into())],
                );
            }
        }
        g.push(
            t + 5,
            "error",
            format!("checkout failed for order {order}: inventory-service unavailable after 12 attempts"),
            &[("order_id", order.into())],
        );
    });
    // background sync job retries continuously too
    g.every(INCIDENT_AT_SECS, DURATION_SECS, 1.2, |g, ms| {
        let attempt = g.rng.range(1, 5);
        let backoff = 100u64 << (attempt - 1);
        g.push(
            ms,
            "info",
            format!("retrying request to inventory-service attempt={attempt}/5 backoff={backoff}ms {REFUSED}"),
            &[("job", "inventory-sync".into())],
        );
    });
    g.series(
        "up",
        json!({"job": "inventory-service", "namespace": "shop"}),
        |s| f64::from(u8::from(s < INCIDENT_AT_SECS)),
    );
    g.series(
        "http_client_requests_per_second",
        json!({"client": "checkout-api", "target": "inventory-service"}),
        |s| if s < INCIDENT_AT_SECS { 0.4 } else { 5.0 },
    );
}

fn healthcheck_noise(g: &mut Gen) {
    g.source = "shop/storefront-5f7d8c9b6-m4n7k/nginx".into();
    g.every(0, DURATION_SECS, 0.9, |g, ms| {
        let r = &mut g.rng;
        let path = match r.weighted(&[4, 2, 1, 1, 2]) {
            0 => format!("/products/{}", r.range(1000, 99_999)),
            1 => "/".to_owned(),
            2 => "/cart".to_owned(),
            3 => "/checkout".to_owned(),
            _ => format!("/static/js/app.{}.js", r.hex(8)),
        };
        let status = *r.pick(&[200, 200, 200, 200, 200, 200, 304, 301, 404, 200]);
        let status = if r.chance(0.004) { 502 } else { status };
        let level = match status {
            500.. => "error",
            400.. => "warn",
            _ => "info",
        };
        let msg = format!(
            "{} - - [{}] \"GET {path} HTTP/1.1\" {status} {} \"https://shop.example.com/\" \"{}\"",
            r.ipv4("10.0"),
            clf_time(ms_ts(ms)),
            r.range(300, 120_000),
            r.pick(BROWSER_UAS)
        );
        g.push(ms, level, msg, &[]);
    });
    let probe = |g: &mut Gen, ms: i64, path: &str, ua: &str, ip_prefix: &str| {
        let ip = g.rng.ipv4(ip_prefix);
        let bytes = if path == "/health" { 15 } else { 2 };
        let msg = format!(
            "{ip} - - [{}] \"GET {path} HTTP/1.1\" 200 {bytes} \"-\" \"{ua}\"",
            clf_time(ms_ts(ms))
        );
        g.push(ms, "info", msg, &[]);
    };
    // before: liveness+readiness every 10s; ALB health every 30s
    g.every(0, INCIDENT_AT_SECS, 0.2, |g, ms| {
        probe(g, ms, "/healthz", "kube-probe/1.29", "10.0")
    });
    g.every(0, INCIDENT_AT_SECS, 0.033, |g, ms| {
        probe(g, ms, "/health", "ELB-HealthChecker/2.0", "10.0")
    });
    // after a Helm upgrade: probes every 1s (liveness+readiness+startup) + new ALB target groups
    g.every(INCIDENT_AT_SECS, DURATION_SECS, 3.2, |g, ms| {
        probe(g, ms, "/healthz", "kube-probe/1.29", "10.0")
    });
    g.every(INCIDENT_AT_SECS, DURATION_SECS, 0.8, |g, ms| {
        probe(g, ms, "/health", "ELB-HealthChecker/2.0", "10.0")
    });
    g.series(
        "kube_pod_container_probe_period_seconds",
        json!({"namespace": "shop", "pod": "storefront-5f7d8c9b6-m4n7k", "probe": "liveness"}),
        |s| if s < INCIDENT_AT_SECS { 10.0 } else { 1.0 },
    );
}

fn stacktrace_per_request(g: &mut Gen) {
    g.source = "shop/orders-api-7f6d5c4b3-p9z8y/app".into();
    g.every(0, DURATION_SECS, 0.95, |g, ms| {
        let r = &mut g.rng;
        let msg = match r.weighted(&[4, 4, 1]) {
            0 => format!(
                "Completed POST /api/v1/orders in {}ms status=201 order_id={}",
                r.range(30, 250),
                r.range(100_000, 999_999)
            ),
            1 => format!(
                "Completed GET /api/v1/orders/{} in {}ms status=200",
                r.range(100_000, 999_999),
                r.range(5, 60)
            ),
            _ => format!(
                "Kafka producer flushed {} records to topic orders.v1 partition={}",
                r.range(1, 50),
                r.below(12)
            ),
        };
        g.push(
            ms,
            "info",
            msg,
            &[("logger", "c.e.orders.web.RequestLogger".into())],
        );
    });
    g.push(
        INCIDENT_AT_SECS * 1000 - 30_000,
        "info",
        "Started OrdersApplication in 6.42 seconds (process running for 7.1) version=3.4.0".into(),
        &[("logger", "c.e.orders.OrdersApplication".into())],
    );
    let header = "java.lang.NullPointerException: Cannot invoke \"com.example.orders.model.Address.getCountry()\" because the return value of \"com.example.orders.model.Customer.getAddress()\" is null";
    let mut frames = String::from(
        "\tat com.example.orders.tax.TaxCalculator.rateFor(TaxCalculator.java:42)\n\tat com.example.orders.service.OrderService.price(OrderService.java:118)\n\tat com.example.orders.service.OrderService.create(OrderService.java:77)\n",
    );
    for f in JAVA_FRAMES.iter().skip(1) {
        frames.push_str("\tat ");
        frames.push_str(f);
        frames.push('\n');
    }
    g.every(INCIDENT_AT_SECS, DURATION_SECS, 0.45, |g, ms| {
        let req = g.rng.uuid();
        let trace = format!("{header}\n{frames}");
        g.push(
            ms,
            "error",
            format!("Unhandled exception processing POST /api/v1/orders request_id={req}"),
            &[
                ("logger", "o.a.c.c.C.[.[.[/].[dispatcherServlet]".into()),
                ("stack_trace", trace.into()),
            ],
        );
    });
    g.series(
        "http_server_requests_per_second",
        json!({"namespace": "shop", "service": "orders-api", "status": "500"}),
        |s| if s < INCIDENT_AT_SECS { 0.0 } else { 0.4 },
    );
}

// ---------------------------------------------------------------------------

/// Per-minute ingestion volume derived from the generated logs, plus the
/// CloudWatch Logs `IncomingBytes` metric shape.
fn ingestion_metrics(logs: &[Value], source: &str, extra: Vec<Value>) -> Value {
    let mut bytes: BTreeMap<i64, u64> = BTreeMap::new();
    let mut events: BTreeMap<i64, u64> = BTreeMap::new();
    for m in 0..DURATION_SECS / 60 {
        bytes.insert(BASE_TS + m * 60, 0);
        events.insert(BASE_TS + m * 60, 0);
    }
    for l in logs {
        let ts = l["ts"]
            .as_str()
            .and_then(crate::event::parse_timestamp)
            .map_or(BASE_TS, |t| t.timestamp());
        let bucket = ts - ts.rem_euclid(60);
        let len = serde_json::to_string(l).map_or(0, |s| s.len() as u64 + 1);
        *bytes.entry(bucket).or_default() += len;
        *events.entry(bucket).or_default() += 1;
    }
    let mut parts = source.split('/');
    let namespace = parts.next().unwrap_or_default();
    let pod = parts.next().unwrap_or_default();
    let workload = pod.rsplitn(3, '-').last().unwrap_or(pod);
    let to_points = |m: &BTreeMap<i64, u64>, scale: f64| -> Vec<Value> {
        m.iter()
            .map(|(t, v)| json!([t, (*v as f64 * scale).round() as u64]))
            .collect()
    };
    let mut series = vec![
        json!({
            "name": "log_ingestion_bytes_per_minute",
            "labels": {"namespace": namespace, "workload": workload},
            "points": to_points(&bytes, 1.0),
        }),
        json!({
            "name": "log_ingestion_events_per_minute",
            "labels": {"namespace": namespace, "workload": workload},
            "points": to_points(&events, 1.0),
        }),
        json!({
            "name": "aws_logs_incoming_bytes_sum",
            "labels": {
                "LogGroupName": "/aws/containerinsights/prod-eks-1/application",
                "Period": "60",
                "Statistic": "Sum"
            },
            // the cluster-wide group also carries ~4 MB/min from other workloads
            "points": to_points(&bytes, 1.0).into_iter().map(|p| {
                json!([p[0], p[1].as_u64().unwrap_or(0) + 4_000_000])
            }).collect::<Vec<_>>(),
        }),
    ];
    series.extend(extra);
    json!({ "series": series })
}

fn expected(variant: &str) -> Value {
    match variant {
        "debug-left-on" => json!({
            "scenario": SCENARIO_ID,
            "variant": variant,
            "root_cause_category": "debug-logging-enabled",
            "root_cause_keywords": ["debug", "log level", "LOG_LEVEL", "2.8.0"],
            "affected_resources": ["deployment/payments-api"],
            "must_cite_evidence": ["log_level=debug", "cache lookup", "volume jumps after deploy of 2.8.0"],
            "red_herrings": ["slow query detected warnings (pre-existing, low volume)"],
            "remediation_keywords": ["log level", "info", "sample debug"],
            "logpipe": {
                "dominant_template_contains": "cache lookup key=user:",
                "dominant_level": "debug",
                "cause": "log-level-debug",
                "min_byte_reduction": 0.55,
                "min_event_reduction": 0.7
            }
        }),
        "retry-storm" => json!({
            "scenario": SCENARIO_ID,
            "variant": variant,
            "root_cause_category": "retry-storm",
            "root_cause_keywords": ["retry", "inventory-service", "connection refused", "per attempt"],
            "affected_resources": ["deployment/checkout-api", "service/inventory-service"],
            "must_cite_evidence": ["retrying request to inventory-service", "connection refused", "rate spike"],
            "red_herrings": ["TLS certificate for payments.internal.example.com expires in 25 days"],
            "remediation_keywords": ["circuit breaker", "backoff", "fix inventory-service", "log once per request"],
            "logpipe": {
                "dominant_template_contains": "retrying request to inventory-service",
                "dominant_level": "info",
                "expect_rate_spike": true,
                "cause": "retry-per-attempt",
                "min_byte_reduction": 0.7,
                "min_event_reduction": 0.7
            }
        }),
        "healthcheck-noise" => json!({
            "scenario": SCENARIO_ID,
            "variant": variant,
            "root_cause_category": "healthcheck-noise",
            "root_cause_keywords": ["health check", "kube-probe", "ELB-HealthChecker", "probe period"],
            "affected_resources": ["deployment/storefront"],
            "must_cite_evidence": ["GET /healthz", "kube-probe/1.29", "periodSeconds 10 -> 1"],
            "red_herrings": ["occasional 502 from the storefront upstream"],
            "remediation_keywords": ["access_log off", "probe period", "drop health checks"],
            "logpipe": {
                "dominant_template_contains": "kube-probe/1.29",
                "dominant_level": "info",
                "cause": "probe-access-logs",
                "min_byte_reduction": 0.45,
                "min_event_reduction": 0.6
            }
        }),
        _ => json!({
            "scenario": SCENARIO_ID,
            "variant": variant,
            "root_cause_category": "stacktrace-per-request",
            "root_cause_keywords": ["stack trace", "NullPointerException", "every request", "getAddress"],
            "affected_resources": ["deployment/orders-api"],
            "must_cite_evidence": ["Unhandled exception processing POST /api/v1/orders", "NullPointerException"],
            "red_herrings": ["OrdersApplication restart 30s before the errors start"],
            "remediation_keywords": ["fix null address", "log once", "deduplicate stack traces"],
            "logpipe": {
                "dominant_template_contains": "Unhandled exception processing POST /api/v1/orders",
                "dominant_level": "error",
                "cause": "stacktrace-per-request",
                "min_byte_reduction": 0.6,
                "min_event_reduction": 0.1
            }
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixtures_are_deterministic_and_sized() {
        for v in VARIANTS {
            let a = generate(v).unwrap();
            let b = generate(v).unwrap();
            assert_eq!(a.logs_jsonl(), b.logs_jsonl(), "{v} deterministic");
            let size = a.logs_jsonl().len();
            assert!(a.logs.len() >= 1000, "{v}: {} lines", a.logs.len());
            assert!(size < 1_500_000, "{v}: {size} bytes");
            assert_eq!(a.expected["variant"], v);
        }
        assert!(generate("nope").is_none());
    }
}
