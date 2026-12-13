//! Synthetic log generation: a realistic production mix for benchmarks and the
//! deterministic scenario fixtures under `scenarios/observability/`.
//!
//! Uses its own SplitMix64 PRNG so fixtures are byte-for-byte reproducible
//! regardless of `rand` crate versions.

pub mod scenarios;

use chrono::{DateTime, Utc};

use crate::event::{Level, LogEvent};
pub use crate::util::Rng;

pub const BROWSER_UAS: &[&str] = &[
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
];

/// nginx `$time_local` format.
pub fn clf_time(ts: DateTime<Utc>) -> String {
    ts.format("%d/%b/%Y:%H:%M:%S +0000").to_string()
}

/// A realistic production mix (access logs, probes, app info, debug chatter,
/// warnings, errors with stack traces, retries) for benchmarks and demos.
#[derive(Debug, Clone)]
pub struct MixGenerator {
    rng: Rng,
    seq: u64,
}

const MIX_WEIGHTS: [u32; 10] = [28, 16, 10, 5, 15, 9, 3, 7, 3, 4];

impl MixGenerator {
    pub fn new(seed: u64) -> Self {
        Self {
            rng: Rng::new(seed),
            seq: 0,
        }
    }

    /// Next `(level, message, optional stack trace)`.
    pub fn next_record(&mut self, ts: DateTime<Utc>) -> (Level, String, Option<String>) {
        self.seq += 1;
        let r = &mut self.rng;
        match r.weighted(&MIX_WEIGHTS) {
            0 => {
                let paths = ["/", "/cart", "/checkout", "/search?q=shoes"];
                let path = if r.chance(0.5) {
                    format!("/products/{}", r.range(1000, 99999))
                } else {
                    (*r.pick(&paths)).to_owned()
                };
                let status = *r.pick(&[200, 200, 200, 200, 304, 301]);
                (
                    Level::Info,
                    format!(
                        "{} - - [{}] \"GET {path} HTTP/1.1\" {status} {} \"https://shop.example.com/\" \"{}\"",
                        r.ipv4("10.0"),
                        clf_time(ts),
                        r.range(200, 90_000),
                        r.pick(BROWSER_UAS)
                    ),
                    None,
                )
            }
            1 => (
                Level::Info,
                format!(
                    "{} - - [{}] \"GET /healthz HTTP/1.1\" 200 2 \"-\" \"kube-probe/1.29\"",
                    r.ipv4("10.0"),
                    clf_time(ts)
                ),
                None,
            ),
            2 => (
                Level::Info,
                format!(
                    "order {} created for customer {} total={}.{:02} EUR items={}",
                    r.range(100_000, 999_999),
                    r.uuid(),
                    r.range(5, 900),
                    r.below(100),
                    r.range(1, 9)
                ),
                None,
            ),
            3 => (
                Level::Info,
                format!(
                    "cache stats hit_ratio={}% size={} evictions={}",
                    r.range(60, 99),
                    r.range(10_000, 90_000),
                    r.below(500)
                ),
                None,
            ),
            4 => (
                Level::Debug,
                format!(
                    "cache lookup key=user:{} hit={} latency_us={}",
                    r.range(1, 500_000),
                    r.chance(0.8),
                    r.range(20, 900)
                ),
                None,
            ),
            5 => (
                Level::Debug,
                format!(
                    "SQL query executed: SELECT id, status FROM orders WHERE customer_id = $1 params=[{}] rows={} took {}ms",
                    r.uuid(),
                    r.below(20),
                    r.range(1, 40)
                ),
                None,
            ),
            6 => (
                Level::Warn,
                format!(
                    "slow request path=/api/v1/orders/{} duration={}ms threshold=500ms",
                    r.range(1000, 99999),
                    r.range(500, 4000)
                ),
                None,
            ),
            7 => (
                Level::Info,
                format!("user {} logged in from {}", r.uuid(), r.ipv4("172.16")),
                None,
            ),
            8 => {
                let trace = r.chance(0.3).then(|| java_stack_trace(r, "PaymentService"));
                (
                    Level::Error,
                    format!(
                        "failed to charge card for order {}: upstream timeout after {}ms",
                        r.range(100_000, 999_999),
                        r.range(1000, 5000)
                    ),
                    trace,
                )
            }
            _ => (
                Level::Info,
                format!(
                    "retrying request to inventory-service attempt={}/5 backoff={}ms",
                    r.range(1, 5),
                    r.range(50, 3200)
                ),
                None,
            ),
        }
    }

    pub fn next_event(&mut self, ts: DateTime<Utc>) -> LogEvent {
        let (level, message, trace) = self.next_record(ts);
        let mut ev = LogEvent::new(message)
            .with_timestamp(ts)
            .with_level(level)
            .with_field("source", "shop/storefront-7d9c8b6f5-q8x2m/app");
        if let Some(t) = trace {
            ev.fields.insert("stack_trace".into(), t.into());
        }
        ev
    }

    /// One JSON line (as an app with structured logging would write it).
    pub fn next_json_line(&mut self, ts: DateTime<Utc>) -> String {
        let ev = self.next_event(ts);
        serde_json::to_string(&ev.to_json()).expect("serialisable")
    }
}

/// A plausible Java/Spring stack trace (~30 frames).
pub fn java_stack_trace(r: &mut Rng, service: &str) -> String {
    let mut s = format!(
        "java.lang.IllegalStateException: {service} call failed\n\tat com.example.shop.{service}.invoke({service}.java:{})\n",
        r.range(80, 90)
    );
    for frame in JAVA_FRAMES {
        s.push_str("\tat ");
        s.push_str(frame);
        s.push('\n');
    }
    s.push_str("Caused by: java.net.SocketTimeoutException: Read timed out\n\tat java.base/sun.nio.ch.NioSocketImpl.timedRead(NioSocketImpl.java:278)\n\t... 27 more");
    s
}

pub const JAVA_FRAMES: &[&str] = &[
    "com.example.shop.web.CheckoutController.placeOrder(CheckoutController.java:57)",
    "java.base/jdk.internal.reflect.DirectMethodHandleAccessor.invoke(DirectMethodHandleAccessor.java:103)",
    "java.base/java.lang.reflect.Method.invoke(Method.java:580)",
    "org.springframework.web.method.support.InvocableHandlerMethod.doInvoke(InvocableHandlerMethod.java:255)",
    "org.springframework.web.method.support.InvocableHandlerMethod.invokeForRequest(InvocableHandlerMethod.java:188)",
    "org.springframework.web.servlet.mvc.method.annotation.ServletInvocableHandlerMethod.invokeAndHandle(ServletInvocableHandlerMethod.java:118)",
    "org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerAdapter.invokeHandlerMethod(RequestMappingHandlerAdapter.java:986)",
    "org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerAdapter.handleInternal(RequestMappingHandlerAdapter.java:891)",
    "org.springframework.web.servlet.DispatcherServlet.doDispatch(DispatcherServlet.java:1089)",
    "org.springframework.web.servlet.DispatcherServlet.doService(DispatcherServlet.java:979)",
    "org.springframework.web.servlet.FrameworkServlet.processRequest(FrameworkServlet.java:1014)",
    "org.springframework.web.servlet.FrameworkServlet.doPost(FrameworkServlet.java:914)",
    "jakarta.servlet.http.HttpServlet.service(HttpServlet.java:590)",
    "org.springframework.web.servlet.FrameworkServlet.service(FrameworkServlet.java:885)",
    "jakarta.servlet.http.HttpServlet.service(HttpServlet.java:658)",
    "org.apache.catalina.core.ApplicationFilterChain.internalDoFilter(ApplicationFilterChain.java:195)",
    "org.apache.catalina.core.ApplicationFilterChain.doFilter(ApplicationFilterChain.java:140)",
    "org.springframework.web.filter.RequestContextFilter.doFilterInternal(RequestContextFilter.java:100)",
    "org.springframework.web.filter.OncePerRequestFilter.doFilter(OncePerRequestFilter.java:116)",
    "org.apache.catalina.core.StandardWrapperValve.invoke(StandardWrapperValve.java:167)",
    "org.apache.catalina.core.StandardContextValve.invoke(StandardContextValve.java:90)",
    "org.apache.catalina.core.StandardHostValve.invoke(StandardHostValve.java:115)",
    "org.apache.catalina.core.StandardEngineValve.invoke(StandardEngineValve.java:74)",
    "org.apache.catalina.connector.CoyoteAdapter.service(CoyoteAdapter.java:344)",
    "org.apache.coyote.http11.Http11Processor.service(Http11Processor.java:397)",
    "org.apache.tomcat.util.net.NioEndpoint$SocketProcessor.doRun(NioEndpoint.java:1736)",
    "java.base/java.lang.Thread.run(Thread.java:1583)",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rng_is_deterministic() {
        let mut a = Rng::new(42);
        let mut b = Rng::new(42);
        for _ in 0..100 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
        let u = Rng::new(1).uuid();
        assert_eq!(u.len(), 36);
        assert_eq!(
            crate::reduce::masking::classify(&u),
            Some(crate::reduce::masking::MASK_UUID)
        );
    }

    #[test]
    fn weighted_respects_zero_weights() {
        let mut r = Rng::new(7);
        for _ in 0..1000 {
            assert_ne!(r.weighted(&[1, 0, 1]), 1);
        }
    }

    #[test]
    fn mix_produces_all_levels() {
        let mut g = MixGenerator::new(3);
        let ts = Utc::now();
        let mut levels = std::collections::BTreeSet::new();
        for _ in 0..2000 {
            levels.insert(g.next_record(ts).0);
        }
        assert!(levels.contains(&Level::Debug) && levels.contains(&Level::Error));
    }
}
