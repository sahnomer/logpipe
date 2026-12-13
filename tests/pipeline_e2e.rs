//! End-to-end: file source -> transforms -> reduction -> (file sink + Loki mock),
//! with metrics endpoint, graceful shutdown and checkpoint verification.

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::routing::post;
use logpipe::config::Config;
use logpipe::pipeline::Pipeline;
use logpipe::synth::scenarios;
use tokio_util::sync::CancellationToken;

async fn loki_mock() -> (String, Arc<Mutex<Vec<serde_json::Value>>>) {
    let got = Arc::new(Mutex::new(Vec::new()));
    let g = got.clone();
    let app = Router::new().route(
        "/loki/api/v1/push",
        post(move |body: Bytes| {
            let g = g.clone();
            async move {
                g.lock()
                    .unwrap()
                    .push(serde_json::from_slice(&body).unwrap());
                axum::http::StatusCode::NO_CONTENT
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), got)
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn wait_for(mut cond: impl FnMut() -> bool, what: &str) {
    for _ in 0..200 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_to_loki_and_file_with_reduction_metrics_and_checkpoints() {
    let dir = tempfile::tempdir().unwrap();
    let logs = dir.path().join("logs");
    std::fs::create_dir_all(&logs).unwrap();
    let input = logs.join("retry.log");
    // Raw application lines (JSON), as an app would write them.
    let fixture = scenarios::generate("retry-storm").unwrap();
    let lines = fixture.logs_jsonl();
    let total_lines = fixture.logs.len();
    std::fs::File::create(&input)
        .unwrap()
        .write_all(lines.as_bytes())
        .unwrap();

    let (loki, pushed) = loki_mock().await;
    let out_file = dir.path().join("out/reduced.ndjson");
    let port = free_port();
    let yaml = format!(
        r#"
data_dir: {data}
sources:
  - type: file
    id: app
    include: ["{logs}/*.log"]
    poll_interval: 20ms
    checkpoint_interval: 50ms
transforms:
  - type: parse_json
  - type: normalize_level
  - type: redact
reduce:
  time_source: event   # replaying historical lines: use their timestamps
  idle_flush: 200ms
sinks:
  - type: file
    id: archive
    path: {out}
  - type: loki
    id: loki
    endpoint: {loki}
    labels: {{ job: logpipe, level: "{{{{ level }}}}" }}
    batch: {{ max_events: 500, max_bytes: 1048576, timeout: 50ms }}
metrics:
  address: 127.0.0.1:{port}
"#,
        data = dir.path().join("data").display(),
        logs = logs.display(),
        out = out_file.display(),
    );
    let cfg = Config::from_yaml(&yaml).unwrap();
    let pipeline = Pipeline::new(cfg).unwrap();
    let token = CancellationToken::new();
    let handle = tokio::spawn(pipeline.run(token.clone()));

    // every input line is eventually checkpointed (= acknowledged by both sinks)
    let ckpt = dir.path().join("data/checkpoints/app.json");
    let size = lines.len() as u64;
    wait_for(
        || {
            std::fs::read(&ckpt)
                .ok()
                .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                .and_then(|v| v["files"][0]["offset"].as_u64())
                .is_some_and(|o| o == size)
        },
        "checkpoint to reach EOF",
    )
    .await;

    // metrics endpoint is live and reports reduction
    let body = reqwest::get(format!("http://127.0.0.1:{port}/metrics"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        body.contains("logpipe_source_events_total{component=\"app\"}"),
        "{body}"
    );
    assert!(body.contains("logpipe_reduction_ratio"));
    assert!(body.contains("logpipe_sink_request_duration_seconds_bucket"));
    assert!(body.contains("logpipe_anomalies_total{kind=\"rate_spike\"}"));

    token.cancel();
    let report = tokio::time::timeout(Duration::from_secs(10), handle)
        .await
        .expect("graceful shutdown")
        .unwrap()
        .unwrap();
    assert_eq!(report.events_processed, total_lines as u64);
    let red = report.reduction.unwrap();
    assert!(red.event_reduction() > 0.6, "{}", red.event_reduction());

    // both sinks got the same reduced stream
    let archived = std::fs::read_to_string(&out_file).unwrap();
    let archived_n = archived.lines().count();
    let loki_n: usize = pushed
        .lock()
        .unwrap()
        .iter()
        .flat_map(|b| b["streams"].as_array().unwrap().clone())
        .map(|s| s["values"].as_array().unwrap().len())
        .sum();
    assert_eq!(archived_n as u64, red.events_out);
    assert_eq!(loki_n, archived_n);
    assert!(archived_n < total_lines / 2);
    // every error survives end-to-end: forwarded verbatim, or counted in an
    // error-spam summary (repeats of a template above the rate threshold)
    let errors_in = fixture
        .logs
        .iter()
        .filter(|l| l["level"] == "error")
        .count() as u64;
    let out: Vec<serde_json::Value> = archived
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .filter(|v: &serde_json::Value| v["level"] == "error")
        .collect();
    let verbatim = out
        .iter()
        .filter(|v| v["logpipe"]["kind"].is_null())
        .count() as u64;
    let summarised: u64 = out
        .iter()
        .filter(|v| v["logpipe"]["reason"] == "error_spam")
        .map(|v| v["logpipe"]["count"].as_u64().unwrap())
        .sum();
    assert!(verbatim > 0);
    assert_eq!(errors_in, verbatim + summarised);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generator_to_blackhole_ends_when_source_is_exhausted() {
    let dir = tempfile::tempdir().unwrap();
    let yaml = format!(
        "data_dir: {}\nsources:\n  - type: generator\n    rate: 0\n    count: 20000\nsinks:\n  - type: blackhole\nmetrics:\n  enabled: false\n",
        dir.path().display()
    );
    let report = Pipeline::new(Config::from_yaml(&yaml).unwrap())
        .unwrap()
        .run(CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(report.events_processed, 20_000);
    assert!(report.reduction.unwrap().events_out < 20_000);
}
