# logpipe

**A log shipper in Rust that ships less data.** logpipe tails files, Kubernetes container
logs and stdin. It parses, normalises and redacts each event, then runs a **log reduction
engine** before anything reaches Loki, OTLP, CloudWatch or S3. The engine is a hand-written
[Drain](https://jiemingzhu.github.io/pub/pjhe_icws2017.pdf) template miner with per-template
policies, windowed summaries, and rate-spike and new-template detection. It also names the
culprit when your log bill explodes.

```
$ logpipe analyze fixtures/auth-failure-tight-loop/logs.jsonl
  events          2766 in ->     801 out   (71.0% fewer)
  bytes       928.7 KB in -> 280.3 KB out   (69.8% smaller)
  errors     1784 repeated warn/error events folded into 10 error-spam summaries (every distinct template kept verbatim)
  top templates by input volume
   69.8%    1803  error  time="<TS>" level=error msg="failed to process batch" consumer=<*> partition=<NUM> offset=<NUM> err="pq: pass…
  diagnosis
    => error-loop / auth-failure-loop  (69.8% of input bytes)
       evidence:
         - from 6 source(s): shop/order-consumer-7f8d9c6b5-t6d5h/consumer 17%, …
         - 181/min from 08:05:00 to 08:14:59 (≈30.1/min per source)
         - new template after warm-up: first seen at 08:05:00 (behaviour changed then)
       fix: Credentials are being rejected on every attempt; check for a recent secret/password/key rotation, make sure
            the workload picked up the new secret (restart or reload), and back off on auth errors instead of looping
```

logpipe is built around one theme: **one symptom, many root causes**. Here the symptom is
"log volume (and the bill) exploded". The cause might be debug logging left on, DNS query
logging, a retry storm, health-check noise, a stack trace on every request, or a kubelet
looping on one error. logpipe cuts the volume at the edge, even when the noise is ERROR
level, and its diagnosis says which of those it was, with evidence and a specific fix.

## Architecture

```mermaid
flowchart LR
  subgraph Sources
    F[file tail<br/>glob, rotation,<br/>checkpoints]
    K[kubernetes<br/>CRI / docker json<br/>pod metadata]
    S[stdin]
    G[generator]
  end
  subgraph Processor["processor task"]
    T[transforms<br/>parse_json / logfmt / regex<br/>normalize_level, filter,<br/>fields, redact]
    R[reduction engine<br/>mask → Drain → policy<br/>window summaries<br/>spike / new-template<br/>stack-trace dedupe]
  end
  subgraph Sinks["sink runners (batch, retry, backoff)"]
    O[stdout / file]
    L[Loki push]
    OT[OTLP/HTTP JSON]
    CW[CloudWatch Logs<br/>PutLogEvents + SigV4]
    S3[S3 gzip NDJSON]
    B[(disk segment<br/>buffer)]
  end
  F & K & S & G -- "bounded mpsc<br/>(backpressure)" --> T --> R
  R -- "bounded mpsc per sink" --> O & L & OT & CW & S3
  L & OT & CW & S3 -. spill / replay .-> B
  O & L & OT & CW & S3 -. "acks (finalizers)" .-> F
  P[/metrics :9598/]
  R -.-> P
```

* **Tokio topology.** Each source is a task (the file tailer uses `spawn_blocking`). They
  feed one bounded channel into a processor task. The processor feeds one bounded channel
  per sink, and each sink has its own `SinkRunner`. Full channels push back all the way to
  the file reader, so memory stays bounded.
* **At-least-once delivery.** Every event carries a `Finalizer`. When the last clone drops,
  it reports `Delivered`, `Rejected` or `Errored` (the worst status wins). A summary record
  carries the finalizers of every event it replaced. Fan-out to N sinks shares them too. The
  file source keeps a per-file low watermark (`AckTracker`) and checkpoints only offsets
  whose events every sink has acknowledged. Errored events do not advance the watermark, so
  after a crash they are re-read.
* **Graceful shutdown.** SIGINT/SIGTERM cancels the sources. The processor flushes the open
  reduction window, and the sinks drain their batches within `pipeline.shutdown_timeout`.
  Final checkpoints are then written.
* **Sink reliability.** Batches flush on count, bytes or timeout. Failures retry with
  exponential backoff and jitter. `Rejected` responses (4xx) are never retried. With
  `buffer:` configured, a sink spills to a CRC-checked on-disk segment queue after 3 failed
  attempts and replays it in the background.

## Quickstart

```bash
cargo build --release

# 1) Analyse a file offline: reduction report, top templates, anomalies, diagnosis
./target/release/logpipe analyze scenarios/observability/log-volume-explosion/fixtures/debug-left-on/logs.jsonl
./target/release/logpipe analyze app.log --format json --output reduced.ndjson

# 2) Live: synthetic production traffic -> reduction -> stdout (metrics on :9598)
./target/release/logpipe run -c examples/demo.yaml
curl -s localhost:9598/metrics | grep logpipe_reduction_ratio

# 3) Pipe anything in
./target/release/loggen stream --rate 5000 | ./target/release/logpipe run -c examples/stdin.yaml
kubectl logs -f deploy/api | ./target/release/logpipe run -c examples/stdin.yaml

# 4) Validate a config
./target/release/logpipe validate -c examples/kubernetes-node.yaml
```

The [`examples/`](examples) directory has a node-agent config (Kubernetes source → redact →
reduce → Loki plus an S3 archive), a TOML config that ships to CloudWatch, and the two demo
configs above. [`deploy/kubernetes/daemonset.yaml`](deploy/kubernetes/daemonset.yaml) and
the `Dockerfile` run logpipe as a DaemonSet with a hostPath for checkpoints and the disk
buffer.

## Configuration

Configs are YAML or TOML, chosen by file extension. `${VAR}` and `${VAR:-default}` are
expanded, and unknown keys are rejected.

```yaml
data_dir: /var/lib/logpipe            # checkpoints + disk buffers
sources:
  - type: file                        # also: kubernetes, stdin, generator
    include: ["/var/log/app/*.log"]
    read_from: beginning              # or end (first start only; checkpoints win after)
transforms:                           # applied in order; any may drop the event
  - type: parse_json                  # parse_logfmt, parse_regex (named groups)
  - type: normalize_level             # syslog/pino numbers, WARNING/warn/W, ... -> Level
  - type: redact                      # presets + custom regexes + sensitive keys
  - type: filter
    exclude: [{ field: message, matches: '^GET /metrics' }]
reduce:
  window: 10s
  protect_min_level: warn             # warn/error/fatal are never dropped or sampled
  error_spam:                         # ...but a repeated warn+ template is summarised
    keep_first: 10                    # per interval, always verbatim (= the rate threshold)
    interval: 60s                     # summary period
    keep_per_interval: 1              # verbatim samples per interval while the burst lasts
    important_fields: [source]        # a new value here is new information: keep it verbatim
  policy:
    rules:                            # first match wins
      - name: drop-probes
        when: { message: '"kube-probe/', max_level: info }
        action: drop
      - name: aggregate-debug
        when: { max_level: debug }
        action: aggregate
      - name: sample-access-logs
        when: { fields: { k8s.container_name: nginx }, min_window_count: 20 }
        action: { sample: { one_in: 20 } }
    default_action: keep
sinks:
  - type: loki                        # stdout, file, blackhole, otlp, cloudwatch, s3
    endpoint: http://loki:3100
    labels: { job: logpipe, namespace: "{{ k8s.namespace }}", level: "{{ level }}" }
    batch: { max_events: 5000, max_bytes: 1048576, timeout: 1s }
    retry: { initial_backoff: 200ms, max_backoff: 30s }
    buffer: { max_bytes: 536870912 }  # spill to disk when the backend is down
metrics:
  address: 0.0.0.0:9598
pipeline:
  channel_capacity: 8192
  shutdown_timeout: 30s
```

The `kubernetes` source skips the log file of the pod logpipe runs in, because a collector that tails
its own output feeds every line back into itself. It takes the pod name from `POD_NAME` (set in
`deploy/kubernetes/daemonset.yaml`) or `HOSTNAME`; `exclude_self: false` turns this off.

## The reduction engine

```
event ──► mask ──► Drain ──► stats/anomalies ──► policy ──► keep | drop | sample | aggregate
                                                    ▲
                                 first-seen template ┘ always kept
                     protected (warn+) ──► error_spam ──► keep | error-spam summary
```

**The guarantee, stated precisely:** every distinct warn/error *template* and its *count* are
preserved, not every warn/error *line*. Concretely, for events at or above
`protect_min_level`:

* they are never dropped or sampled, whatever the policy rules say;
* the first occurrence of every template is forwarded verbatim, and so is any occurrence that
  is new information: it generalises the template (a literal changed), it carries a stack trace
  not seen before, or it has a value not seen before in one of `error_spam.important_fields`;
* a template is aggregated only while it repeats more than `keep_first` times within one
  `interval` (default 10 per 60 s). Below that rate every line is forwarded;
* during a burst, `keep_per_interval` lines per interval stay verbatim and the rest go into one
  **error-spam summary** per template and interval. The summary records the count, the first
  and last timestamp, the sources with counts, and sample values for every variable position
  (`pod`, `volume`, `attempt`, …). It also carries the acknowledgement handles of every event
  it replaced;
* every input event is accounted for exactly once: forwarded, or counted in a summary
  (`tests/common/mod.rs` checks this per template on every scenario fixture).

Set `error_spam: { enabled: false }` to forward every warn+ line again.

1. **Masking.** Hand-written byte classifiers run without regex on the hot path. They
   replace numbers (including units such as `12ms` and `3.5KiB`), IPv4/IPv6 with ports
   (also `[v6]:port`), UUIDs (also inside paths such as `/var/lib/kubelet/pods/<UUID>/…`),
   hex ids, ISO/CLF timestamps and clock times with `<NUM>`, `<IP>`, `<UUID>`, `<HEX>` and
   `<TS>`. Values in `key=value` pairs are masked too, and escaped quotes (`\"…\"`) are
   handled. Custom regex maskers are configurable. Format-aware tokenisation:
   * **klog** (`E1204 10:06:03.879575 2566 file.go:263] "msg" key=value`): the header
     becomes `E<MMDD> <TS> <NUM>`, so the severity letter stays and the date does not
     split templates. `file.go:263` is kept, because it is a code location, not a variable.
   * **JSON messages** (`{"level":"info","msg":"request served","status":200}`) are
     flattened into `level=info msg=request served status=<NUM>` tokens. Without this, a
     compact JSON line is one giant token and every line becomes its own template.
   * **logfmt** and **CoreDNS query logs** work with the generic rules. `tests` in
     `masking.rs` and `drain.rs` cover realistic samples of all four formats.
2. **Drain.** The parse tree has a length layer, then the first N tokens (tokens containing
   digits route to `<*>`), then leaf clusters. A message joins the most similar cluster
   above `sim_threshold`, and the template's differing tokens become `<*>`. Differing
   `key=value` tokens with the same key become `key=<*>`, so `path=<*>` keeps its key.
   `max_children` bounds the tree. `max_clusters` is enforced with batch LRU eviction, so
   memory stays flat under high cardinality.
3. **Policies.** For non-protected events (below `protect_min_level`), rules match on level ranges, template regex, raw message regex, field
   equality and `min_window_count` ("the first 3 per window pass, the rest aggregate").
   Actions are `keep`, `drop`, `sample one_in N` (kept events are annotated with
   `sample_rate`) and `aggregate`.
4. **Summaries.** Aggregated events become one record per template per window. It holds the
   template, count, bytes, window bounds and a few distinct examples. Windows with fewer
   than `min_summary_count` events are forwarded unchanged, because a summary would be
   larger than the events it replaces.
5. **Anomalies.** A *rate spike* means the window count is at least `factor` × the
   per-template EWMA baseline (online, flagged once per window). A *new template* is the
   first sighting after warm-up. Both are flagged on the forwarded event (`logpipe.flags`),
   emitted as a warn-level anomaly record, and counted in metrics.
6. **Stack-trace dedupe.** Traces are fingerprinted with FNV-1a over normalised frames.
   The first occurrence is kept in full and repeats carry `logpipe.stack_ref`. The error
   events themselves are never dropped; repeats above the error-spam rate are counted in
   summaries, and an unseen trace is always forwarded in full.
7. **Diagnosis** (`logpipe analyze`). Data-driven rules
   ([`src/reduce/default_diagnosis.yaml`](src/reduce/default_diagnosis.yaml), override with
   `--rules`) match on template shape (regex on the template, its dominant instance or an
   example), on the **source** (`source`/`service`/`host`/`file` of the events), on level
   and on stack traces. Each template is attributed to the *first* matching rule (specific
   before generic), and categories compete on the share of input bytes they explain. A
   finding has:
   * `category`, the root-cause family (stable slug used for scoring), and `cause`, the
     specific cause inside it. Hints in a rule refine the cause and fix from the culprit's
     text and sampled values;
   * `evidence`: byte share, the culprit template, the matched signal, top sources, the rate
     (per minute and per source), and rate-spike / new-template anomalies (when the
     behaviour started);
   * `fix`, the specific fix, plus general `remediation`.

   | category | causes (examples) | recognised from |
   |---|---|---|
   | `collector-feedback-loop` | `collector-tails-own-logs` | a log collector's own lines that contain already collected records, or the path of a collector's log file |
   | `debug-logging-enabled` | `log-level-debug`, `dns-query-logging`, `sql-statement-logging` | DEBUG/TRACE level; per-query DNS lines (CoreDNS `log`, dnsmasq, BIND, Unbound); one line per SQL statement |
   | `healthcheck-noise` | `probe-access-logs` | access lines for `/healthz`, `kube-probe`, `ELB-HealthChecker`, scrapes |
   | `access-logging` | `http-access-log` | access lines of regular traffic (CLF, `METHOD /path status`, `method=… status=…`) |
   | `retry-storm` | `retry-per-attempt` | one line per retry attempt |
   | `stacktrace-per-request` | `stacktrace-per-request` | warn+ events carrying a full trace |
   | `system-component-error-loop` | `kubelet-orphaned-pod-volumes`, `csi-driver-not-registered`, `cni-failure`, `image-pull-loop`, `crashlooping-pod`, `pleg-unhealthy`, `apiserver-unreachable`, `dns-upstream-timeout`, … | warn+ from kubelet, containerd, CNI, CSI, CoreDNS, control plane (by source, or klog file names) |
   | `chatty-client-library` | `kafka-client-logging`, `grpc-client-logging`, `connection-pool-logging`, `sdk-wire-logging` | routine connection/pool lines from client libraries at INFO/WARN |
   | `error-loop` | `auth-failure-loop`, `tls-failure-loop`, `dependency-unavailable`, `resource-exhaustion-loop`, `repeated-error` | any other error template dominating volume |
   | `crash-loop` | `startup-logs-repeated` | startup banners repeating |
   | `noisy-template` | (fallback) | one template ≥ 30% of bytes and no rule matched |

   The *dominant instance* is the template with wildcards filled in by values that hold at
   least 50% share, using a per-template reservoir. That is how `kube-probe/1.29` surfaces
   even when Drain has merged probe and browser access lines.

New behaviour is mostly configuration. Add a policy rule, a masker, an important field or a
diagnosis rule (with hints).
Sources, transforms and sinks are traits (`Source`, `Transform`, `Sink`, `ObjectStore`,
`CloudWatchLogs`) chosen through a tagged config enum.

## Sinks

| sink | protocol | notes |
|---|---|---|
| `stdout`, `file` | NDJSON or text | file sink appends; `blackhole` for benchmarks |
| `loki` | `POST /loki/api/v1/push` (JSON) | static or templated labels (`{{ k8s.namespace }}`), `X-Scope-OrgID`, per-stream sorting |
| `otlp` | `POST /v1/logs` (OTLP/HTTP JSON) | resourceLogs grouped by `k8s.*` resource attributes, `severityNumber` mapping, AnyValue attributes |
| `cloudwatch` | `Logs_20140328.PutLogEvents` (awsJson1.1, SigV4) | batches planned to the real limits: 1 MiB including 26 B per event, 10 000 events, 24 h span, chronological order, too-old and too-new events rejected, 256 KiB event truncation; creates a missing stream |
| `s3` | `PUT` object (SigV4, signed payload hash) | gzip NDJSON, strftime key prefix (`logs/year=%Y/…`), path-style for MinIO and LocalStack |

AWS sinks sit behind `CloudWatchLogs` and `ObjectStore` traits. Tests use in-memory mocks
and local mock HTTP servers. The SigV4 signer is written from scratch and checked against
AWS's published test vectors. **Nothing in the test suite talks to AWS.**

## Metrics

`GET /metrics` (Prometheus text format) and `GET /healthz`, all prefixed `logpipe_`:
`source_events_total`, `source_bytes_total`, `sink_events_total`, `sink_bytes_total`,
`sink_errors_total`, `sink_request_duration_seconds` (histogram), `buffer_bytes`,
`buffered_events`, `events_dropped_total{reason}`, `reduce_events_{in,out}_total`,
`reduction_ratio`, `byte_reduction_ratio`, `templates`, `anomalies_total{kind}`,
`template_events_total{template_id,action}` (cardinality-capped, overflow goes to `other`),
and `checkpoint_lag_bytes`.

## Scenarios covered

Two scenarios, replayed through the engine with the **default** config. The tests assert the
reduction ratio, that every distinct warn/error template reaches the output verbatim and its
count is preserved (verbatim + error-spam summaries), that the dominant template is the
culprit, and the diagnosed category, cause, fix and evidence.
[`scenarios/SCHEMA.md`](scenarios/SCHEMA.md) documents the scenario and fixture format.

[`scenarios/observability/log-volume-explosion`](scenarios/observability/log-volume-explosion)
has four root causes behind the same symptom. Fixtures are generated deterministically by
`scripts/gen-scenario-fixtures.sh` (`loggen scenario all`, `tests/scenarios.rs`).

| variant | culprit found | events | bytes | diagnosis (category / cause) |
|---|---|---|---|---|
| debug-left-on | `cache lookup key=user:<NUM> hit=… latency_us=<NUM>` (DEBUG) | −77.0% | −63.5% | debug-logging-enabled / log-level-debug (83.7% of bytes) |
| retry-storm | `retrying request to inventory-service attempt=<NUM> …` + rate spike at 10:05:05 | −81.3% | −82.2% | retry-storm / retry-per-attempt (86.3%) |
| healthcheck-noise | nginx `GET /healthz … kube-probe/1.29` | −67.7% | −56.5% | healthcheck-noise / probe-access-logs (65.1%) |
| stacktrace-per-request | `Unhandled exception processing POST /api/v1/orders` + ~30-frame trace | −34.4% | −80.7% | stacktrace-per-request (81.8%) |

[`scenarios/observability/log-volume-error-loops`](scenarios/observability/log-volume-error-loops)
is the case the old "never reduce errors" policy could not handle: most of the new volume is
ERROR level. Fixtures come from `scripts/gen-error-loop-fixtures.py` (deterministic, stdlib
Python) and use klog + JSON, logfmt, and JSON-in-message on purpose (`tests/error_loops.rs`).

| variant | culprit found | events before → after | bytes before → after | diagnosis (category / cause) |
|---|---|---|---|---|
| cni-ip-exhaustion | kubelet `"Error syncing pod, skipping" … failed to assign an IP address` on 3 nodes | −10.8% → −57.5% | −3.6% → −55.1% | system-component-error-loop / cni-failure |
| auth-failure-tight-loop | logfmt `failed to process batch … password authentication failed` from 6 pods | −6.9% → −71.0% | −2.9% → −69.8% | error-loop / auth-failure-loop |
| retry-errors-json | JSON `msg=charge request failed, will retry attempt=<NUM> status=<NUM>` | −8.3% → −64.8% | −3.1% → −63.8% | retry-storm / retry-per-attempt |

"Before" is the previous release, which forwarded every error line. Most of what remains after
reduction is the INFO background, which the default policy thins to 2 lines per template per
10 s window.

**Held-out check.** A separate blind held-out set (not included in this repo) found
the two weaknesses this release fixes. After that set was read to fix them it is **no longer
blind**, so these numbers are not an unbiased measure; a second blind set is needed.

| held-out variant | events before → after | bytes before → after | diagnosis before → after |
|---|---|---|---|
| kubelet-orphaned-pod-spam | −7.9% → −64.0% | −3.0% → −70.2% | noisy-template → system-component-error-loop / kubelet-orphaned-pod-volumes |
| coredns-query-logging | −64.2% → −64.2% | −64.1% → −64.0% | noisy-template → debug-logging-enabled / dns-query-logging |

On a second held-out set, blind when it was measured, logpipe pointed at the right log source but only
named a generic category, and it cut a collector feedback loop by just 1%. This release adds the
`collector-feedback-loop` diagnosis and stops logpipe from causing such a loop itself. Deduplicating
another collector's loop is still an open problem: each pass nests and re-escapes the line, so the
copies do not share a template.

With the probe-drop rule from `examples/kubernetes-node.yaml`, healthcheck-noise goes to
−75.2% events and −65.9% bytes.

## Benchmarks

Measured on this machine (Apple M5, 10 cores, macOS, `--release`, thin LTO) with
`cargo bench`. The input is a realistic mix from `MixGenerator`: nginx access logs, JSON
app logs, retries, SQL debug and Java stack traces. Other builds were running on the machine
at the same time, so treat the numbers as ±10%.

| benchmark | throughput |
|---|---|
| masking + tokenisation (`drain/mask_tokenize`) | **2.18 M lines/s** |
| Drain `add`, warm tree (`drain/drain_add_warm`) | **1.69 M lines/s** |
| full reduction engine: mask, Drain, policy, error spam, windows, anomalies, stack dedupe (`drain/reduction_engine`) | **1.34 M events/s** |
| Tokio pipeline generator → blackhole, no reduction (`pipeline/passthrough`) | 2.0 M events/s |
| Tokio pipeline with reduction (`pipeline/reduce`) | **1.13 M events/s** |
| Tokio pipeline with normalize_level + redact + reduction | 0.84 M events/s |

The pipeline benchmark runs in processing time, so all 200 000 events fall into one window and
every error goes through the error-spam path. With `error_spam` disabled the same benchmark
measured 1.18 M events/s, so the policy costs about 4% in that worst case.

End-to-end from the CLI: 500 000 NDJSON lines (135 MB from `loggen stream`) piped through
`examples/stdin.yaml` (parse_json, parse_logfmt, normalize_level, reduction, stdout) took
**1.14–1.18 s wall** (about 430k lines/s; the previous release took 1.08–1.12 s on the same
input in the same session). Output went from 29 834 lines to **60** (−99.99%): the whole
replay fits in one processing-time window, and the repeated error templates that used to
pass through untouched are now summarised.

## Development

```bash
cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test
cargo bench                      # criterion: benches/drain.rs, benches/pipeline.rs
./scripts/gen-scenario-fixtures.sh   # regenerate scenario fixtures (test fails on drift)
python3 -I scripts/gen-error-loop-fixtures.py   # regenerate the error-loop scenario fixtures
```

The tests cover config parsing, masking and Drain edge cases, policy parsing, the windowing
and spike logic, ack and checkpoint semantics, file rotation and truncation, CRI partial
lines, the disk queue (including corruption), the redaction presets, the SigV4 test
vectors, CloudWatch batch planning, sink retry, reject and spill behaviour against mock
servers, scenario fixtures, and an end-to-end file → reduce → file + Loki-mock run that
checks checkpoints and `/metrics`.

## Roadmap / known limitations

These are MVP choices, stated plainly:

- **AWS credentials** come only from environment variables (`AWS_ACCESS_KEY_ID`,
  `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`). IMDSv2, IRSA (web identity) and profile
  files are not implemented yet.
- **File watching polls** (default 200 ms). There is no inotify or kqueue backend.
- **OTLP is JSON only.** There is no protobuf or gRPC exporter. **Loki uses JSON push**,
  not snappy protobuf.
- **The disk buffer does synchronous file IO** inside the sink task. That is fine at
  segment granularity, but it should move to `spawn_blocking`. Replay order relative to
  live traffic is not strict.
- **No multiline merge** for raw (non-JSON) Java stack traces. Traces inside a JSON field
  are handled.
- **No Kubernetes API enrichment.** Pod, namespace and container come from the CRI file
  name. Labels and annotations would need a watch on the API server.
- **Event-time windows** (`time_source: event`) are intended for replay and `analyze`.
  Live pipelines should use processing time, which is the default.
- **Drain state is in memory.** Templates are re-learned after a restart (persisting the
  tree is next), so new-template flags after a restart are suppressed only by the warm-up.
  The error-spam state is in memory too: after a restart, each template gets a fresh
  `keep_first` budget.
- **The error-spam guarantee is per Drain template.** Two different errors that Drain merges
  into one template (same length, ≥ `sim_threshold` similar) are distinct only until the
  template has generalised; later variants are counted and sampled in the summary, not kept
  verbatim. Mark the distinguishing field in `important_fields`, or raise `sim_threshold`, if
  that matters for a source.
- **Diagnosis knowledge is a curated rule file.** Causes outside it fall back to a generic
  category (`error-loop`, `noisy-template`). Source-based rules need a `source`/`service`/
  `host` field; plain-text logs without one are classified by template shape only.
- Next steps: an LLM-assisted explanation of findings for a downstream incident-triage agent,
  persisted Drain snapshots, and a per-tenant cost model (bytes → $) in the diagnosis.

## License

[MIT](LICENSE)
