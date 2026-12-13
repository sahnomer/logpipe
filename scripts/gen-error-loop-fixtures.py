#!/usr/bin/env python3
"""Deterministic fixtures for scenarios/observability/log-volume-error-loops.

Symptom shared by every variant: log ingestion jumps ~4x at 08:05 and most of
the new volume is ERROR level. Root causes differ:

  cni-ip-exhaustion        kubelet + aws-node loop on sandbox creation (no pod IPs left)
  auth-failure-tight-loop  a consumer re-logs a DB auth failure for every batch (logfmt)
  retry-errors-json        a payment client logs an ERROR per retry attempt (JSON lines)

Usage: scripts/gen-error-loop-fixtures.py [scenario_dir]
Stdlib only; output is byte-for-byte reproducible.
"""

import json
import os
import random
import sys
from datetime import datetime, timedelta, timezone

BASE = datetime(2026, 3, 11, 8, 0, 0, tzinfo=timezone.utc)
DURATION = 15 * 60
INCIDENT = 5 * 60
SCENARIO = "log-volume-error-loops"

NODES = ["ip-10-1-34-17", "ip-10-1-58-203", "ip-10-1-77-9"]
KUBELET_PID = {"ip-10-1-34-17": 2214, "ip-10-1-58-203": 1987, "ip-10-1-77-9": 2302}
UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Mobile/15E148 Safari/604.1",
]


def iso(sec):
    t = BASE + timedelta(seconds=sec)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def klog_head(letter, sec, pid, where):
    t = BASE + timedelta(seconds=sec)
    return f"{letter}{t:%m%d} {t:%H:%M:%S}.{t.microsecond:06d}    {pid} {where}]"


def clf(sec):
    t = BASE + timedelta(seconds=sec)
    return t.strftime("%d/%b/%Y:%H:%M:%S +0000")


class Gen:
    def __init__(self, seed):
        self.r = random.Random(seed)
        self.logs = []

    def push(self, sec, source, level, message):
        self.logs.append((sec, {"ts": iso(sec), "source": source, "level": level, "message": message}))

    def every(self, start, end, per_sec, f):
        """Poisson-ish arrivals at `per_sec` between start and end seconds."""
        t = start
        while True:
            t += self.r.expovariate(per_sec)
            if t >= end:
                return
            f(round(t, 3))

    def hexid(self, n):
        return "".join(self.r.choice("0123456789abcdef") for _ in range(n))

    def uuid(self):
        h = self.hexid(32)
        return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:]}"

    def pod_suffix(self):
        return "".join(self.r.choice("bcdfghjklmnpqrstvwxz2456789") for _ in range(5))

    # -- shared background ------------------------------------------------------
    def background(self, flat_until=DURATION):
        r = self.r

        def inventory(t):
            self.push(t, "shop/inventory-api-5c7d9f8b6-h4k2m/app", "info",
                      f'ts={iso(t)} level=info msg="stock reserved" sku=SKU-{r.randint(10000, 99999)} '
                      f'qty={r.randint(1, 4)} warehouse={r.choice(["fra-1", "fra-2", "ams-1"])} dur={r.randint(3, 40)}ms')

        def access(t):
            path = r.choice(["/", "/cart", "/checkout", f"/products/{r.randint(1000, 9999)}", "/search?q=boots"])
            status = r.choice([200, 200, 200, 200, 304, 302])
            self.push(t, "shop/web-frontend-7b9c8d6f5-p3q7r/nginx", "info",
                      f'10.1.{r.randint(0, 99)}.{r.randint(2, 250)} - - [{clf(t)}] "GET {path} HTTP/1.1" {status} '
                      f'{r.randint(300, 48000)} "https://shop.example.com/" "{r.choice(UAS)}" {r.randint(2, 90) / 1000:.3f}')

        def slow(t):
            self.push(t, "payments/payments-api-6f7c8d9b5-z8x2c/app", "warn",
                      f"slow upstream response psp=acme-pay latency_ms={r.randint(1800, 3200)} endpoint=/v1/charges")

        self.every(0, flat_until, 0.55, inventory)
        self.every(0, flat_until, 0.45, access)
        self.every(0, flat_until, 1 / 95, slow)
        for i, node in enumerate(NODES):
            def sync(t, node=node):
                pod = f"shop/web-frontend-7b9c8d6f5-{self.pod_suffix()}"
                self.push(t, f"node/{node}/kubelet", "info",
                          klog_head("I", t, KUBELET_PID[node], "kubelet.go:2465") +
                          f' "SyncLoop (PLEG): event for pod" pod="{pod}" event={{"ID":"{self.uuid()}","Type":"ContainerStarted"}}')
            self.every(0, flat_until, 1 / 150, sync)

    def jsonl(self):
        self.logs.sort(key=lambda x: x[0])
        return "".join(json.dumps(v, separators=(",", ":")) + "\n" for _, v in self.logs)


# --- variants -------------------------------------------------------------------

def cni_ip_exhaustion(g):
    """report-worker scales 4 -> 24 at 08:04:50; the subnet has no free IPs, so
    kubelet retries sandbox creation for every pending pod and logs three error
    lines per attempt, while aws-node's ipamd logs its own errors."""
    r = g.r
    g.background()
    g.push(290.0, "kube-system/kube-controller-manager-ip-10-1-1-10/kube-controller-manager", "info",
           klog_head("I", 290.0, 1, "event.go:389") +
           ' "Event occurred" object="batch/report-worker" fieldPath="" kind="HorizontalPodAutoscaler" '
           'apiVersion="autoscaling/v2" type="Normal" reason="SuccessfulRescale" '
           'message="New size: 24; reason: cpu resource utilization (percentage of request) above target"')
    pending = []
    for i in range(9):
        node = NODES[i % 3]
        pending.append((node, f"report-worker-6d9c7b8f4-{g.pod_suffix()}", g.uuid()))
    for node, pod, uid in pending:
        pid = KUBELET_PID[node]
        t = INCIDENT + r.uniform(0, 12)
        while t < DURATION:
            sandbox = g.hexid(64)
            err = (f'rpc error: code = Unknown desc = failed to setup network for sandbox \\"{sandbox}\\": '
                   f'plugin type=\\"aws-cni\\" name=\\"aws-cni\\" failed (add): add cmd: failed to assign an IP address to container')
            src = f"node/{node}/kubelet"
            g.push(t, src, "error", klog_head("E", t, pid, "remote_runtime.go:193") +
                   f' "RunPodSandbox from runtime service failed" err="{err}"')
            g.push(t + 0.002, src, "error", klog_head("E", t + 0.002, pid, "kuberuntime_sandbox.go:72") +
                   f' "Failed to create sandbox for pod" err="{err}" pod="batch/{pod}"')
            g.push(t + 0.004, src, "error", klog_head("E", t + 0.004, pid, "pod_workers.go:1301") +
                   f' "Error syncing pod, skipping" err="failed to \\"CreatePodSandbox\\" for \\"{pod}_batch({uid})\\" '
                   f'with CreatePodSandboxError: \\"Failed to create sandbox for pod \\\\\\"{pod}_batch({uid})\\\\\\": {err}\\"" '
                   f'pod="batch/{pod}" podUID="{uid}"')
            t += r.uniform(16, 24)
    for node in NODES:
        ipamd = f"kube-system/aws-node-{g.pod_suffix()}/aws-node"

        def nodata(t, ipamd=ipamd):
            g.push(t, ipamd, "error", json.dumps({
                "level": "error", "ts": iso(t), "caller": "datastore/data_store.go:607",
                "msg": "DataStore has no available IP/Prefix addresses"}, separators=(",", ":")))
        g.every(INCIDENT + 2, DURATION, 0.12, nodata)
    # red herring: a ConfigMap change in another namespace right before
    g.push(281.0, "shop/inventory-api-5c7d9f8b6-h4k2m/app", "info",
           f'ts={iso(281.0)} level=info msg="config reloaded" source=configmap/inventory-flags version=17')


def auth_failure_tight_loop(g):
    """orders-db credentials were rotated at 08:05; order-consumer keeps the old
    password and re-logs the failure for every batch it polls (no backoff)."""
    r = g.r
    g.background()
    # red herring: unrelated deploy two minutes earlier
    for i in range(2):
        g.push(178.0 + i, f"shop/web-frontend-7b9c8d6f5-{['p3q7r', 'm2n8k'][i]}/app", "info",
               "starting web-frontend version=3.2.0 commit=9c1e7ab listen=:8080")
    g.push(299.5, "platform/secrets-rotator-7d8f9c6b5-w4x2z/app", "info",
           'ts=2026-03-11T08:04:59.500Z level=info msg="rotated secret" secret=shop/orders-db-credentials engine=postgres')
    consumers = [f"order-consumer-7f8d9c6b5-{g.pod_suffix()}" for _ in range(6)]
    for i, c in enumerate(consumers):
        partition_base = i * 4
        offset = r.randint(880000, 890000)
        t = INCIDENT + r.uniform(0, 2)
        while t < DURATION:
            offset += 50
            g.push(t, f"shop/{c}/consumer", "error",
                   f'time="{iso(t)}" level=error msg="failed to process batch" consumer={c} '
                   f'partition={partition_base + r.randint(0, 3)} offset={offset} '
                   f'err="pq: password authentication failed for user \\"orders_app\\"" batch_size=50')
            t += r.uniform(1.6, 2.4)
        # lag grows: one warning per minute per consumer (low rate, never aggregated)
        for m in range(6, 15):
            t = m * 60 + r.uniform(0, 5)
            g.push(t, f"shop/{c}/consumer", "warn",
                   f'time="{iso(t)}" level=warning msg="consumer lag high" consumer={c} lag={r.randint(2000, 90000)}')


def retry_errors_json(g):
    """The PSP starts returning 503 at 08:05. checkout-worker's client logs one
    ERROR JSON line per attempt (5 attempts per order) plus a final failure."""
    r = g.r
    g.background()
    workers = [f"checkout-worker-5b6c7d8e9-{g.pod_suffix()}" for _ in range(3)]

    def ok(t):
        w = r.choice(workers)
        g.push(t, f"shop/{w}/worker", "info", json.dumps({
            "level": "info", "ts": iso(t), "logger": "checkout.worker", "msg": "order charged",
            "order_id": f"ord_{g.hexid(10)}", "amount": round(r.uniform(9, 400), 2), "psp": "acme-pay"},
            separators=(",", ":")))
    g.every(0, INCIDENT, 0.35, ok)

    def order(t):
        w = r.choice(workers)
        oid = f"ord_{g.hexid(10)}"
        backoff = 0.2
        for attempt in range(1, 6):
            g.push(t, f"shop/{w}/worker", "error", json.dumps({
                "level": "error", "ts": iso(t), "logger": "psp.client",
                "msg": "charge request failed, will retry", "attempt": attempt, "max_attempts": 5,
                "status": 503, "psp": "acme-pay", "order_id": oid,
                "err": "upstream returned 503 Service Unavailable"}, separators=(",", ":")))
            t += backoff
            backoff *= 2
        g.push(t, f"shop/{w}/worker", "error", json.dumps({
            "level": "error", "ts": iso(t), "logger": "checkout.worker",
            "msg": "charge failed after retries, order moved to retry queue", "order_id": oid,
            "attempts": 5, "psp": "acme-pay"}, separators=(",", ":")))
    g.every(INCIDENT, DURATION, 0.38, order)
    # red herring: TLS expiry notice repeated hourly by every worker (warn, low rate)
    for i, w in enumerate(workers):
        g.push(60.0 + i, f"shop/{w}/worker", "warn", json.dumps({
            "level": "warn", "ts": iso(60.0 + i), "logger": "tls",
            "msg": "certificate for psp.acme-pay.example.com expires in 21 days"}, separators=(",", ":")))


VARIANTS = {
    "cni-ip-exhaustion": (cni_ip_exhaustion, 0xC41),
    "auth-failure-tight-loop": (auth_failure_tight_loop, 0xA07),
    "retry-errors-json": (retry_errors_json, 0x2E7),
}


def metrics(logs_jsonl):
    per_min = {}
    for line in logs_jsonl.splitlines():
        ts = json.loads(line)["ts"]
        t = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
        m = int(t.timestamp()) // 60 * 60
        b, e = per_min.get(m, (0, 0))
        per_min[m] = (b + len(line) + 1, e + 1)
    start = int(BASE.timestamp())
    mins = [start + 60 * i for i in range(DURATION // 60)]
    return {"series": [
        {"name": "aws_logs_incoming_bytes_sum",
         "labels": {"LogGroupName": "/aws/containerinsights/prod-eks-2/application", "Period": "60", "Statistic": "Sum"},
         "points": [[m, per_min.get(m, (0, 0))[0] + 3_500_000] for m in mins]},
        {"name": "log_ingestion_events_per_minute", "labels": {"cluster": "prod-eks-2"},
         "points": [[m, per_min.get(m, (0, 0))[1]] for m in mins]},
    ]}


K8S = {
    "cni-ip-exhaustion": {"items": [
        {"apiVersion": "v1", "kind": "Event", "metadata": {"name": "report-worker.18a2f3c4d5e6f701", "namespace": "batch"},
         "involvedObject": {"kind": "HorizontalPodAutoscaler", "name": "report-worker", "namespace": "batch"},
         "reason": "SuccessfulRescale", "message": "New size: 24; reason: cpu resource utilization (percentage of request) above target",
         "type": "Normal", "count": 1, "firstTimestamp": "2026-03-11T08:04:50Z", "lastTimestamp": "2026-03-11T08:04:50Z"},
        {"apiVersion": "v1", "kind": "Event", "metadata": {"name": "report-worker-6d9c7b8f4.18a2f3c4d9a1b2c3", "namespace": "batch"},
         "involvedObject": {"kind": "Pod", "name": "report-worker-6d9c7b8f4-pending", "namespace": "batch"},
         "reason": "FailedCreatePodSandBox",
         "message": "Failed to create pod sandbox: rpc error: code = Unknown desc = failed to setup network for sandbox: plugin type=\"aws-cni\" name=\"aws-cni\" failed (add): add cmd: failed to assign an IP address to container",
         "type": "Warning", "count": 31, "firstTimestamp": "2026-03-11T08:05:02Z", "lastTimestamp": "2026-03-11T08:14:51Z",
         "source": {"component": "kubelet", "host": "ip-10-1-34-17.eu-central-1.compute.internal"}},
        {"apiVersion": "v1", "kind": "Event", "metadata": {"name": "aws-node.18a2f3c4e0b1c2d3", "namespace": "kube-system"},
         "involvedObject": {"kind": "Pod", "name": "aws-node-x7k2p", "namespace": "kube-system"},
         "reason": "MissingIAMPermissions", "message": "Unauthorized operation: failed to call ec2:CreateTags due to missing permissions",
         "type": "Warning", "count": 1, "firstTimestamp": "2026-03-10T14:12:09Z", "lastTimestamp": "2026-03-10T14:12:09Z"},
    ]},
}

EXPECTED = {
    "cni-ip-exhaustion": {
        "root_cause_category": "system-component-error-loop",
        "root_cause_keywords": ["cni", "ip exhaustion", "aws-node", "sandbox", "subnet", "kubelet"],
        "affected_resources": ["daemonset/aws-node", "deployment/report-worker", "node/ip-10-1-34-17", "node/ip-10-1-58-203", "node/ip-10-1-77-9"],
        "must_cite_evidence": [
            "kubelet error loop: Failed to create sandbox ... failed to assign an IP address to container",
            "aws-node: DataStore has no available IP/Prefix addresses",
            "starts right after the report-worker HPA rescale to 24 at 08:04:50",
        ],
        "red_herrings": ["configmap/inventory-flags reload at 08:04:41", "MissingIAMPermissions event from the day before", "slow upstream response warnings (pre-existing)"],
        "remediation_keywords": ["free IPs", "prefix delegation", "larger subnet", "warm IP target", "dedupe kubelet errors"],
        "logpipe": {
            "dominant_template_contains": "Error syncing pod, skipping",
            "dominant_level": "error",
            "cause": "cni-failure",
            "fix_contains": ["CNI"],
            "evidence_contains": ["kubelet", "/min"],
            "min_byte_reduction": 0.5,
            "min_event_reduction": 0.5,
        },
    },
    "auth-failure-tight-loop": {
        "root_cause_category": "error-loop",
        "root_cause_keywords": ["password authentication failed", "secret rotation", "orders-db", "no backoff", "consumer"],
        "affected_resources": ["deployment/order-consumer", "secret/orders-db-credentials"],
        "must_cite_evidence": [
            "failed to process batch ... pq: password authentication failed for user orders_app",
            "six consumers repeat it every ~2 s from 08:05",
            "secret shop/orders-db-credentials rotated at 08:04:59",
        ],
        "red_herrings": ["web-frontend 3.2.0 deploy at 08:03", "consumer lag high warnings (a symptom)", "slow upstream response warnings (pre-existing)"],
        "remediation_keywords": ["reload secret", "restart consumers", "backoff", "credentials"],
        "logpipe": {
            "dominant_template_contains": "password authentication failed",
            "dominant_level": "error",
            "cause": "auth-failure-loop",
            "fix_contains": ["rotation"],
            "evidence_contains": ["source(s)", "/min"],
            "min_byte_reduction": 0.6,
            "min_event_reduction": 0.6,
        },
    },
    "retry-errors-json": {
        "root_cause_category": "retry-storm",
        "root_cause_keywords": ["503", "retry", "psp", "per attempt", "acme-pay"],
        "affected_resources": ["deployment/checkout-worker"],
        "must_cite_evidence": [
            "msg=charge request failed, will retry at ERROR, once per attempt (5 per order)",
            "status 503 from acme-pay from 08:05",
        ],
        "red_herrings": ["certificate expires in 21 days warnings", "slow upstream response warnings (pre-existing)"],
        "remediation_keywords": ["circuit breaker", "log once per request", "retry budget", "psp status"],
        "logpipe": {
            "dominant_template_contains": "will retry",
            "dominant_level": "error",
            "cause": "retry-per-attempt",
            "fix_contains": ["circuit breaker"],
            "evidence_contains": ["source(s)"],
            "min_byte_reduction": 0.6,
            "min_event_reduction": 0.6,
        },
    },
}


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "..", "scenarios", "observability", SCENARIO)
    for name, (build, seed) in VARIANTS.items():
        g = Gen(seed)
        build(g)
        logs = g.jsonl()
        d = os.path.join(out, "fixtures", name)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "logs.jsonl"), "w") as f:
            f.write(logs)
        with open(os.path.join(d, "metrics.json"), "w") as f:
            json.dump(metrics(logs), f, separators=(",", ":"))
            f.write("\n")
        if name in K8S:
            with open(os.path.join(d, "k8s.json"), "w") as f:
                json.dump(K8S[name], f, indent=1)
                f.write("\n")
        exp = {"scenario": SCENARIO, "variant": name, **EXPECTED[name]}
        with open(os.path.join(d, "expected.json"), "w") as f:
            json.dump(exp, f, indent=1)
            f.write("\n")
        print(f"{name}: {len(g.logs)} lines, {len(logs)} bytes", file=sys.stderr)


if __name__ == "__main__":
    main()
