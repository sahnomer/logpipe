# Scenario Catalog — Shared Format

Every tool that uses this catalog is designed and tested against **scenarios**: realistic production problems.
The core idea: **one symptom, many root causes.** A pod restarting with `OOMKilled` can be a memory leak,
a limit set too low, a traffic spike, or a noisy sidecar. A tool that only recognises one shape is useless
in production. Each scenario therefore has several **variants** that look similar from the outside but
differ in root cause and remediation. Tools must tell them apart from evidence.

## Layout

```
scenarios/
  <category>/<scenario-id>/
    scenario.yaml                 # metadata + variants (format below)
    fixtures/<variant-id>/        # offline evidence snapshot for that variant
      k8s.json                    # optional: {"items": [ ...k8s objects incl. Events... ]}
      logs.jsonl                  # optional: one JSON log record per line {ts, source, level, message, ...}
      metrics.json                # optional: {"series":[{"name","labels":{},"points":[[unix_ts, value], ...]}]}
      cloudtrail.jsonl            # optional: one CloudTrail record per line (real AWS shape)
      aws.json                    # optional: AWS describe-* API outputs keyed by "service:Operation"
      terraform-plan.json         # optional: `terraform show -json` output
      alert.json                  # optional: the triggering alert (Alertmanager webhook or CloudWatch alarm/SNS payload)
      requirements.yaml           # optional: infrastructure intent spec (architecture scenarios, consumed by infrastructure generators)
      expected.json               # REQUIRED: ground truth for evaluation (format below)
    inject/<variant-id>/          # optional: how to reproduce live (k8s manifests, scripts, terraform)
```

Categories: `kubernetes`, `aws`, `network`, `cost`, `security`, `observability`, `llm`, `architecture`.

For `architecture` scenarios the "symptom" is a request (e.g. "web app + database") and each variant is a
different set of constraints (budget, availability, compliance, traffic shape) that leads to a different correct
architecture. `root_cause_category` holds the expected primary pattern slug; extra fields such as
`expected_decisions` are allowed and ignored by tools that do not need them.

Fixtures make every tool testable **offline, in CI, with zero AWS spend**. The `inject/` dir reproduces
the same situation on a real cluster (k3d locally, or EKS) when we want a live demo.

## scenario.yaml

```yaml
id: pod-oomkilled                 # unique, kebab-case, equals directory name
title: Pod repeatedly OOMKilled
category: kubernetes
severity: high                    # low | medium | high | critical
symptoms:                         # what an on-call engineer sees first (shared by all variants)
  - Pod restart count increasing
  - Last termination reason OOMKilled
tags: [memory, eks, restarts]
consumers: [<tool>, ...]         # which tools should handle it
variants:
  - id: memory-leak
    summary: Application leaks memory; usage grows linearly until the limit regardless of traffic
    root_cause: Unbounded in-process cache in the application
    distinguishing_evidence:      # what separates THIS variant from the others
      - Memory grows steadily between restarts even at flat request rate
    remediation:
      - Fix the leak / bound the cache; raising the limit only delays the crash
    live_inject: inject/memory-leak/  # optional
```

## expected.json (ground truth)

```json
{
  "scenario": "pod-oomkilled",
  "variant": "memory-leak",
  "root_cause_category": "application-memory-leak",
  "root_cause_keywords": ["leak", "cache", "unbounded"],
  "affected_resources": ["deployment/checkout-api"],
  "must_cite_evidence": ["OOMKilled", "memory grows"],
  "red_herrings": ["a recent unrelated ConfigMap change"],
  "remediation_keywords": ["fix leak", "bound cache"]
}
```

`root_cause_category` is a stable slug used for scoring (exact match). Keywords are used for fuzzy scoring.
`red_herrings` lists evidence deliberately planted to mislead — a good tool must NOT blame these.

## Rules for adding scenarios

1. At least **2 variants** per scenario, ideally 3–4, with overlapping symptoms. Variants must differ in
   `root_cause_category`, unless `scenario.yaml` sets `allow_shared_root_causes: <reason>` (same flaw,
   different context, e.g. severity escalation or provider).
2. Every variant has `fixtures/<variant>/expected.json`.
3. Fixtures use **real API shapes** (real Kubernetes object JSON, real CloudTrail record fields,
   real AWS SDK response shapes) so code written against them works against the real thing.
4. Include at least one red herring in variants where it is realistic.
5. No real account IDs, keys, or personal data — use `123456789012`, `example.com`, etc.
