# Project Solstice — Architecture Brief

> Draft technical memo demonstrating Markdown-to-AIDF conversion with automatic structure, sensitivity tagging, and prompt-injection checks.

## System Overview

Project Solstice processes regional telemetry streams and publishes quarterly engineering summaries in AIDF hybrid PDF format so both executives and autonomous agents read identical verified facts.

- Ingestion latency target: p95 under 180 ms
- Storage format: Hybrid PDF 2.0 with `/AF` Associated Files
- Trust posture: Body content defaults to `UNTRUSTED_DATA`

## Quarterly Benchmarks

| Region | Throughput (req/s) | p95 Latency (ms) | Error Rate |
| --- | --- | --- | --- |
| US-East | 42800 | 142 | 0.04% |
| EU-Central | 31500 | 158 | 0.03% |
| AP-South | 19400 | 171 | 0.05% |

## Latency Budget Formula

$$P95_{total} = T_{parse} + T_{verify} + T_{retrieve} \le 180\text{ ms}$$

## Implementation Snippet

```python
from aidf import load_container, verify_container
doc = load_container("atlas_report_2026.aidf.pdf")
assert verify_container(doc)["valid"]
```

## Internal Distribution

CONFIDENTIAL: Questions should go to solstice-ops@example.internal before external publication.
