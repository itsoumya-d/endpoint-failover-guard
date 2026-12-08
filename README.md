# endpoint-failover-guard

Deterministic multi-endpoint failover selector, cursor-replay deduplication guard, and data-driven country operational compliance auditor written in Go 1.22 (standard library only).

## Who It Is For & The Problem

Infrastructure engineers operating distributed RPC, WebSocket, and streaming backends face costly outages and duplicate writes when slow/unhealthy primary nodes lack automated failover, restarted workers replay committed epochs, or regional protection controls are checked ad hoc without source-linked evidence.

## Measured Impact

Evaluated against `testdata/eval_cases.json` and `testdata/sg_obligations_eval.json` using `go run ./cmd/guard` and `go test -v -race ./...`:
- **Naive primary-only baseline (`eval_cases.json`)**: `0 / 12` controls matched (`0.0%` — misses failover rescues, plain HTTP/WS endpoints, duplicate epochs, and PDPC disclosure/breach thresholds)
- **Guarded evaluator (`eval_cases.json`)**: `12 / 12` controls matched (`100.0%`)
- **Singapore PDPA obligations (`go run ./cmd/guard --country sg --eval testdata/sg_obligations_eval.json`)**: `5 / 10` before -> **`10 / 10`** after (`1.348 ms` across `1,000` in-memory evaluations; `7 / 7` Go tests + `1 / 1` watch test passing)

## Quick Start

```bash
go test -v -race ./...
go run ./cmd/guard --country sg
python3 -m unittest discover -s tests -p "test_*.py" -v
```

Container run:
```bash
docker build -t endpoint-failover-guard .
docker run --rm endpoint-failover-guard --country sg
```

## Covered Packs (rules as of 2026-12-08)

| Pack Code | Scope | Official Sources |
|---|---|---|
| `sg` | Singapore PDPC DPO/policy, 3-calendar-day (72h) & >= 500-individual / significant-harm breach notice, Retention Limitation, Transfer Limitation, TLS failover quorum | [PDPC Obligations](https://www.pdpc.gov.sg/data-protection-obligations), [PDPC Breach Guide](https://www.pdpc.gov.sg/organisations/e-services/report-your-organisations-data-breach) |
| `default` | Baseline 2-endpoint TLS quorum & 400ms SLA | [PDPC Obligations](https://www.pdpc.gov.sg/data-protection-obligations) |

Not legal or tax advice - check the official source.

## How It Stays Current

- `sources.lock.json` pins every official `source_url` with `checked_on: 2026-12-08`.
- `.github/workflows/watch.yml` runs `python3 scripts/watch.py` daily at `06:00 UTC` (and via `workflow_dispatch`), always exiting `0` if an upstream page is unavailable and opening a `Source changed:` issue whenever normalized page hashes differ so a human approves rule-pack edits.

## Stack, Dependencies & Limits

- **Zero external dependencies**: uses Go 1.22 standard library for core evaluation and Python 3.11 standard library for source watching.
- **Not covered yet**: active TCP/TLS socket dialing against live production endpoints, external distributed lock stores for cross-host cursor state, MAS Notice 626/TRM financial sector controls, and IRAS corporate accounting retention rules.
- **License**: [MIT](./LICENSE)
