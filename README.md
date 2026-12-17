# endpoint-failover-guard

Deterministic multi-endpoint failover selector, cursor-replay deduplication guard, and data-driven country operational compliance auditor written in Go 1.22 (standard library only).

## Who It Is For & The Problem

Infrastructure engineers operating distributed RPC, WebSocket, and streaming backends face costly outages and duplicate writes when slow/unhealthy primary nodes lack automated failover, restarted workers replay committed epochs, or regional protection controls are checked ad hoc without source-linked evidence.

## Measured Impact

Evaluated against `testdata/eval_cases.json`, `testdata/sg_obligations_eval.json`, and `testdata/de_obligations_eval.json` using `go run ./cmd/guard` and `go test -v -race ./...`:
- **Naive primary-only baseline (`eval_cases.json`)**: `0 / 12` controls matched (`0.0%` — misses failover rescues, plain HTTP/WS endpoints, duplicate epochs, and PDPC disclosure/breach thresholds)
- **Guarded evaluator (`eval_cases.json`)**: `12 / 12` controls matched (`100.0%`)
- **Singapore PDPA obligations (`go run ./cmd/guard --country sg --eval testdata/sg_obligations_eval.json`)**: `5 / 10` before -> **`10 / 10`** after (`1.348 ms` across `1,000` in-memory evaluations)
- **Germany BDSG obligations (`go run ./cmd/guard --country de --eval testdata/de_obligations_eval.json`)**: `4 / 10` before -> **`10 / 10`** after (`1.694 ms` across `1,000` in-memory evaluations; `12 / 12` Go tests + `1 / 1` watch test passing)
- **Cross-cutting design review gate (`go run ./cmd/guard --country sg --design-review testdata/design_review_eval.json`)**: `1 / 6` primary-only baseline -> **`6 / 6`** controls matched after (`1.978 ms` across `1,000` reviews; `22 / 22` Go tests passing)

## Cross-Cutting Design Review Gate

`guard.EvaluateDesignReview(pack, spec, ledgerPath)` validates service design specs before launch across security (threat model, `<=90d` secret rotation, inline credential detection), operational integrity (`<=400ms` p99 SLO, HTTPS runbook + rollback plan, idempotency guarantee, endpoint failover quorum), architectural clarity (HTTPS ADR, bounded downstream blast radius), generative AI human oversight (assigned reviewer, pinned eval dataset, fail-closed deterministic fallback), and country regulatory compliance (`EvaluateWithPack`).

```bash
go run ./cmd/guard --country sg --design-review testdata/design_review_eval.json
```

Limits: checks structured release metadata and endpoint probes statically rather than verifying external KMS rotations or live traffic tracing.

## Quick Start

```bash
go test -v -race ./...
go run ./cmd/guard --country sg
go run ./cmd/guard --country de --eval testdata/de_obligations_eval.json
python3 -m unittest discover -s tests -p "test_*.py" -v
```

Container run:
```bash
docker build -t endpoint-failover-guard .
docker run --rm endpoint-failover-guard --country sg
```

## Covered Packs (rules as of 2026-12-11)

| Pack Code | Scope | Official Sources |
|---|---|---|
| `sg` | Singapore PDPC DPO/policy, 3-calendar-day (72h) & >= 500-individual / significant-harm breach notice, Retention Limitation, Transfer Limitation, TLS failover quorum | [PDPC Obligations](https://www.pdpc.gov.sg/data-protection-obligations), [PDPC Breach Guide](https://www.pdpc.gov.sg/organisations/e-services/report-your-organisations-data-breach) |
| `de` | Germany BDSG § 38 DPO threshold (>= 20 staff or Art. 35 DPIA), § 65 72h breach notice, § 75 retention/erasure, §§ 78–79 cross-border transfers, § 64 availability & TLS failover quorum | [BDSG § 38](https://www.gesetze-im-internet.de/bdsg_2018/__38.html), [BDSG § 64](https://www.gesetze-im-internet.de/bdsg_2018/__64.html), [BDSG § 65](https://www.gesetze-im-internet.de/bdsg_2018/__65.html), [BDSG § 75](https://www.gesetze-im-internet.de/bdsg_2018/__75.html), [BDSG § 78](https://www.gesetze-im-internet.de/bdsg_2018/__78.html), [BDSG § 79](https://www.gesetze-im-internet.de/bdsg_2018/__79.html) |
| `default` | Baseline 2-endpoint TLS quorum & 400ms SLA | [PDPC Obligations](https://www.pdpc.gov.sg/data-protection-obligations) |

Not legal or tax advice - check the official source.

## How It Stays Current

- **What is watched**: `sources.lock.json` pins every official `source_url` (`sg`: PDPC obligations and data-breach guidance; `de`: BDSG §§ 38, 64, 65, 75, 78, 79).
- **When it runs**: `.github/workflows/watch.yml` runs `python3 scripts/watch.py` daily at `06:00 UTC` (and via `workflow_dispatch`), always exiting `0` and logging unreachable pages to `GITHUB_STEP_SUMMARY` so scheduled runs never fail red.
- **Human-approved rule changes & runtime freshness**: Whenever normalized page hashes change, `watch.py` records `watch/<country>/<YYYY-MM-DD>.json`, updates `watch/latest.json` (`country`, `changed_on`), and opens a `Source changed:` issue — a human approves every edit to `packs/`. At runtime, `go run ./cmd/guard --country sg --tz Asia/Singapore` (`ResolveSettings` defaulting to system timezone) reads `watch/latest.json` for that country and emits a staleness warning if `rules_as_of` trails `changed_on` (`0/6` runtime staleness checks before -> `6/6` Go/Python watch & freshness tests passing).

## Stack, Dependencies & Limits

- **Zero external dependencies**: uses Go 1.22 standard library for core evaluation and Python 3.11 standard library for source watching.
- **Not covered yet**: active TCP/TLS socket dialing against live production endpoints, external distributed lock stores for cross-host cursor state, MAS Notice 626/TRM financial sector controls, IRAS corporate accounting retention rules, GDPR Art. 28/30 RoPA registers, and BSI C5 cloud attestation controls.
- **License**: [MIT](./LICENSE)
