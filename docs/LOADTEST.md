# Load testing

Fortress ships a self-contained harness plus standard k6 / wrk scripts.

> **Honesty first.** Load numbers are **relative to the machine** that runs them. A shared container is **not** a
> benchmark host. Use these to **compare configs and catch regressions**; for **absolute, publishable** figures
> run on a fixed, known, isolated host (pinned CPU/RAM, nothing else contending) and report that host's spec.
> Fortress does not publish numbers it cannot reproduce.

## 1. Built-in harness (no external tool) — `tools/loadtest.py`
```
# raw gate throughput, in-process (deterministic, CI-safe)
python -m tools.loadtest --asgi --duration 5 --concurrency 32 --json

# against a running instance over real HTTP
python -m tools.loadtest --url http://127.0.0.1:8000 --duration 30 --concurrency 100 --path /

# no --url and no --asgi: boots a local `uvicorn fortress_app:app` and drives it
python -m tools.loadtest --duration 10 --concurrency 64
```
Reports requests, throughput (req/s), error rate, latency **p50/p90/p95/p99/max** and a **status histogram**.

**Interpreting the status mix:** `--path` defaults to the health route for the current mode (`/healthz`, or
`/.fortress/healthz` in gateway/forward-auth mode). A single client IP hammering it sees the real sequence: the
first ~60 requests are served (`200`), then rate-limited (`429`), then banned (`403`). That is the **per-source
abuse defense working as designed**, so a single-source run mostly measures the **gate's reject throughput under
flood**, which is what you want to size for a volumetric attack. To measure the **success path** (`200`s), drive
it the way real traffic arrives: many source IPs (k6, distributed) or authenticated sessions.

The harness warns when the **first** request is already refused, because then the whole run measured refusals of
a path that isn't a route for this mode. (v31's published sample, ~3,970 req/s, made exactly that mistake: it hit
`/.fortress/healthz` in default mode, where it isn't a route. v32 fixes the default and adds the warning.)

Reference run on the development container (in-process, 32 concurrent, one external source, v32): ~3,070 req/s,
p50 0.29 ms, p99 0.72 ms, status `{200: 59, 429: 10, 403: 9,135}`. Relative only, as above. In-process runs present
as an ordinary external client from a per-run 198.51.100.x address, never as the loopback trusted proxy.

## 2. k6 (recommended for a fixed host) — `deploy/loadtest/fortress.js`
```
k6 run -e TARGET=https://fortress.example -e PATH=/.fortress/healthz \
       -e VUS=200 -e HOLD=2m -e MAX_P95_MS=250 deploy/loadtest/fortress.js
```
k6's virtual users come from many connections, avoiding the single-source abuse trip, and the run **fails** if
p95 latency or the error rate breach the thresholds — drop it into CI against a staging host for SLO gating.

## 3. wrk — `deploy/loadtest/fortress.lua`
```
FORTRESS_PATH=/.fortress/healthz wrk -t4 -c100 -d30s -s deploy/loadtest/fortress.lua https://fortress.example
```

## What to measure
- **Reject throughput** under single-source flood (abuse path) — the built-in harness, one source.
- **Success throughput + latency** under realistic distributed load — k6 with many VUs against a staging host.
- **Regression gating** — same config, same host, compare runs; fail CI on a p95/error-rate regression.
