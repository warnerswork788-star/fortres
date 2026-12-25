# Fortress — production soak run-plan (Gate 0.2)

The soak proves Fortress stays correct and stable under sustained, realistic traffic over time — the half of
Gate 0 that no amount of unit testing can stand in for (see `docs/GATE0.md`, Gate 0.2). The harness is in the
repo (`attacks/soak.py`); **running it for real, at your scale, for ≥ 2 weeks, is the part only you can do.**

## 1. Deploy the way you'd run in production (fail-closed)
- Strong secrets: `SERVER_SECRET` (32+ random chars), `GATEWAY_SECRET`; per-tenant secrets if `MULTI_TENANT=1`.
- Shared store so workers agree: `STORE=redis` with a real `REDIS_URL` (SQLite only for a single host).
- Run under the slowloris guard: `uvicorn fortress_app:app --http fortress_app:GuardedH11Protocol` with the
  worker count you'll run in production, behind your real TLS terminator.
- `FAIL_OPEN` **off** (default). `COOKIE_SECURE` on (real HTTPS). Set `ALLOWED_HOSTS` (or the tenant table).
- Point `UPSTREAM_URL` (or each tenant's `upstream_url`) at a representative backend, not a trivial echo.

## 2. Decide your acceptance numbers first
Write these down before you start; the run either meets them or it doesn't:
- **Latency**: p99 added latency ≤ `[your budget, e.g. 50 ms]` at target RPS.
- **Fortress 5xx**: effectively zero 5xx *originating in Fortress* (502/504 from a backend you deliberately
  stressed don't count; a 500 from the gate does).
- **Errors**: transport error rate ≤ `[e.g. 0.1%]` excluding faults you inject.
- **Stability**: no worker memory growth or fd leak across the window; store size bounded; ban/limit state
  consistent across workers.

## 3. Drive sustained, mixed traffic
Use the harness against the deployed instance (not the self-contained mode):
```
python attacks/soak.py --url https://[your-instance] --seconds 1209600 \
    --concurrency [match target RPS] --p99-ms [budget] --max-5xx 0 --max-error-frac [e.g. 0.001]
```
It mixes verified-visitor traffic (solve → session → gated requests) with attack noise, each from a distinct
client address, and prints status mix, p50/p99/max latency, transport errors, Fortress-5xx and worker RSS delta
with a PASS/FAIL. Run it from a machine (or several) that can actually generate your target load. For a true
production profile, also replay a sample of your real request mix if you have one.

## 4. Inject the failures you must survive
During the window, deliberately exercise fail-closed paths and confirm the acceptance numbers still hold (no
bypass, correct error, clean recovery):
- Kill and restart a worker under load → in-flight requests fail cleanly, bans/limits intact (shared store).
- Stop the store (Redis) briefly → gate fails **closed** (503), no requests slip through unjudged; recovers.
- Stall/kill the backend → clients get 502/504, Fortress itself stays healthy and the pool recovers.
- Slow-drip clients (slow body / slowloris) → bounded by the guard, don't exhaust workers.
- If multi-tenant: run several tenants at once and confirm one tenant's flood/ban/quota never touches another;
  onboard/remove a tenant via the control plane mid-run and confirm no disruption to others.

## 5. Watch it the whole time
Scrape `GET METRICS_PATH` (Prometheus) for request/verdict/ban/upstream metrics and the WebSocket/`fortress_*`
gauges; watch worker RSS/fd counts, store memory and latency. A soak that "passed" but wasn't observed didn't
pass — keep the dashboards and logs for the audit file.

## 6. Sign-off
Record: the instance + config, the load profile and peak RPS sustained, the full duration, the final
PASS/FAIL against §2, every injected-failure result from §4, and any incident and its fix. Gate 0.2 passes when
a **≥ 2-week** run at target scale meets every §2 number with the §4 failures survived. File it alongside the
audit report (Gate 0.1); both are required before a paid launch.
