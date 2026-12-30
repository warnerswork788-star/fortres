"""Fortress load-test harness -- throughput + latency percentiles under concurrency.

Self-contained (asyncio + httpx; no external load tool needed). Two modes:
  * --url http://host:port   drive an already-running Fortress over real HTTP (realistic numbers);
  * --asgi                   drive the ASGI app IN-PROCESS via httpx (no socket -- deterministic, CI-safe);
  * (default, no --url)      boot a local `uvicorn fortress_app:app` on an ephemeral port and drive that.

Reports requests, wall time, throughput (req/s), error rate, latency p50/p90/p95/p99/max (ms) and a status
histogram, as a human table and (with --json) a machine-readable blob.

IMPORTANT (honesty): numbers are RELATIVE to the machine they run on -- a shared sandbox is not a benchmark host.
Use this to compare configs / spot regressions, and to produce ABSOLUTE figures run it on a fixed, known,
isolated host (see docs/LOADTEST.md). This does not publish numbers.

  python -m tools.loadtest --asgi --duration 3 --concurrency 32 --json     # --path defaults to the health route
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time


def _percentile(sorted_ms, q):
    if not sorted_ms:
        return 0.0
    i = min(len(sorted_ms) - 1, int(q * len(sorted_ms)))
    return sorted_ms[i]


async def _run(client, path, duration, concurrency):
    stop = time.monotonic() + duration
    lat_ms: list[float] = []
    status: dict[int, int] = {}
    errors = 0

    async def worker():
        nonlocal errors
        while time.monotonic() < stop:
            t0 = time.perf_counter()
            try:
                r = await client.get(path)
                lat_ms.append((time.perf_counter() - t0) * 1000.0)
                status[r.status_code] = status.get(r.status_code, 0) + 1
            except Exception:                       # noqa: BLE001 - count transport errors, keep going
                errors += 1

    first_status = None                             # warm up (app/lifespan/connection) so cold start isn't an outlier,
    try:                                            # and remember what the FIRST request got: if that is already a
        first_status = (await client.get(path)).status_code   # refusal, the run measures refusals, not the route
    except Exception:                               # noqa: BLE001  # nosec B110 - warmup failure is irrelevant; timed loop records real errors
        pass
    t_start = time.monotonic()
    await asyncio.gather(*[worker() for _ in range(concurrency)])
    wall = time.monotonic() - t_start
    lat_ms.sort()
    n = len(lat_ms)
    return {
        "requests": n, "errors": errors, "wall_s": round(wall, 3),
        "throughput_rps": round(n / wall, 1) if wall else 0.0,
        "error_rate": round(errors / (n + errors), 4) if (n + errors) else 0.0,
        "latency_ms": {"p50": round(_percentile(lat_ms, 0.50), 2), "p90": round(_percentile(lat_ms, 0.90), 2),
                       "p95": round(_percentile(lat_ms, 0.95), 2), "p99": round(_percentile(lat_ms, 0.99), 2),
                       "max": round(lat_ms[-1], 2) if lat_ms else 0.0},
        "status": {str(k): v for k, v in sorted(status.items())},
        "path": path, "first_status": first_status,
    }


def _default_path():
    """The health route for THIS configuration: /.fortress/healthz in gateway/forward-auth mode, /healthz
    otherwise. (v31 hard-coded /.fortress/healthz, which is not a route in default mode.)"""
    from fortress.config import HEALTH
    return HEALTH


async def _with_asgi(path, duration, concurrency):
    import httpx

    os.environ.setdefault("SERVER_SECRET", "loadtest-fortress-secret-0123456789abcdef")
    os.environ.setdefault("ALLOWED_HOSTS", "*")
    from fortress.config import ALLOWED_HOSTS
    from fortress_app import app
    path = path or _default_path()
    # Send a Host this configuration accepts (an empty set means '*', no validation). v31 always sent
    # 'lt.local', which a restricted ALLOWED_HOSTS refuses with 400 -- so the run measured refusals.
    host = sorted(ALLOWED_HOSTS)[0] if ALLOWED_HOSTS else "localhost"
    # Present as an ordinary EXTERNAL client from a per-run documentation-range address (198.51.100.0/24), not
    # httpx's default 127.0.0.1: loopback is often the trusted proxy, and hammering it would rate-limit/ban the
    # proxy itself (and leak rate-limit state into anything else sharing the store).
    import secrets
    client = ("198.51.100.%d" % (secrets.randbelow(254) + 1), 40000)
    transport = httpx.ASGITransport(app=app, client=client)
    async with httpx.AsyncClient(transport=transport, base_url="http://%s" % host, timeout=10) as c:
        return await _run(c, path, duration, concurrency)


async def _with_url(url, path, duration, concurrency):
    import httpx

    async with httpx.AsyncClient(base_url=url, timeout=10, verify=False) as c:  # nosec B501 - local load test
        return await _run(c, path or _default_path(), duration, concurrency)


def run(url=None, asgi=False, path=None, duration=3.0, concurrency=16):
    """Programmatic entry (used by tests). Returns the report dict."""
    if asgi or (url is None):
        if url is None and not asgi:
            raise ValueError("pass --url or --asgi (no auto-boot from the programmatic entry)")
        return asyncio.run(_with_asgi(path, duration, concurrency))
    return asyncio.run(_with_url(url, path, duration, concurrency))


def _format(rep, cfg):
    la = rep["latency_ms"]
    return (
        "Fortress load test  (%s, %gs wall)\n" % (cfg, rep["wall_s"]) +
        "  requests      %d  (errors %d, error-rate %.2f%%)\n" % (rep["requests"], rep["errors"], rep["error_rate"] * 100) +
        "  throughput    %.1f req/s\n" % rep["throughput_rps"] +
        "  latency ms    p50 %.2f  p90 %.2f  p95 %.2f  p99 %.2f  max %.2f\n"
        % (la["p50"], la["p90"], la["p95"], la["p99"], la["max"]) +
        "  status        %s\n" % rep["status"] +
        ("  WARNING: the first request to %s already got %s -- this run measured REFUSALS, not the route. Check "
         "--path for this mode.\n" % (rep["path"], rep["first_status"])
         if rep.get("first_status") is not None and not 200 <= rep["first_status"] < 400 else "") +
        "  NOTE: relative to THIS host; not a published benchmark (see docs/LOADTEST.md).")


def main(argv):
    ap = argparse.ArgumentParser(prog="loadtest")
    ap.add_argument("--url", default=None)
    ap.add_argument("--asgi", action="store_true")
    ap.add_argument("--path", default=None, help="default: the health route for this mode")
    ap.add_argument("--duration", type=float, default=3.0)
    ap.add_argument("--concurrency", type=int, default=16)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    booted = None
    url = a.url
    if not a.asgi and url is None:
        import socket
        import subprocess  # nosec B404 - boots a local uvicorn for the benchmark
        s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
        env = dict(os.environ, SERVER_SECRET=os.environ.get("SERVER_SECRET", "loadtest-fortress-secret-0123456789abcdef"),
                   ALLOWED_HOSTS="*")
        booted = subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app",  # nosec B603 B607
                                   "--host", "127.0.0.1", "--port", str(port), "--log-level", "error"], env=env)
        url = "http://127.0.0.1:%d" % port
        for _ in range(50):
            try:
                import httpx
                if httpx.get(url + "/.fortress/readyz", timeout=1).status_code in (200, 503):
                    break
            except Exception:       # noqa: BLE001
                time.sleep(0.2)
    try:
        rep = run(url=url, asgi=a.asgi, path=a.path, duration=a.duration, concurrency=a.concurrency)
    finally:
        if booted:
            booted.terminate()
    cfg = "asgi" if a.asgi else url
    if a.json:
        print(json.dumps({"config": {"mode": cfg, "path": rep.get("path"), "duration_s": a.duration,
                                     "concurrency": a.concurrency}, "result": rep}, indent=2))
    else:
        print(_format(rep, cfg))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
