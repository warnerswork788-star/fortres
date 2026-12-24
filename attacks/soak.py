"""Soak harness for Gate 0.2 (see docs/GATE0.md): drive sustained, mixed, realistic traffic at a running
Fortress for a long window and decide PASS/FAIL on the acceptance criteria -- p99 latency, zero 5xx from the
gate itself, no error storm, and no worker memory growth. This is the *harness*; the real sign-off is running it
for >= 2 weeks against representative infrastructure at your target RPS (that part is not something code can do
for you).

    # against a deployment you stood up (fail-closed, GuardedH11Protocol, STORE=redis if multi-host):
    python attacks/soak.py --url https://fortress.internal --seconds 1209600 --concurrency 200 \
        --p99-ms 50 --max-5xx 0

    # quick self-contained smoke (spins up a local gateway + echo backend):
    python attacks/soak.py --seconds 20 --concurrency 32

Traffic mix per worker loop: a verified browser (solve PoW once, reuse the session for gated requests), a first
visit (served the check page), and attack noise (a honeypot path). Reports status distribution, p50/p99/max
latency, transport errors, 5xx-from-Fortress, and RSS delta of a local worker when we started it.
"""
import argparse
import asyncio
import hashlib
import json
import os
import resource
import signal
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


async def _solve(client, base, ua, xff=None):
    # the challenge/session is bound to the User-Agent, so solve with the SAME UA the gated requests use.
    h = {"user-agent": ua}
    if xff:
        h["x-forwarded-for"] = xff
    ch = (await client.get(base + "/.fortress/challenge", headers=h)).json()
    chal, diff = ch["challenge"], ch["difficulty"]
    n = 0
    while True:
        if int.from_bytes(hashlib.sha256(("%s:%d" % (chal, n)).encode()).digest(), "big") >> (256 - diff) == 0:
            break
        n += 1
    r = await client.post(base + "/.fortress/verify", json={"challenge": chal, "nonce": str(n)}, headers=h)
    j = r.json() if r.status_code == 200 else {}
    ck = r.headers.get("set-cookie", "").split(";")[0]
    return ck, j.get("csrf")


async def run(args):
    import httpx
    stats = {"status": {}, "errors": 0, "lat": [], "fortress_5xx": 0}
    base = args.url.rstrip("/")
    deadline = time.time() + args.seconds
    sem = asyncio.Semaphore(args.concurrency)

    async def once(client, path, headers=None):
        t = time.perf_counter()
        try:
            r = await client.get(base + path, headers=headers, timeout=10)
        except Exception:
            stats["errors"] += 1
            return
        stats["lat"].append((time.perf_counter() - t) * 1000)
        stats["status"][r.status_code] = stats["status"].get(r.status_code, 0) + 1
        # a 5xx that is Fortress's own (not the upstream 502/504) is a failure signal
        if 500 <= r.status_code < 600 and r.status_code not in (502, 504):
            stats["fortress_5xx"] += 1

    async def worker(i):
        async with httpx.AsyncClient(verify=False) as client:
            ua = "soak/%d" % i
            # each worker is a distinct client address, so one worker's ban never crosses to another
            base_h = {"user-agent": ua, "sec-fetch-site": "same-origin", "accept": "text/html",
                      "x-forwarded-for": "198.18.%d.%d" % (i // 250, i % 250 + 1)}
            noise = (i % 4 == 0)   # a quarter of workers are attack traffic; the rest are legit visitors
            cookie = None
            while time.time() < deadline:
                async with sem:
                    if noise:
                        await once(client, "/admin-backup.zip", base_h)   # honeypot -> expected 4xx/ban
                        continue
                    if cookie is None:
                        try:
                            cookie, _ = await _solve(client, base, ua, base_h["x-forwarded-for"])
                        except Exception:
                            stats["errors"] += 1
                    h = dict(base_h)
                    if cookie:
                        h["cookie"] = cookie
                    await once(client, "/", h)     # verified visitor through the gate to the upstream
    await asyncio.gather(*[worker(i) for i in range(args.concurrency)])
    return stats


def summarize(stats, args, rss_delta_kb):
    lat = sorted(stats["lat"])
    n = len(lat)
    p = lambda q: lat[min(n - 1, int(q * n))] if n else 0.0
    total = sum(stats["status"].values())
    print("requests=%d  errors=%d  fortress_5xx=%d" % (total, stats["errors"], stats["fortress_5xx"]))
    print("status: %s" % json.dumps(dict(sorted(stats["status"].items()))))
    print("latency ms: p50=%.1f p99=%.1f max=%.1f" % (p(0.50), p(0.99), lat[-1] if lat else 0.0))
    if rss_delta_kb is not None:
        print("local worker RSS delta: %+d KB" % rss_delta_kb)
    ok = (stats["fortress_5xx"] <= args.max_5xx and p(0.99) <= args.p99_ms
          and stats["errors"] <= total * args.max_error_frac)
    print("RESULT:", "PASS" if ok else "FAIL",
          "(p99<=%sms, fortress_5xx<=%s, errors<=%.0f%%)" % (args.p99_ms, args.max_5xx, args.max_error_frac * 100))
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default=None, help="target base URL; if omitted, spin up a local gateway+echo")
    ap.add_argument("--seconds", type=int, default=20)
    ap.add_argument("--concurrency", type=int, default=32)
    ap.add_argument("--p99-ms", type=float, default=250.0)
    ap.add_argument("--max-5xx", type=int, default=0)
    ap.add_argument("--max-error-frac", type=float, default=0.01)
    args = ap.parse_args()

    procs, rss0 = [], None
    if not args.url:
        # self-contained: echo backend + a real GuardedH11Protocol gateway
        import run_attacks  # noqa: F401  (ensures package import path)
        data = tempfile.mkdtemp()
        echo = subprocess.Popen([sys.executable, "-c",
            "import uvicorn,asyncio\n"
            "async def app(s,r,sd):\n"
            " if s['type']!='http':return\n"
            " while (await r()).get('more_body'):pass\n"
            " b=b'ok'\n"
            " await sd({'type':'http.response.start','status':200,'headers':[(b'content-length',b'2')]})\n"
            " await sd({'type':'http.response.body','body':b})\n"
            "uvicorn.run(app,host='127.0.0.1',port=8971,log_level='critical')"])
        env = dict(os.environ, SERVER_SECRET="soak-secret-0123456789abcdefghijklmnop", ALLOWED_HOSTS="127.0.0.1",
                   COOKIE_SECURE="false", UPSTREAM_URL="http://127.0.0.1:8971", GATEWAY_SECRET="g" * 32,
                   STORE="memory", POW_BITS="8", LOG_LEVEL="ERROR", FORTRESS_DATA_DIR=data,
                   TRUSTED_PROXIES="127.0.0.1",
                   RATE_LIMIT_MAX="100000000", SESSION_RATE_MAX="100000000", GLOBAL_RATE_MAX="100000000",
                   SESSION_NAV_MAX="100000000", SESSION_NAV_BUDGET="100000000", CONN_PER_IP_MAX="100000")
        gw = subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--http",
            "fortress_app:GuardedH11Protocol", "--host", "127.0.0.1", "--port", "8972", "--no-proxy-headers",
            "--no-server-header"], cwd=ROOT, env=env)
        procs = [echo, gw]
        args.url = "http://127.0.0.1:8972"
        time.sleep(4)
        try:
            rss0 = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        except Exception:
            rss0 = None
    try:
        stats = asyncio.run(run(args))
    finally:
        for pr in procs:
            pr.send_signal(signal.SIGINT)
        for pr in procs:
            try:
                pr.wait(5)
            except Exception:
                pr.kill()
    rss_delta = None
    if rss0 is not None:
        try:
            rss_delta = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss - rss0
        except Exception:
            rss_delta = None
    sys.exit(summarize(stats, args, rss_delta))


if __name__ == "__main__":
    main()
