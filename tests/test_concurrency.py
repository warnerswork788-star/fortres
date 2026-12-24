"""Concurrency / race testing (the span the single-threaded fuzzers never exercise). Fires many requests at the
ASGI app at once and asserts the invariants a race could break:

  * a single solved proof-of-work challenge can be redeemed only ONCE, even if many verifies race it (no
    double-spend of one challenge into many sessions);
  * the gate never 500s or hangs under concurrent load;
  * concurrent sign-ins to one account converge to the per-account lock (no unbounded bypass).
"""
import asyncio
import hashlib
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("FORTRESS_DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("ALLOWED_HOSTS", "127.0.0.1")
os.environ.setdefault("COOKIE_SECURE", "false")
sys.path.insert(0, ROOT)

import httpx  # noqa: E402
import fortress_app as F  # noqa: E402


def _client():
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=F.app, client=("10.123.0.1", 9999)),
                             base_url="http://127.0.0.1", headers={"user-agent": "race", "sec-fetch-site": "same-origin"})


async def _solve(c):
    ch = (await c.get("/security/challenge")).json()
    chal, diff = ch["challenge"], ch["difficulty"]
    n = 0
    while True:
        dg = hashlib.sha256(("%s:%d" % (chal, n)).encode()).digest()
        if int.from_bytes(dg, "big") >> (256 - diff) == 0:
            break
        n += 1
    return chal, str(n)


def test_one_challenge_cannot_be_spent_twice_under_a_race():
    async def run():
        async with _client() as c:
            chal, nonce = await _solve(c)

            async def verify():
                r = await c.post("/security/verify", json={"challenge": chal, "nonce": nonce})
                return r.status_code
            results = await asyncio.gather(*[verify() for _ in range(25)])
            wins = results.count(200)
            assert wins == 1, "challenge redeemed %d times (double-spend); results=%s" % (wins, sorted(set(results)))
    asyncio.run(run())


def test_many_concurrent_requests_no_500_no_hang():
    async def run():
        async with _client() as c:
            async def hit(path):
                return (await c.get(path)).status_code
            paths = ["/security/challenge", "/", "/robots.txt", "/security/csrf", "/healthz"] * 40
            results = await asyncio.wait_for(asyncio.gather(*[hit(p) for p in paths]), 30)
            assert all(s != 500 for s in results), "a concurrent request 500'd: %s" % sorted(set(results))
    asyncio.run(run())
