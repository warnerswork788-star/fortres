"""Per-tenant metering + quota (Gate 1, increment 2). Unit tests of the counters/quota/snapshot (in-process,
binding tenants directly) plus one end-to-end proof that a tenant's daily quota actually returns 429 over the
wire for that tenant only."""
import asyncio
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
import tempfile

import httpx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("FORTRESS_DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("ALLOWED_HOSTS", "a.example.com,b.example.com")
os.environ.setdefault("COOKIE_SECURE", "false")
os.environ.setdefault("TEST_STORE", "memory")
sys.path.insert(0, ROOT)

from fortress import metering, tenancy  # noqa: E402
from fortress.stores import StoreDown, store  # noqa: E402

DOC = json.dumps([
    {"id": "acme", "hostnames": ["acme.example.com"], "secret": "acme-primary-secret-key-0123456789ab",
     "policy": {"quota_day": 3}},
    {"id": "globex", "hostnames": ["globex.example.com"], "secret": "globex-primary-secret-key-0123456789"},
])


def _reg():
    by_id, by_host = tenancy._parse(DOC)
    return tenancy.Registry(by_id, by_host)


def test_usage_counts_are_isolated_per_tenant():
    r = _reg()
    a, b = r.get("acme"), r.get("globex")

    async def go():
        tok = tenancy.use(a)
        try:
            assert await metering.count_request() == 1
            assert await metering.count_request() == 2
            assert await metering.usage("day") == 2
        finally:
            tenancy.reset(tok)
        tok = tenancy.use(b)
        try:
            assert await metering.count_request() == 1   # globex's own counter, not acme's
            assert await metering.usage("day") == 1
        finally:
            tenancy.reset(tok)
    asyncio.run(go())


def test_quota_day_from_policy():
    r = _reg()
    assert _bind_quota(r.get("acme")) == 3
    assert _bind_quota(r.get("globex")) == 0        # no policy -> unlimited
    assert metering.quota_day() == 0                # unbound -> 0


def _bind_quota(t):
    tok = tenancy.use(t)
    try:
        return metering.quota_day()
    finally:
        tenancy.reset(tok)


def test_off_when_no_tenant_bound():
    async def go():
        assert tenancy.current() is None
        assert await metering.count_request() == 0
        assert await metering.usage("day") == 0
    asyncio.run(go())


def test_count_request_fails_open_on_store_outage(monkeypatch):
    r = _reg()

    async def boom(*a, **k):
        raise StoreDown("down")
    monkeypatch.setattr(store, "incr", boom)

    async def go():
        tok = tenancy.use(r.get("acme"))
        try:
            assert await metering.count_request() == 0   # swallowed: metering never breaks the gate
        finally:
            tenancy.reset(tok)
    asyncio.run(go())


def test_snapshot_reports_every_tenant():
    r = _reg()

    async def go():
        before = await metering.snapshot(r, "month")          # memory store is shared across tests: use a delta
        assert "acme" in before and "globex" in before        # every tenant is reported
        tok = tenancy.use(r.get("acme"))
        try:
            await metering.count_request()
            await metering.count_request()
        finally:
            tenancy.reset(tok)
        after = await metering.snapshot(r, "month")
        assert after["acme"] - before["acme"] == 2             # acme advanced by exactly 2
        assert after["globex"] == before["globex"]             # globex untouched
    asyncio.run(go())


# ---- end-to-end quota enforcement (real gateway, subprocess) -----------------------------------------------
def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _wait(port, t=12):
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.15)
    return False


def test_daily_quota_returns_429_over_the_wire():
    pa, pg = _free_port(), _free_port()
    echo = subprocess.Popen([sys.executable, "-c",
        "import uvicorn\n"
        "async def app(s,r,sd):\n"
        " if s['type']!='http':\n  return\n"
        " while (await r()).get('more_body'):\n  pass\n"
        " await sd({'type':'http.response.start','status':200,'headers':[(b'content-length',b'2')]})\n"
        " await sd({'type':'http.response.body','body':b'ok'})\n"
        "uvicorn.run(app,host='127.0.0.1',port=%d,log_level='critical')" % pa])
    tf = os.path.join(tempfile.mkdtemp(), "t.json")
    with open(tf, "w") as f:
        json.dump([{"id": "cap", "hostnames": ["cap.local"], "upstream_url": "http://127.0.0.1:%d" % pa,
                    "secret": "cap-tenant-signing-secret-0123456789", "policy": {"quota_day": 2}}], f)
    env = dict(os.environ, SERVER_SECRET="root-secret-0123456789abcdefghijklmnop", COOKIE_SECURE="false",
               MULTI_TENANT="1", TENANTS_FILE=tf, POW_BITS="8", LOG_LEVEL="ERROR", FORTRESS_DATA_DIR=os.path.dirname(tf),
               GATEWAY_SECRET="g" * 32, UPSTREAM_URL="http://127.0.0.1:%d" % pa, RATE_LIMIT_MAX="100000",
               GLOBAL_RATE_MAX="100000")
    gw = subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1",
                           "--port", str(pg), "--no-proxy-headers", "--no-server-header"], cwd=ROOT, env=env)
    try:
        assert _wait(pg), "gateway did not start"
        base = "http://127.0.0.1:%d" % pg
        h = {"host": "cap.local", "user-agent": "meter-test", "sec-fetch-site": "same-origin"}
        with httpx.Client() as c:
            ch = c.get(base + "/.fortress/challenge", headers=h).json()
            n = 0
            while int.from_bytes(hashlib.sha256(("%s:%d" % (ch["challenge"], n)).encode()).digest(), "big") >> (256 - ch["difficulty"]):
                n += 1
            ck = c.post(base + "/.fortress/verify", json={"challenge": ch["challenge"], "nonce": str(n)},
                        headers=h).headers["set-cookie"].split(";")[0]
            hh = dict(h, cookie=ck)
            codes = [c.get(base + "/", headers=hh).status_code for _ in range(4)]
        # quota_day=2: first two forwarded (200), the rest refused for this tenant (429)
        assert codes[:2] == [200, 200], codes
        assert 429 in codes[2:], codes
    finally:
        for p in (echo, gw):
            p.terminate()
        for p in (echo, gw):
            try:
                p.wait(5)
            except Exception:
                p.kill()
