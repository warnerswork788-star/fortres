"""End-to-end multi-tenant routing (Gate 1, live): a real gateway with MULTI_TENANT=1 and two tenants on two
hostnames, each pointing at its own backend. Proves, over the wire, that:
  * a request for tenant A's host is verified under A and forwarded to A's backend; B's host to B's backend;
  * an unknown host is refused (404) before any gate work;
  * a session cookie minted for A is rejected when replayed on B's host (per-tenant crypto binding), so a
    verified visitor on one tenant is NOT verified on another.
Runs the server in a subprocess because MULTI_TENANT / TENANTS_FILE are read once at import.
"""
import hashlib
import json
import os
import socket
import subprocess
import sys
import time

import httpx
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _echo(port, mark):
    code = (
        "import uvicorn\n"
        "async def app(s,r,sd):\n"
        " if s['type']!='http':\n"
        "  return\n"
        " while (await r()).get('more_body'):\n"
        "  pass\n"
        " b=%r\n"
        " await sd({'type':'http.response.start','status':200,'headers':[(b'content-length',str(len(b)).encode())]})\n"
        " await sd({'type':'http.response.body','body':b})\n"
        "uvicorn.run(app,host='127.0.0.1',port=%d,log_level='critical')\n" % (mark, port)
    )
    return subprocess.Popen([sys.executable, "-c", code])


def _wait(port, timeout=12):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.15)
    return False


@pytest.fixture(scope="module")
def cluster():
    pa, pb, pg = _free_port(), _free_port(), _free_port()
    echo_a, echo_b = _echo(pa, b"AAA-backend"), _echo(pb, b"BBB-backend")
    tf = os.path.join(os.environ.get("TMPDIR", "/tmp"), "fortress_tenants_%d.json" % pg)
    with open(tf, "w") as f:
        json.dump([
            {"id": "ta", "hostnames": ["a.local"], "upstream_url": "http://127.0.0.1:%d" % pa,
             "secret": "tenant-a-signing-secret-0123456789abc"},
            {"id": "tb", "hostnames": ["b.local"], "upstream_url": "http://127.0.0.1:%d" % pb,
             "secret": "tenant-b-signing-secret-0123456789abc"},
        ], f)
    env = dict(os.environ, SERVER_SECRET="root-server-secret-0123456789abcdefghij", COOKIE_SECURE="false",
               MULTI_TENANT="1", TENANTS_FILE=tf, POW_BITS="8", LOG_LEVEL="ERROR",
               FORTRESS_DATA_DIR=os.path.dirname(tf), GATEWAY_SECRET="g" * 32,
               # a dummy global upstream so GATEWAY mode is on; tenants override it per host
               UPSTREAM_URL="http://127.0.0.1:%d" % pa, RATE_LIMIT_MAX="100000", GLOBAL_RATE_MAX="100000")
    gw = subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1",
                           "--port", str(pg), "--no-proxy-headers", "--no-server-header"], cwd=ROOT, env=env)
    procs = [echo_a, echo_b, gw]
    try:
        assert _wait(pg), "gateway did not start"
        yield pg
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(5)
            except Exception:
                p.kill()


def _solve(c, base, host):
    h = {"host": host, "user-agent": "router-test", "sec-fetch-site": "same-origin"}
    ch = c.get(base + "/.fortress/challenge", headers=h).json()
    chal, diff = ch["challenge"], ch["difficulty"]
    n = 0
    while int.from_bytes(hashlib.sha256(("%s:%d" % (chal, n)).encode()).digest(), "big") >> (256 - diff):
        n += 1
    v = c.post(base + "/.fortress/verify", json={"challenge": chal, "nonce": str(n)}, headers=h)
    assert v.status_code == 200, v.text
    return v.headers["set-cookie"].split(";")[0]


def test_each_host_routes_to_its_own_backend(cluster):
    base = "http://127.0.0.1:%d" % cluster
    with httpx.Client() as c:
        ca = _solve(c, base, "a.local")
        cb = _solve(c, base, "b.local")
        ra = c.get(base + "/", headers={"host": "a.local", "user-agent": "router-test",
                                        "sec-fetch-site": "same-origin", "cookie": ca})
        rb = c.get(base + "/", headers={"host": "b.local", "user-agent": "router-test",
                                        "sec-fetch-site": "same-origin", "cookie": cb})
        assert ra.status_code == 200 and ra.content == b"AAA-backend", (ra.status_code, ra.content)
        assert rb.status_code == 200 and rb.content == b"BBB-backend", (rb.status_code, rb.content)


def test_unknown_host_is_refused(cluster):
    base = "http://127.0.0.1:%d" % cluster
    with httpx.Client() as c:
        r = c.get(base + "/", headers={"host": "evil.local", "user-agent": "router-test"})
        assert r.status_code == 404, r.status_code


def test_session_from_one_tenant_is_not_valid_on_another(cluster):
    base = "http://127.0.0.1:%d" % cluster
    with httpx.Client() as c:
        ca = _solve(c, base, "a.local")
        # replay tenant A's cookie against tenant B's host: crypto binding must reject it (challenge, not 200)
        r = c.get(base + "/", headers={"host": "b.local", "user-agent": "router-test",
                                       "sec-fetch-site": "same-origin", "cookie": ca})
        assert r.status_code != 200, "A's session was accepted on B"
        assert r.content != b"BBB-backend"
