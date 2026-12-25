"""Control plane (Gate 1, increment 4): the operator API to onboard, update and remove tenants at runtime, behind
the existing admin token + network allowlist (no new public surface). Proves end to end, against a real gateway:
  * GET tenants lists tenants and NEVER returns their secrets;
  * POST tenant onboards a new tenant that immediately routes to its backend (and is persisted to TENANTS_FILE);
  * POST tenant-remove stops it routing (unknown host -> 404) and drops it from the file.
"""
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

import httpx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ADMIN = "admin-token-0123456789abcdefghijklmnop"
AUTH = {"authorization": "Bearer " + ADMIN}


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _echo(port, mark):
    return subprocess.Popen([sys.executable, "-c",
        "import uvicorn\n"
        "async def app(s,r,sd):\n"
        " if s['type']!='http':\n  return\n"
        " while (await r()).get('more_body'):\n  pass\n"
        " b=%r\n"
        " await sd({'type':'http.response.start','status':200,'headers':[(b'content-length',str(len(b)).encode())]})\n"
        " await sd({'type':'http.response.body','body':b})\n"
        "uvicorn.run(app,host='127.0.0.1',port=%d,log_level='critical')" % (mark, port)])


def _wait(port, t=12):
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.15)
    return False


def _gated(c, base, host):
    h = {"host": host, "user-agent": "cp-test", "sec-fetch-site": "same-origin"}
    ch = c.get(base + "/.fortress/challenge", headers=h).json()
    n = 0
    while int.from_bytes(hashlib.sha256(("%s:%d" % (ch["challenge"], n)).encode()).digest(), "big") >> (256 - ch["difficulty"]):
        n += 1
    ck = c.post(base + "/.fortress/verify", json={"challenge": ch["challenge"], "nonce": str(n)},
                headers=h).headers["set-cookie"].split(";")[0]
    return c.get(base + "/", headers=dict(h, cookie=ck))


def test_control_plane_onboard_route_persist_remove():
    p1, p2, pg = _free_port(), _free_port(), _free_port()
    b1, b2 = _echo(p1, b"ONE"), _echo(p2, b"TWO")
    tf = os.path.join(tempfile.mkdtemp(), "tenants.json")
    with open(tf, "w") as f:
        json.dump([{"id": "t1", "hostnames": ["t1.local"], "upstream_url": "http://127.0.0.1:%d" % p1,
                    "secret": "t1-tenant-signing-secret-0123456789"}], f)
    env = dict(os.environ, SERVER_SECRET="root-secret-0123456789abcdefghijklmnop", COOKIE_SECURE="false",
               MULTI_TENANT="1", TENANTS_FILE=tf, POW_BITS="8", LOG_LEVEL="ERROR", FORTRESS_DATA_DIR=os.path.dirname(tf),
               GATEWAY_SECRET="g" * 32, UPSTREAM_URL="http://127.0.0.1:%d" % p1, ADMIN_TOKEN=ADMIN,
               RATE_LIMIT_MAX="100000", GLOBAL_RATE_MAX="100000")
    gw = subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1",
                           "--port", str(pg), "--no-proxy-headers", "--no-server-header"], cwd=ROOT, env=env)
    procs = [b1, b2, gw]
    base = "http://127.0.0.1:%d" % pg
    adm = base + "/.fortress/admin/"
    try:
        assert _wait(pg), "gateway did not start"
        with httpx.Client() as c:
            # GET tenants: lists t1, no secret leaked
            r = c.get(adm + "tenants", headers=AUTH)
            assert r.status_code == 200, r.text
            body = r.json()
            assert body["multi_tenant"] is True
            ids = {t["id"] for t in body["tenants"]}
            assert ids == {"t1"}
            assert all("secret" not in t and "secret_old" not in t for t in body["tenants"]), "secret leaked!"

            # onboard t2 at runtime -> it must route to backend 2 immediately
            new = {"id": "t2", "hostnames": ["t2.local"], "upstream_url": "http://127.0.0.1:%d" % p2,
                   "secret": "t2-tenant-signing-secret-0123456789", "policy": {"plan": "pro"}}
            assert c.post(adm + "tenant", json=new, headers=AUTH).status_code == 200
            assert _gated(c, base, "t2.local").content == b"TWO"
            assert _gated(c, base, "t1.local").content == b"ONE"       # existing tenant still fine

            # persisted to the tenants file
            on_disk = {t["id"] for t in json.load(open(tf))}
            assert on_disk == {"t1", "t2"}

            # a bad onboarding (hostname owned by another tenant) is refused, nothing changes
            bad = c.post(adm + "tenant", json={"id": "t3", "hostnames": ["t1.local"],
                         "secret": "t3-tenant-signing-secret-0123456789"}, headers=AUTH)
            assert bad.status_code == 400 and "already used" in bad.json()["detail"]

            # remove t2 -> its host stops resolving (404) and leaves the file
            assert c.post(adm + "tenant-remove", json={"id": "t2"}, headers=AUTH).status_code == 200
            assert c.get(base + "/", headers={"host": "t2.local", "user-agent": "cp-test"}).status_code == 404
            assert {t["id"] for t in json.load(open(tf))} == {"t1"}
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(5)
            except Exception:
                p.kill()
