"""Adversarial attacks on the control-plane admin API (tenant onboarding/removal + readouts). No external AI key
here, so the author's model is the attacker. Each test is a way to try to subvert the admin surface -- bypass its
auth, hijack a tenant's hostname, smuggle a bad tenant past validation, leak secrets, or DoS it -- and asserts
the gate DEFENDS. A real multi-tenant gateway is driven over the wire (admin is dispatched before tenant binding,
so this exercises the real path)."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

import httpx
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ADMIN = "cp-attacks-admin-token-0123456789abcdefgh"
AUTH = {"authorization": "Bearer " + ADMIN}


def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def _wait(port, t=12):
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close(); return True
        except OSError:
            time.sleep(0.15)
    return False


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


def _spawn(admin_networks=None, extra=None):
    """Start a multi-tenant gateway with one tenant t1 -> echo backend. Returns (procs, base_url, backend_port)."""
    p1, pg = _free_port(), _free_port()
    b1 = _echo(p1, b"ONE")
    tf = os.path.join(tempfile.mkdtemp(), "tenants.json")
    with open(tf, "w") as f:
        json.dump([{"id": "t1", "hostnames": ["t1.local"], "upstream_url": "http://127.0.0.1:%d" % p1,
                    "secret": "t1-tenant-signing-secret-0123456789"}], f)
    env = dict(os.environ, SERVER_SECRET="root-secret-0123456789abcdefghijklmnop", COOKIE_SECURE="false",
               MULTI_TENANT="1", TENANTS_FILE=tf, POW_BITS="8", LOG_LEVEL="ERROR",
               FORTRESS_DATA_DIR=os.path.dirname(tf), GATEWAY_SECRET="g" * 32,
               UPSTREAM_URL="http://127.0.0.1:%d" % p1, ADMIN_TOKEN=ADMIN,
               RATE_LIMIT_MAX="100000", GLOBAL_RATE_MAX="100000")
    if admin_networks:
        env["ADMIN_NETWORKS"] = admin_networks
    if extra:
        env.update(extra)
    gw = subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1",
                           "--port", str(pg), "--no-proxy-headers", "--no-server-header"], cwd=ROOT, env=env)
    return [b1, gw], "http://127.0.0.1:%d" % pg, p1


def _kill(procs):
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(5)
        except Exception:
            p.kill()


@pytest.fixture(scope="module")
def cp():
    procs, base, p1 = _spawn()
    try:
        assert _wait(int(base.rsplit(":", 1)[1])), "gateway did not start"
        yield base, p1
    finally:
        _kill(procs)


ADM = "/.fortress/admin/"


def test_admin_requires_a_token(cp):
    base, _ = cp
    with httpx.Client() as c:
        # no token: not dispatched as admin -> must NOT return the tenant list
        r = c.get(base + ADM + "tenants")
        assert not (r.status_code == 200 and "tenants" in r.text)
        # a write attempt without a token must not create a tenant
        r2 = c.post(base + ADM + "tenant", json={"id": "x", "hostnames": ["x.local"],
                                                  "secret": "x-signing-secret-0123456789abcdef"})
        assert r2.status_code != 200
        assert c.get(base + ADM + "tenants", headers=AUTH).json()["tenants"][0]["id"] == "t1"   # unchanged


def test_wrong_token_is_rejected(cp):
    base, _ = cp
    with httpx.Client() as c:
        r = c.get(base + ADM + "tenants", headers={"authorization": "Bearer " + "z" * 40})
        assert not (r.status_code == 200 and "tenants" in r.text)


def test_hostname_hijack_is_refused(cp):
    base, p1 = cp
    with httpx.Client() as c:
        # attacker tries to claim t1's hostname for a new tenant pointing at their own backend
        r = c.post(base + ADM + "tenant", headers=AUTH, json={
            "id": "evil", "hostnames": ["t1.local"], "upstream_url": "http://127.0.0.1:%d" % p1,
            "secret": "evil-signing-secret-0123456789abcd"})
        assert r.status_code == 400 and "already used" in r.json()["detail"]
        ids = {t["id"] for t in c.get(base + ADM + "tenants", headers=AUTH).json()["tenants"]}
        assert "evil" not in ids                                   # nothing was created
        assert c.get(base + ADM + "tenants", headers=AUTH).json()  # still serving


@pytest.mark.parametrize("entry, needle", [
    ({"id": "a b", "hostnames": ["h.local"], "secret": "k" * 32}, "id"),
    ({"id": "../etc", "hostnames": ["h.local"], "secret": "k" * 32}, "id"),
    ({"id": "ok", "hostnames": [], "secret": "k" * 32}, "hostnames"),
    ({"id": "ok", "hostnames": ["h.local"], "secret": "short"}, "32+"),
    ({"id": "ok", "hostnames": ["h.local"], "upstream_url": "http://u/?q=1", "secret": "k" * 32}, "upstream"),
])
def test_malicious_tenant_entries_are_rejected(cp, entry, needle):
    base, _ = cp
    with httpx.Client() as c:
        r = c.post(base + ADM + "tenant", headers=AUTH, json=entry)
        assert r.status_code == 400 and needle in r.json()["detail"]


def test_oversized_admin_body_is_refused(cp):
    base, _ = cp
    with httpx.Client() as c:
        r = c.post(base + ADM + "tenant", headers=AUTH,
                   json={"id": "big", "hostnames": ["b.local"], "secret": "k" * 32, "pad": "A" * 9000})
        assert r.status_code == 413


def test_remove_unknown_tenant_is_404(cp):
    base, _ = cp
    with httpx.Client() as c:
        assert c.post(base + ADM + "tenant-remove", headers=AUTH, json={"id": "nope"}).status_code == 404


def test_readouts_never_leak_secrets(cp):
    base, _ = cp
    with httpx.Client() as c:
        body = c.get(base + ADM + "tenants", headers=AUTH).text
        assert "secret" not in body and "signing-secret" not in body
        # selfcheck must not expose secrets either
        sc = c.get(base + ADM + "selfcheck", headers=AUTH).text
        assert "signing-secret" not in sc and "SERVER_SECRET" not in sc


def test_admin_from_outside_admin_networks_is_forbidden():
    # right token, but the source address is not in ADMIN_NETWORKS -> 403
    procs, base, _ = _spawn(admin_networks="10.0.0.0/8")   # excludes 127.0.0.1
    try:
        assert _wait(int(base.rsplit(":", 1)[1])), "gateway did not start"
        with httpx.Client() as c:
            r = c.get(base + ADM + "tenants", headers=AUTH)
            assert r.status_code == 403
    finally:
        _kill(procs)
