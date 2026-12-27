"""Egress guard: which outbound destinations Fortress will connect to. Unit checks on egress.check (metadata /
link-local always refused; allowlist enforced; ordinary private backends allowed by default) plus an integration
check that the control-plane admin API refuses a tenant upstream pointing at the cloud metadata endpoint (SSRF)."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

import httpx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import egress as E   # noqa: E402


def test_metadata_and_link_local_always_refused():
    assert E.check("http://169.254.169.254/latest/meta-data/")[0] is False
    assert E.check("http://metadata.google.internal/computeMetadata/v1/")[0] is False
    assert E.check("http://169.254.169.254:80/")[0] is False


def test_metadata_encoding_bypasses_are_refused():
    # alternate encodings of 169.254.169.254 must not slip past the block
    assert E.check("http://[::ffff:169.254.169.254]/")[0] is False     # IPv4-mapped IPv6
    assert E.check("http://[::ffff:a9fe:a9fe]/")[0] is False           # same, hextet form
    assert E.check("http://2852039166/")[0] is False                  # decimal integer
    assert E.check("http://metadata.google.internal./")[0] is False   # trailing dot
    assert E.check("http://METADATA.GOOGLE.INTERNAL/")[0] is False     # case
    # an IPv4-mapped PUBLIC address is still fine (only link-local/metadata are always blocked)
    assert E.check("http://[::ffff:8.8.8.8]/")[0] is True
    # NAT64 (64:ff9b::/96) embeds the real IPv4 in its last 32 bits -> metadata via NAT64 is refused, public ok
    assert E.check("http://[64:ff9b::169.254.169.254]/")[0] is False
    assert E.check("http://[64:ff9b::a9fe:a9fe]/")[0] is False
    assert E.check("http://[64:ff9b::8.8.8.8]/")[0] is True


def test_ordinary_backends_allowed_by_default(monkeypatch):
    monkeypatch.setattr(E, "_ALLOW_HOSTS", set())
    monkeypatch.setattr(E, "_ALLOW_NETS", [])
    assert E.check("http://127.0.0.1:3000")[0] is True          # localhost backend
    assert E.check("http://10.1.2.3:8080")[0] is True           # private backend
    assert E.check("http://app.internal:3000")[0] is True       # resolvable-or-not hostname (no block hit)
    assert E.check("not a url")[0] is False


def test_allowlist_enforced(monkeypatch):
    monkeypatch.setattr(E, "_ALLOW_HOSTS", {"app.acme.com"})
    monkeypatch.setattr(E, "_ALLOW_NETS", [__import__("ipaddress").ip_network("10.0.0.0/8")])
    assert E.check("http://app.acme.com:3000")[0] is True       # allowlisted host
    assert E.check("http://10.5.5.5:8080")[0] is True           # allowlisted CIDR
    assert E.check("http://evil.example.com")[0] is False       # not allowlisted
    # even allowlisted config can never reach metadata
    assert E.check("http://169.254.169.254/")[0] is False


# ---- integration: control-plane admin API must refuse an SSRF upstream ----------------------------------
ADMIN = "egress-admin-token-0123456789abcdefghij"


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


def test_control_plane_refuses_metadata_upstream():
    pg = _free_port()
    tf = os.path.join(tempfile.mkdtemp(), "tenants.json")
    with open(tf, "w") as f:
        json.dump([{"id": "t1", "hostnames": ["t1.local"], "secret": "t1-secret-0123456789abcdefghijklmn"}], f)
    env = dict(os.environ, SERVER_SECRET="root-secret-0123456789abcdefghijklmnop", COOKIE_SECURE="false",
               MULTI_TENANT="1", TENANTS_FILE=tf, FORTRESS_DATA_DIR=os.path.dirname(tf),
               UPSTREAM_URL="http://127.0.0.1:9", GATEWAY_SECRET="g" * 32, ADMIN_TOKEN=ADMIN,
               STORE="memory", POW_BITS="8", LOG_LEVEL="ERROR", ALLOWED_HOSTS="127.0.0.1")
    g = subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1",
                          "--port", str(pg), "--no-proxy-headers", "--no-server-header"], cwd=ROOT, env=env)
    try:
        assert _wait(pg), "gateway did not start"
        with httpx.Client() as c:
            r = c.post("http://127.0.0.1:%d/.fortress/admin/tenant" % pg,
                       headers={"authorization": "Bearer " + ADMIN},
                       json={"id": "evil", "hostnames": ["evil.local"],
                             "upstream_url": "http://169.254.169.254/", "secret": "e" * 32})
            assert r.status_code == 400 and "refused" in r.json()["detail"]
            ids = {t["id"] for t in c.get("http://127.0.0.1:%d/.fortress/admin/tenants" % pg,
                                          headers={"authorization": "Bearer " + ADMIN}).json()["tenants"]}
            assert "evil" not in ids
    finally:
        g.terminate()
        try:
            g.wait(5)
        except Exception:
            g.kill()
