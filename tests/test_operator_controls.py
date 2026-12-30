"""Regression (v32 security fixes): operator controls must actually take effect.

v31 defects, each reproduced before the fix:
  * multi-tenant: an admin BLOCK, an admin UNBAN and an admin/SCIM REVOCATION reached no tenant (they were written
    with no tenant bound, then read tenant-bound) -- the admin API said "ok" and nothing changed;
  * any mode: a revocation by EMAIL (the SCIM userName default, and what the admin API documents) never matched,
    because the gate checked only the OIDC sub, which at most IdPs is opaque;
  * any mode: rotating SERVER_SECRET un-revoked everyone (the lookup used the primary key only);
  * MULTI_TENANT + FORWARD_AUTH started and then refused every tenant's sessions; it is now refused at startup."""
import json
import os
import subprocess
import sys
import textwrap

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOKEN = "admin-token-0123456789abcdef0123456789abcdef"


def _env(tmp_path, **extra):
    tenants = tmp_path / "tenants.json"
    tenants.write_text(json.dumps([
        {"id": "tenant-a", "hostnames": ["a.example.com"], "upstream_url": "http://127.0.0.1:9",
         "secret": "tenant-a-secret-0123456789abcdef0123456789"},
        {"id": "tenant-b", "hostnames": ["b.example.com"], "upstream_url": "http://127.0.0.1:9",
         "secret": "tenant-b-secret-0123456789abcdef0123456789"}]))
    env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", "/tmp"), "PYTHONPATH": ROOT,
           "SERVER_SECRET": "op-controls-secret-0123456789abcdef0123456789", "STORE": "memory",
           "ALLOWED_HOSTS": "a.example.com,b.example.com", "MULTI_TENANT": "1", "TENANTS_FILE": str(tenants),
           "UPSTREAM_URL": "http://127.0.0.1:9", "GATEWAY_SECRET": "gw-secret-0123456789abcdef0123456789abcd",
           "ADMIN_TOKEN": TOKEN, "ADMIN_NETWORKS": "127.0.0.1/32,2001:db8::/32",
           "TRUSTED_PROXIES": "10.255.255.254/32"}
    env.update(extra)
    return env


def _run(tmp_path, code, **extra):
    r = subprocess.run([sys.executable, "-c", textwrap.dedent(code)], cwd=ROOT, env=_env(tmp_path, **extra),
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    return r.stdout


_PRELUDE = """
import asyncio, httpx
import fortress_app as F
from fortress import cae, tenancy
from fortress.acl import ACL
from fortress.config import ADMIN_PATH
app = F.Fortress(F.app)
H = {"authorization": "Bearer %s"}
def tenants(): return [tenancy.registry.resolve(h) for h in ("a.example.com", "b.example.com")]
async def admin(action, body=None, method="POST", peer="127.0.0.1"):
    c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(peer, 4000)),
                          base_url="https://a.example.com")
    r = await (c.post(ADMIN_PATH + action, json=body or {}, headers=H) if method == "POST"
               else c.get(ADMIN_PATH + action, headers=H))
    return r.status_code, r.json()
""" % TOKEN


def test_admin_block_reaches_every_tenant(tmp_path):
    out = _run(tmp_path, _PRELUDE + """
async def main():
    assert (await admin("block", {"cidr": "198.51.100.0/24"}))[0] == 200
    for t in tenants():
        with tenancy.bound(t):
            ACL.loaded = 0
            assert await ACL.match("198.51.100.7") == "block", t.id
    c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("198.51.100.7", 4001)),
                          base_url="https://b.example.com")
    r = await c.get("/", headers={"accept": "text/html", "user-agent": "Mozilla/5.0"})
    print("STATUS", r.status_code)
asyncio.run(main())
""")
    assert "STATUS 403" in out, out


def test_admin_and_scim_revocations_reach_every_tenant(tmp_path):
    _run(tmp_path, _PRELUDE + """
from fortress import scim
async def main():
    await cae.revoke("00u-admin-revoked")                           # what admin cae-revoke does (unbound)
    await cae.revoke(scim._subject({"userName": "Bob@Corp.example"}, "x"))   # what a SCIM deprovision does
    for t in tenants():
        with tenancy.bound(t):
            assert await cae.is_revoked("00u-admin-revoked"), t.id
            assert await cae.is_revoked("00u-opaque", "bob@corp.example"), t.id
            assert not await cae.is_revoked("00u-someone-else", "carol@corp.example"), t.id
asyncio.run(main())
""")


def test_admin_unban_and_status_cover_every_tenant(tmp_path):
    _run(tmp_path, _PRELUDE + """
from fortress.stores import store
async def main():
    for t in tenants():
        with tenancy.bound(t):
            await store.set("ban:198.51.100.9", 600)
    code, st = await admin("status", method="GET")
    assert code == 200
    listed = sorted((b["tenant"], b["who"]) for b in st["bans"])
    assert listed == [("tenant-a", "198.51.100.9"), ("tenant-b", "198.51.100.9")], listed
    assert (await admin("unban", {"who": "198.51.100.9"}))[0] == 200
    for t in tenants():
        with tenancy.bound(t):
            assert not await store.exists("ban:198.51.100.9"), t.id
asyncio.run(main())
""")


def test_ipv6_admin_inside_admin_networks_is_admitted(tmp_path):
    out = _run(tmp_path, _PRELUDE + """
async def main():
    print("V6", (await admin("status", method="GET", peer="2001:db8::5"))[0])
    print("OUT", (await admin("status", method="GET", peer="2001:db9::5"))[0])
asyncio.run(main())
""")
    assert "V6 200" in out and "OUT 403" in out, out


def test_revocation_survives_signing_key_rotation(tmp_path):
    # Revoke under the old key; restart with a NEW primary and the old key retired (SERVER_SECRETS rotation).
    old, new = "old-primary-secret-0123456789abcdef01234567", "new-primary-secret-0123456789abcdef01234567"
    store_db = tmp_path / "s.db"
    common = dict(MULTI_TENANT="", TENANTS_FILE="", STORE="sqlite", STORE_PATH=str(store_db),
                  ALLOWED_HOSTS="localhost", UPSTREAM_URL="", GATEWAY_SECRET="", ADMIN_TOKEN="")
    _run(tmp_path, """
import asyncio, fortress_app
from fortress import cae
asyncio.run(cae.revoke("alice@corp.example"))
""", SERVER_SECRET=old, **common)
    out = _run(tmp_path, """
import asyncio, fortress_app
from fortress import cae, helpers
print("KEYS", len(helpers.SECRETS), "REVOKED", asyncio.run(cae.is_revoked("00u-opaque", "alice@corp.example")))
""", SERVER_SECRET=new, SERVER_SECRET_OLD=old, **common)
    assert "REVOKED True" in out, out


def test_multi_tenant_with_forward_auth_is_refused_at_startup(tmp_path):
    r = subprocess.run([sys.executable, "-c", "import fortress.config"], cwd=ROOT, capture_output=True, text=True,
                       env=_env(tmp_path, UPSTREAM_URL="", FORWARD_AUTH="traefik"), timeout=60)
    assert r.returncode != 0 and "not supported with FORWARD_AUTH" in r.stderr, r.stderr


def test_log_level_is_case_insensitive_and_never_crashes(tmp_path):
    # A casual lowercase LOG_LEVEL (or an unknown value) must not crash the process at import. Regression: it was
    # passed verbatim to logging.basicConfig, which is case-sensitive and raises ValueError on 'warning'/'bogus'.
    code = """
    import logging, fortress.config  # noqa: F401
    print("LEVEL=" + logging.getLevelName(logging.getLogger().level))
    """
    for value, expect in (("warning", "WARNING"), ("WARNING", "WARNING"), ("debug", "DEBUG"),
                          ("bogus", "INFO"), ("", "INFO")):
        r = subprocess.run([sys.executable, "-c", textwrap.dedent(code)], cwd=ROOT,
                           env=_env(tmp_path, LOG_LEVEL=value), capture_output=True, text=True, timeout=120)
        assert r.returncode == 0, "LOG_LEVEL=%r crashed startup:\n%s" % (value, r.stdout + r.stderr)
        assert ("LEVEL=" + expect) in r.stdout, (value, r.stdout, r.stderr)
