"""Continuous Access Evaluation (CAE) / revocation fan-out. A revoked subject's sessions are evicted immediately
(shared presence key), not at cookie TTL. Unit checks on the store-backed revocation, the admin endpoint, and an
end-to-end gateway check: a validly authenticated request is served, then refused the instant the subject is
revoked."""
import hashlib
import os
import socket
import subprocess
import sys
import time

import httpx
import pytest

# The end-to-end checks run a gateway subprocess with OIDC on (so sessions carry a subject). OIDC needs authlib,
# which some CI jobs (e.g. coverage) don't install -- without it the gateway exits at startup. Skip those two
# there; the in-process revoke/is_revoked unit test needs no OIDC and runs everywhere.
import importlib.util   # noqa: E402
_needs_oidc = pytest.mark.skipif(importlib.util.find_spec("authlib") is None,
                                 reason="needs authlib (OIDC) for the gateway subprocess")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SECRET = "root-secret-0123456789abcdefghijklmnop"
ADMIN = "cae-admin-0123456789abcdefghijklmnopqr"
AUTH = {"authorization": "Bearer " + ADMIN}
os.environ.setdefault("TEST_STORE", "memory")
os.environ.setdefault("SERVER_SECRET", SECRET)
os.environ.setdefault("ALLOWED_HOSTS", "*")
os.environ.setdefault("COOKIE_SECURE", "false")
sys.path.insert(0, ROOT)

import fortress_app          # noqa: E402,F401  store init
from fortress import cae     # noqa: E402
from fortress import policy as P   # noqa: E402
from fortress.helpers import issue_session   # noqa: E402

# A shared conftest imports test_security, which may set SERVER_SECRET before this module's setdefault. Mint
# cookies with whatever secret is actually in effect, and hand the gateway that same secret, or they won't match.
SECRET = os.environ["SERVER_SECRET"]


def _run(coro):
    import asyncio
    return asyncio.new_event_loop().run_until_complete(coro)


def test_revoke_roundtrip_and_isolation():
    _run(cae.revoke("alice@acme.com", 60))
    assert _run(cae.is_revoked("alice@acme.com")) is True
    assert _run(cae.is_revoked("bob@acme.com")) is False      # only the named subject
    assert _run(cae.is_revoked("")) is False


# ---- end-to-end against a real gateway with OIDC (so sessions carry a subject) ---------------------------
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


def _echo(port):
    return subprocess.Popen([sys.executable, "-c",
        "import uvicorn\n"
        "async def app(s,r,sd):\n"
        " while (await r()).get('more_body'):\n  pass\n"
        " await sd({'type':'http.response.start','status':200,'headers':[(b'content-length',b'4')]})\n"
        " await sd({'type':'http.response.body','body':b'ECHO'})\n"
        "uvicorn.run(app,host='127.0.0.1',port=%d,log_level='critical')" % port])


@_needs_oidc
def test_cae_evicts_a_revoked_subject_end_to_end():
    pb, pg = _free_port(), _free_port()
    backend = _echo(pb)
    env = dict(os.environ, SERVER_SECRET=SECRET, COOKIE_SECURE="false", ALLOWED_HOSTS="127.0.0.1",
               UPSTREAM_URL="http://127.0.0.1:%d" % pb, GATEWAY_SECRET="g" * 32, ADMIN_TOKEN=ADMIN,
               STORE="memory", POW_BITS="8", LOG_LEVEL="ERROR",
               OIDC_ISSUER="http://127.0.0.1:1", OIDC_CLIENT_ID="c", OIDC_CLIENT_SECRET="s",
               OIDC_REDIRECT_URL="https://127.0.0.1/.fortress/oidc/callback", OIDC_PATHS="/")
    g = subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1",
                          "--port", str(pg), "--no-server-header"], cwd=ROOT, env=env)
    procs = [backend, g]
    ua = "cae-test-agent/1.0"
    try:
        assert _wait(pb) and _wait(pg), "did not start"
        time.sleep(0.3)
        # mint a valid session + identity cookie exactly as the gateway would (same SERVER_SECRET, ip=127.0.0.1)
        token, _csrf = issue_session(ua, "127.0.0.1")
        sid = hashlib.sha256(token.encode("ascii")).hexdigest()[:16]
        ident = P.issue_identity(sid, {"sub": "alice@acme.com", "email": "alice@acme.com"}, 3600)
        cookies = {"zt_clearance": token, "zt_id": ident}
        base = "http://127.0.0.1:%d" % pg
        with httpx.Client(follow_redirects=False) as c:
            # authenticated request is served
            r = c.get(base + "/app", headers={"user-agent": ua, "host": "127.0.0.1"}, cookies=cookies)
            assert r.status_code == 200 and r.text == "ECHO", (r.status_code, r.text)
            # the IdP revokes alice via CAE
            rv = c.post(base + "/.fortress/admin/cae-revoke", headers=AUTH, json={"subject": "alice@acme.com"})
            assert rv.status_code == 200, rv.text
            # the SAME session is now refused immediately (not 200)
            r2 = c.get(base + "/app", headers={"user-agent": ua, "host": "127.0.0.1"}, cookies=cookies)
            assert r2.status_code != 200 and r2.text != "ECHO", (r2.status_code, r2.text)
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(5)
            except Exception:
                p.kill()


@_needs_oidc
def test_cae_revoke_requires_subject_and_admin():
    pg = _free_port()
    env = dict(os.environ, SERVER_SECRET=SECRET, COOKIE_SECURE="false", ALLOWED_HOSTS="127.0.0.1",
               UPSTREAM_URL="http://127.0.0.1:9", GATEWAY_SECRET="g" * 32, ADMIN_TOKEN=ADMIN,
               STORE="memory", POW_BITS="8", LOG_LEVEL="ERROR",
               OIDC_ISSUER="http://127.0.0.1:1", OIDC_CLIENT_ID="c", OIDC_CLIENT_SECRET="s",
               OIDC_REDIRECT_URL="https://127.0.0.1/.fortress/oidc/callback", OIDC_PATHS="/")
    g = subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1",
                          "--port", str(pg), "--no-server-header"], cwd=ROOT, env=env)
    try:
        assert _wait(pg)
        base = "http://127.0.0.1:%d" % pg
        with httpx.Client() as c:
            assert c.post(base + "/.fortress/admin/cae-revoke", headers=AUTH, json={}).status_code == 400
            r = c.post(base + "/.fortress/admin/cae-revoke", json={"subject": "x@y.com"})   # no admin token
            assert not (r.status_code == 200 and "done" in r.text)
    finally:
        g.terminate()
        try:
            g.wait(5)
        except Exception:
            g.kill()
