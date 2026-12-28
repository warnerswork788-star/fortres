"""SCIM 2.0 deprovisioning receiver (fortress/scim.py): pure-helper unit tests, plus an end-to-end proof that a
SCIM deactivate/delete drives the CAE revocation fan-out -- an authenticated user is refused the instant the IdP
deprovisions them."""
import hashlib
import importlib.util
import os
import socket
import subprocess
import sys
import time

import httpx
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import scim as SC   # noqa: E402

SECRET = os.environ["SERVER_SECRET"]
SCIM_TOK = "scim-token-0123456789abcdefghijklmnop"
_needs_oidc = pytest.mark.skipif(importlib.util.find_spec("authlib") is None, reason="needs authlib (OIDC)")


# ---- pure helpers -----------------------------------------------------------------------------------------
def test_subject_resolution():
    assert SC._subject({"userName": "alice@acme.com"}, "urlid") == "alice@acme.com"
    assert SC._subject({"emails": [{"value": "e@f.com", "primary": True}]}, "x") == "e@f.com"
    assert SC._subject({"emails": [{"value": "first@f.com"}]}, "x") == "first@f.com"
    assert SC._subject({}, "url-id") == "url-id"      # DELETE: fall back to the URL id
    assert SC._subject({}, None) is None


def test_patch_deactivates():
    yes1 = {"Operations": [{"op": "replace", "value": {"active": False}}]}
    yes2 = {"Operations": [{"op": "replace", "path": "active", "value": False}]}
    no1 = {"Operations": [{"op": "replace", "value": {"active": True}}]}
    no2 = {"Operations": [{"op": "add", "path": "displayName", "value": "X"}]}
    assert SC._patch_deactivates(yes1) and SC._patch_deactivates(yes2)
    assert not SC._patch_deactivates(no1) and not SC._patch_deactivates(no2)


# ---- end to end -------------------------------------------------------------------------------------------
def _port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def _wait(p, t=12):
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", p), 0.3).close(); return True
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


def _gateway(pg, pb):
    env = dict(os.environ, SERVER_SECRET=SECRET, COOKIE_SECURE="false", ALLOWED_HOSTS="127.0.0.1",
               UPSTREAM_URL="http://127.0.0.1:%d" % pb, GATEWAY_SECRET="g" * 32, SCIM_TOKEN=SCIM_TOK,
               STORE="memory", POW_BITS="8", LOG_LEVEL="ERROR", OIDC_ISSUER="http://127.0.0.1:1",
               OIDC_CLIENT_ID="c", OIDC_CLIENT_SECRET="s",
               OIDC_REDIRECT_URL="https://127.0.0.1/.fortress/oidc/callback", OIDC_PATHS="/")
    return subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1",
                             "--port", str(pg), "--no-server-header"], cwd=ROOT, env=env)


@_needs_oidc
def test_scim_deactivate_revokes_session_end_to_end():
    from fortress import policy as P
    from fortress.helpers import issue_session
    pb, pg = _port(), _port()
    procs = [_echo(pb), _gateway(pg, pb)]
    ua = "scim-test/1.0"
    try:
        assert _wait(pb) and _wait(pg); time.sleep(0.3)
        tok, _ = issue_session(ua, "127.0.0.1")
        sid = hashlib.sha256(tok.encode()).hexdigest()[:16]
        ident = P.issue_identity(sid, {"sub": "alice@acme.com", "email": "alice@acme.com"}, 3600)
        base = "http://127.0.0.1:%d" % pg
        with httpx.Client(follow_redirects=False, cookies={"zt_clearance": tok, "zt_id": ident}) as c:
            r = c.get(base + "/app", headers={"user-agent": ua, "host": "127.0.0.1"})
            assert r.status_code == 200 and r.text == "ECHO", (r.status_code, r.text)
            # the IdP deprovisions alice via SCIM PATCH active=false
            sp = c.patch(base + "/.fortress/scim/v2/Users/alice@acme.com",
                         headers={"authorization": "Bearer " + SCIM_TOK},
                         json={"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                               "Operations": [{"op": "replace", "value": {"active": False}}]})
            assert sp.status_code == 200, sp.text
            # her live session is now refused
            r2 = c.get(base + "/app", headers={"user-agent": ua, "host": "127.0.0.1"})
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
def test_scim_requires_token_and_serves_spc():
    pb, pg = _port(), _port()
    procs = [_echo(pb), _gateway(pg, pb)]
    try:
        assert _wait(pg)
        base = "http://127.0.0.1:%d" % pg
        with httpx.Client(follow_redirects=False) as c:
            # ServiceProviderConfig with a valid token
            spc = c.get(base + "/.fortress/scim/v2/ServiceProviderConfig",
                        headers={"authorization": "Bearer " + SCIM_TOK})
            assert spc.status_code == 200 and spc.json()["patch"]["supported"] is True
            # no token -> not routed to SCIM (ordinary gate; never a 200 SCIM success)
            r = c.delete(base + "/.fortress/scim/v2/Users/bob@acme.com")
            assert r.status_code != 204
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(5)
            except Exception:
                p.kill()
