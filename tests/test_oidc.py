"""OIDC/SSO login: the confidential-client auth-code flow, plus adversarial cases. A real mock IdP subprocess
serves discovery/JWKS/token; oidc.callback() runs in-process against it. Covers the happy path and the attacks
that matter for SSO: state tampering, code/state replay, nonce mismatch, wrong audience, expired token, and the
allowlist. authlib does the token crypto."""
import asyncio
import json
import os
import secrets
import socket
import subprocess
import sys
import time
import urllib.parse

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("TEST_STORE", "memory")
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
os.environ.setdefault("COOKIE_SECURE", "false")
sys.path.insert(0, ROOT)
pytest.importorskip("authlib")

import fortress_app          # noqa: E402,F401  imported for its side effect: initializes the store (stores.store)
from fortress import oidc as O   # noqa: E402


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


@pytest.fixture(scope="module")
def idp():
    port = _free_port()
    issuer = "http://127.0.0.1:%d" % port
    env = dict(os.environ, MOCK_IDP_ISSUER=issuer, MOCK_IDP_CLIENT_ID="fortress-client")
    p = subprocess.Popen([sys.executable, "-m", "uvicorn", "tests.mock_idp:app", "--host", "127.0.0.1",
                          "--port", str(port), "--log-level", "critical"], cwd=ROOT, env=env)
    try:
        assert _wait(port), "mock IdP did not start"
        # point the oidc module at the mock and enable it (config stays off; we drive the module directly)
        O.OIDC = True
        O.OIDC_ISSUER = issuer
        O.OIDC_CLIENT_ID = "fortress-client"
        O.OIDC_CLIENT_SECRET = "mock-secret"
        O.OIDC_REDIRECT_URL = "https://app.example.com/.fortress/oidc/callback"
        O.OIDC_STATE_TTL = 600
        O.OIDC_ALLOWED_EMAILS = O.OIDC_ALLOWED_DOMAINS = O.OIDC_ALLOWED_SUBS = ()
        O._meta_cache.clear(); O._jwks_cache.clear()
        yield issuer
    finally:
        p.terminate()
        try:
            p.wait(5)
        except Exception:
            p.kill()


def _code(nonce, **kw):
    kw["n"] = nonce
    return urllib.parse.urlencode(kw)


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def test_happy_path(idp):
    n = secrets.token_urlsafe(16)
    state = O._mk_state("/app/home", n)
    ok, rt, reason, _id = _run(O.callback(_code(n, email="alice@example.com"), state))
    assert ok and rt == "/app/home", reason


def test_replay_is_rejected(idp):
    n = secrets.token_urlsafe(16)
    state = O._mk_state("/app", n)
    code = _code(n)
    assert _run(O.callback(code, state))[0] is True            # first use succeeds
    ok, _, reason, _id = _run(O.callback(code, state))              # replay the same code+state
    assert ok is False and "used" in reason


def test_tampered_state_is_rejected(idp):
    n = secrets.token_urlsafe(16)
    state = O._mk_state("/app", n)
    ok, _, reason, _id = _run(O.callback(_code(n), state[:-3] + "aaa"))
    assert ok is False and "state" in reason


def test_nonce_mismatch_is_rejected(idp):
    # state carries nonce A; the IdP token carries nonce B -> replay/confusion defense trips
    state = O._mk_state("/app", secrets.token_urlsafe(16))
    ok, _, reason, _id = _run(O.callback(_code("different-nonce"), state))
    assert ok is False and "nonce" in reason


def test_wrong_audience_is_rejected(idp):
    n = secrets.token_urlsafe(16)
    state = O._mk_state("/app", n)
    ok, _, reason, _id = _run(O.callback(_code(n, aud="someone-else"), state))
    assert ok is False


def test_expired_token_is_rejected(idp):
    n = secrets.token_urlsafe(16)
    state = O._mk_state("/app", n)
    ok, _, reason, _id = _run(O.callback(_code(n, exp="-120"), state))
    assert ok is False


def test_allowlist_blocks_outsiders(idp):
    O.OIDC_ALLOWED_DOMAINS = ("example.com",)
    try:
        n1 = secrets.token_urlsafe(16)
        ok1, _, _, _id = _run(O.callback(_code(n1, email="alice@example.com"), O._mk_state("/a", n1)))
        n2 = secrets.token_urlsafe(16)
        ok2, _, reason, _id = _run(O.callback(_code(n2, email="mallory@evil.com"), O._mk_state("/a", n2)))
        assert ok1 is True and ok2 is False and "authorized" in reason
    finally:
        O.OIDC_ALLOWED_DOMAINS = ()


def test_open_redirect_is_neutralized(idp):
    n = secrets.token_urlsafe(16)
    ok, rt, _, _id = _run(O.callback(_code(n), O._mk_state("//evil.com/x", n)))
    assert ok is True and rt == "/"            # sanitized away from the attacker's host


def test_authorize_url_is_well_formed(idp):
    url = _run(O.authorize_url("/app/x"))
    assert url.startswith(idp + "/authorize?")
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    assert q["client_id"] == ["fortress-client"] and q["response_type"] == ["code"]
    assert q["nonce"][0] and q["state"][0] and q["scope"][0].startswith("openid")


def test_gateway_redirects_unauthenticated_visitor_to_idp(idp):
    """End-to-end wiring: a protected path with no session -> 302 to the IdP (config PUBLIC + middleware)."""
    import httpx
    pg = _free_port()
    env = dict(os.environ, SERVER_SECRET="root-secret-0123456789abcdefghijklmnop", COOKIE_SECURE="false",
               ALLOWED_HOSTS="127.0.0.1", UPSTREAM_URL="http://127.0.0.1:9", GATEWAY_SECRET="g" * 32,
               STORE="memory", POW_BITS="8", LOG_LEVEL="ERROR",
               OIDC_ISSUER=idp, OIDC_CLIENT_ID="fortress-client", OIDC_CLIENT_SECRET="mock-secret",
               OIDC_REDIRECT_URL="https://127.0.0.1/.fortress/oidc/callback", OIDC_PATHS="/")
    g = subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1",
                          "--port", str(pg), "--no-server-header"], cwd=ROOT, env=env)
    try:
        assert _wait(pg), "gateway did not start"
        with httpx.Client(follow_redirects=False) as c:
            r = c.get("http://127.0.0.1:%d/app/page" % pg, headers={"sec-fetch-mode": "navigate",
                      "accept": "text/html", "host": "127.0.0.1"})
            assert r.status_code == 302, r.status_code
            assert r.headers["location"].startswith(idp + "/authorize?"), r.headers.get("location")
    finally:
        g.terminate()
        try:
            g.wait(5)
        except Exception:
            g.kill()


# ---- hardening: algorithm pinning + JWKS rotation self-heal ------------------------------------------------
def test_jwt_algorithms_are_pinned_to_asymmetric(idp):
    import base64
    keyset = _run(O._jwkset())           # the mock IdP's RS256 key set

    def b64(o):
        raw = json.dumps(o).encode() if isinstance(o, dict) else o
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    # alg confusion (HS256) and alg:none tokens must be rejected before any signature is even trusted
    for alg in ("HS256", "none"):
        tok = b64({"alg": alg, "kid": "test-key-1"}) + "." + b64({"sub": "x", "iss": idp}) + "." + b64(b"sig")
        rejected = False
        try:
            O._jwt().decode(tok, keyset)
        except Exception:
            rejected = True
        assert rejected, "alg %s was not rejected by the pinned JWT" % alg
    assert "HS256" not in O._ASYM_ALGS and "none" not in O._ASYM_ALGS


def test_jwks_rotation_self_heals(idp):
    from authlib.jose import JsonWebKey
    # prime the JWKS cache with an EMPTY key set, as if we held keys the IdP has since rotated away from
    O._jwks_cache[idp] = (time.time() + 3600, JsonWebKey.import_key_set({"keys": []}))
    O._jwks_refetch_after = 0.0
    n = secrets.token_urlsafe(16)
    ok, rt, reason, _id = _run(O.callback(_code(n), O._mk_state("/x", n)))
    # first decode fails against the stale/empty set; the self-heal refetches the real JWKS and the login succeeds
    assert ok is True, reason


def test_safe_return_to_refuses_open_redirect_spellings():
    # v32 hardening: browsers drop tab/CR/LF inside URLs, so "/\t/evil.com" would act as "//evil.com"
    for bad in ("//evil.com", "/\\evil.com", "http://evil.com", "https:evil.com", "/\t/evil.com", "/\n/evil.com",
                "/\r\n/evil.com", "/\x7f/evil.com", "javascript:alert(1)", None, 42):
        assert O._safe_return_to(bad) == "/", repr(bad)
    for good in ("/", "/dashboard", "/a/b?x=1", "/%2F/stays-local", "/.//same-site"):
        assert O._safe_return_to(good) == good
