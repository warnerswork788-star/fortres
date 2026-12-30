"""DPoP (RFC 9449) sender-constrained sessions (fortress/dpop.py): thumbprint + bound-cookie helpers, full proof
verification (signature, typ, alg, htm/htu, iat, jti-replay, public-key-only), and an end-to-end gate check that
a protected path demands a valid proof and binds the session to the client's key."""
import base64
import json
import os
import socket
import subprocess
import sys
import time

import httpx
import pytest

pytest.importorskip("authlib")
from authlib.jose import JsonWebKey, jwt   # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
os.environ.setdefault("COOKIE_SECURE", "false")
sys.path.insert(0, ROOT)

from fortress import dpop as D   # noqa: E402

SECRET = os.environ["SERVER_SECRET"]


def _run(coro):
    import asyncio
    return asyncio.new_event_loop().run_until_complete(coro)


class _FakeStore:
    def __init__(self):
        self.seen = set()

    async def add(self, k, ttl):
        if k in self.seen:
            return False
        self.seen.add(k)
        return True


def _key():
    return JsonWebKey.generate_key("EC", "P-256", is_private=True)


def _proof(key, method="GET", htu="http://h/api/x", jti="j-1", iat=None, typ="dpop+jwt", alg="ES256", pub=None):
    pub = pub if pub is not None else json.loads(key.as_json(is_private=False))
    header = {"typ": typ, "alg": alg, "jwk": pub}
    payload = {"htm": method, "htu": htu, "iat": int(iat if iat is not None else time.time()), "jti": jti}
    return jwt.encode(header, payload, key).decode("ascii")


def _args(method="GET", path="/api/x", host="h", proof=None):
    """(method, path, headers) for D.verify(); headers is the gate's lowercased header mapping `h`."""
    headers = {"host": host}
    if proof is not None:
        headers["dpop"] = proof
    return method, path, headers


def _b64url(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


# ---- helpers ----------------------------------------------------------------------------------------------
def test_jkt_and_bound_cookie_roundtrip():
    key = _key()
    jkt = D.jkt_of(json.loads(key.as_json(is_private=False)))
    assert len(jkt) == 43           # base64url SHA-256, no padding
    c = D.bind_cookie(jkt, "sid-1")
    assert D.bound_jkt(c, "sid-1") == jkt
    assert D.bound_jkt(c, "sid-2") is None             # minted for another session -> worthless here
    assert D.bound_jkt(jkt + ".deadbeef", "sid-1") is None     # forged signature
    assert D.bound_jkt(None, "sid-1") is None


# ---- verify() ---------------------------------------------------------------------------------------------
def test_valid_proof_returns_jkt():
    key = _key()
    jkt = _run(D.verify(*_args(proof=_proof(key, htu="http://h/api/x")), _FakeStore()))
    assert jkt == D.jkt_of(json.loads(key.as_json(is_private=False)))


def test_missing_header_rejected():
    with pytest.raises(D.DpopError):
        _run(D.verify(*_args(proof=None), _FakeStore()))


def test_htm_and_htu_binding():
    key = _key()
    with pytest.raises(D.DpopError):      # htu points elsewhere
        _run(D.verify(*_args(proof=_proof(key, htu="http://h/other")), _FakeStore()))
    with pytest.raises(D.DpopError):      # htm says POST, request is GET
        _run(D.verify(*_args(method="GET", proof=_proof(key, method="POST", htu="http://h/api/x")), _FakeStore()))


def test_stale_iat_rejected():
    key = _key()
    with pytest.raises(D.DpopError):
        _run(D.verify(*_args(proof=_proof(key, htu="http://h/api/x", iat=time.time() - 9999)), _FakeStore()))


def test_replayed_jti_rejected():
    key, store = _key(), _FakeStore()
    assert _run(D.verify(*_args(proof=_proof(key, htu="http://h/api/x", jti="dup")), store))   # first use ok
    with pytest.raises(D.DpopError):                     # same jti again -> replay
        _run(D.verify(*_args(proof=_proof(key, htu="http://h/api/x", jti="dup")), store))


def test_private_key_in_header_rejected():
    key = _key()
    priv = json.loads(key.as_json(is_private=True))      # leaks 'd' -> must be refused
    with pytest.raises(D.DpopError):
        _run(D.verify(*_args(proof=_proof(key, htu="http://h/api/x", pub=priv)), _FakeStore()))


def test_bad_alg_and_typ_rejected():
    # craft header-only garbage: verify() checks typ/alg before the signature
    bad_alg = _b64url({"typ": "dpop+jwt", "alg": "none", "jwk": {}}) + ".e30.x"
    bad_typ = _b64url({"typ": "jwt", "alg": "ES256", "jwk": {}}) + ".e30.x"
    for bad in (bad_alg, bad_typ):
        with pytest.raises(D.DpopError):
            _run(D.verify(*_args(proof=bad), _FakeStore()))


def test_tampered_signature_rejected():
    key = _key()
    good = _proof(key, htu="http://h/api/x")
    tampered = good[:-3] + ("aaa" if not good.endswith("aaa") else "bbb")
    with pytest.raises(D.DpopError):
        _run(D.verify(*_args(proof=tampered), _FakeStore()))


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


def test_dpop_enforced_end_to_end():
    from fortress.helpers import issue_session
    pb, pg = _port(), _port()
    env = dict(os.environ, SERVER_SECRET=SECRET, COOKIE_SECURE="false", ALLOWED_HOSTS="127.0.0.1",
               UPSTREAM_URL="http://127.0.0.1:%d" % pb, GATEWAY_SECRET="g" * 32, STORE="memory",
               POW_BITS="8", LOG_LEVEL="ERROR", DPOP_PATHS="/")
    procs = [_echo(pb), subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host",
             "127.0.0.1", "--port", str(pg), "--no-server-header"], cwd=ROOT, env=env)]
    ua = "dpop-test/1.0"
    try:
        assert _wait(pb) and _wait(pg); time.sleep(0.3)
        tok, _ = issue_session(ua, "127.0.0.1")
        base = "http://127.0.0.1:%d" % pg
        htu = "%s/app" % base
        key = _key()
        with httpx.Client(follow_redirects=False, cookies={"zt_clearance": tok}) as c:
            hdr = {"user-agent": ua, "host": "127.0.0.1:%d" % pg}
            # no proof on a protected path -> refused
            assert c.get(base + "/app", headers=hdr).status_code == 401
            # valid proof -> served, and the session is bound (Set-Cookie zt_dpop)
            r = c.get(base + "/app", headers={**hdr, "dpop": _proof(key, "GET", htu, jti="e2e-1")})
            assert r.status_code == 200 and r.text == "ECHO", (r.status_code, r.text)
            assert any("zt_dpop=" in v for v in r.headers.get_list("set-cookie")), r.headers
            # replaying the same proof (jti) -> refused
            assert c.get(base + "/app", headers={**hdr, "dpop": _proof(key, "GET", htu, jti="e2e-1")}
                         ).status_code == 401
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(5)
            except Exception:
                p.kill()
