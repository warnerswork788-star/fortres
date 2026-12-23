"""Gate-level TOTP second factor: RFC 6238 code verification, replay burn, session-bound MFA token, path
matching, and the gateway holding a protected path back with a ("totp",) step-up until a valid code is seen."""
import asyncio
import base64
import hashlib
import hmac
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_security import F  # noqa: E402

import pytest  # noqa: E402

from fortress import totp as T  # noqa: E402
from fortress import helpers as H  # noqa: E402

_SECRET = base64.b32encode(b"fortress-totp-demo--").decode()
_KEY = base64.b32decode(_SECRET)


def _code(step_offset=0, now=None):
    now = time.time() if now is None else now
    counter = int(now // 30) + step_offset
    mac = hmac.new(_KEY, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    num = struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF
    return str(num % 1000000).zfill(6)


@pytest.fixture
def totp(monkeypatch):
    """Turn the feature on in-process with a single known secret, protecting /admin."""
    monkeypatch.setattr(T, "_KEYS", [_KEY])
    monkeypatch.setattr(T, "_PATHS", frozenset({"/admin"}))
    monkeypatch.setattr(T, "_PROTECT_ALL", False)
    return T


# ---------------------------------------------------------------- RFC 6238 core
# Each test uses a distinct, far-apart virtual clock so the shared in-memory replay guard (which burns an
# accepted (secret, timestep)) never collides between tests.
_T0 = time.time() + 1_000_000


def test_verify_accepts_current_and_adjacent_steps(totp):
    base = _T0 + 100 * 30
    assert asyncio.run(T.verify(_code(0, now=base), now=base))
    assert asyncio.run(T.verify(_code(-1, now=base), now=base))     # previous step (clock skew)
    assert asyncio.run(T.verify(_code(+1, now=base), now=base))     # next step


def test_verify_rejects_wrong_and_malformed(totp):
    base = _T0 + 200 * 30
    assert not asyncio.run(T.verify("000000", now=base))
    assert not asyncio.run(T.verify("12345", now=base))    # wrong length
    assert not asyncio.run(T.verify("abcdef", now=base))   # not digits
    assert not asyncio.run(T.verify("", now=base))
    assert not asyncio.run(T.verify(None, now=base))


def test_verify_burns_the_code(totp):
    base = _T0 + 300 * 30
    c = _code(0, now=base)
    assert asyncio.run(T.verify(c, now=base))
    assert not asyncio.run(T.verify(c, now=base))          # same code again inside its window -> replay


def test_verify_is_false_when_disabled(monkeypatch):
    monkeypatch.setattr(T, "_KEYS", [])
    assert not T.enabled()
    assert not asyncio.run(T.verify(_code(0)))


# ---------------------------------------------------------------- path matching
def test_required_prefix_and_exact(totp):
    assert T.required("/admin") and T.required("/admin/users") and T.required("/ADMIN/")
    assert not T.required("/public") and not T.required("/administrator")  # prefix must be a path segment


def test_protect_all(monkeypatch):
    monkeypatch.setattr(T, "_PATHS", frozenset({"/"}))
    monkeypatch.setattr(T, "_PROTECT_ALL", True)
    assert T.required("/anything") and T.required("/x/y/z")


# ---------------------------------------------------------------- MFA token binding
def test_mfa_token_bound_to_session():
    tok = H.issue_mfa("sidA", 3600)
    assert H.mfa_ok(tok, "sidA") and not H.mfa_ok(tok, "sidB")


def test_mfa_token_expires(monkeypatch):
    tok = H.issue_mfa("sidA", 1)
    monkeypatch.setattr(H.time, "time", lambda: time.time() + 10)
    assert not H.mfa_ok(tok, "sidA")


# ---------------------------------------------------------------- gateway enforcement
def _gate(monkeypatch, path, cookie=b"", sid_session=True):
    """Drive the middleware gate for a GET navigation to `path`, returning the verdict."""
    monkeypatch.setattr(T, "_KEYS", [_KEY])
    monkeypatch.setattr(T, "_PATHS", frozenset({"/admin"}))
    monkeypatch.setattr(T, "_PROTECT_ALL", False)
    mw = F.Fortress(lambda *a: None)
    headers = {"user-agent": "pytest", "sec-fetch-site": "same-origin", "sec-fetch-mode": "navigate",
               "accept": "text/html", "host": "127.0.0.1"}
    if cookie:
        headers["cookie"] = cookie.decode()
    ctx = {"upstream": True, "open": False, "raw": path.encode(), "addr": "10.80.0.1"}
    return asyncio.run(mw.gate("10.80.0.1", path, "GET", headers, set(), ctx)), ctx


def _session_cookie():
    tok, _ = F.issue_session("pytest", "10.80.0.1")
    sid = hashlib.sha256(tok.encode()).hexdigest()[:16]
    return tok, sid


def test_gate_demands_totp_on_protected_path(monkeypatch):
    tok, sid = _session_cookie()
    verdict, _ = _gate(monkeypatch, "/admin", cookie=("%s=%s" % (F.COOKIE_NAME, tok)).encode())
    assert verdict == ("totp",)


def test_gate_allows_protected_path_with_valid_mfa(monkeypatch):
    tok, sid = _session_cookie()
    mfa = F.issue_mfa(sid, 3600)
    cookie = ("%s=%s; %s=%s" % (F.COOKIE_NAME, tok, F.MFA_COOKIE_NAME, mfa)).encode()
    verdict, ctx = _gate(monkeypatch, "/admin", cookie=cookie)
    assert verdict is None and ctx.get("sid") == sid


def test_gate_does_not_demand_totp_off_protected_path(monkeypatch):
    tok, sid = _session_cookie()
    verdict, _ = _gate(monkeypatch, "/public", cookie=("%s=%s" % (F.COOKIE_NAME, tok)).encode())
    assert verdict is None


def test_gate_mfa_cookie_for_other_session_is_rejected(monkeypatch):
    tok, sid = _session_cookie()
    mfa_other = F.issue_mfa("someone-elses-sid", 3600)      # not bound to this session
    cookie = ("%s=%s; %s=%s" % (F.COOKIE_NAME, tok, F.MFA_COOKIE_NAME, mfa_other)).encode()
    verdict, _ = _gate(monkeypatch, "/admin", cookie=cookie)
    assert verdict == ("totp",)


# ---------------------------------------------------------------- MFA must beat every machine/network bypass
def _gate_full(monkeypatch, path, cookie=b"", ctx_extra=None, headers_extra=None):
    """Like _gate but lets a test set extra ctx (e.g. open=True) and headers (e.g. an API key)."""
    monkeypatch.setattr(T, "_KEYS", [_KEY])
    monkeypatch.setattr(T, "_PATHS", frozenset({"/admin"}))
    monkeypatch.setattr(T, "_PROTECT_ALL", False)
    mw = F.Fortress(lambda *a: None)
    headers = {"user-agent": "pytest", "sec-fetch-site": "same-origin", "sec-fetch-mode": "navigate",
               "accept": "text/html", "host": "127.0.0.1"}
    headers.update(headers_extra or {})
    if cookie:
        headers["cookie"] = cookie.decode()
    ctx = {"upstream": True, "open": False, "raw": path.encode(), "addr": "10.81.0.1"}
    ctx.update(ctx_extra or {})
    return asyncio.run(mw.gate("10.81.0.1", path, "GET", headers, set(), ctx))


def test_mfa_not_bypassed_by_open_path(monkeypatch):
    # even if the protected path is ALSO declared open, MFA is still required (no session here -> challenged)
    verdict = _gate_full(monkeypatch, "/admin", ctx_extra={"open": True})
    assert verdict != None  # noqa: E711 - must not be allowed straight through


def test_mfa_not_bypassed_by_api_key(monkeypatch):
    from fortress import apikeys
    key = "fk_" + "a" * 40
    monkeypatch.setattr(apikeys, "KEYS", {apikeys.key_hash(key): "billing"})
    monkeypatch.setattr(apikeys, "PATHS", ())      # key valid on any path
    verdict = _gate_full(monkeypatch, "/admin", headers_extra={"x-fortress-key": key, "sec-fetch-mode": ""})
    # not handed to the API-client path (which would return 200-equivalent); forced through the MFA/clearance gate
    assert verdict != None and verdict != ("x-fortress-verified",)  # noqa: E711


def test_mfa_not_bypassed_by_allowlisted_ip(monkeypatch):
    async def allow(addr):
        return "allow"
    monkeypatch.setattr(F.ACL, "match", allow)
    verdict = _gate_full(monkeypatch, "/admin")
    assert verdict != None  # noqa: E711 - allowlisted IP must still do MFA on a protected path


def test_non_protected_path_still_allows_open_and_allowlist(monkeypatch):
    # the override is scoped to TOTP paths only: a non-protected open path is unaffected
    monkeypatch.setattr(T, "_KEYS", [_KEY])
    monkeypatch.setattr(T, "_PATHS", frozenset({"/admin"}))
    monkeypatch.setattr(T, "_PROTECT_ALL", False)
    mw = F.Fortress(lambda *a: None)
    headers = {"user-agent": "pytest", "sec-fetch-site": "same-origin", "host": "127.0.0.1"}
    ctx = {"upstream": True, "open": True, "raw": b"/hook", "addr": "10.82.0.1"}
    assert asyncio.run(mw.gate("10.82.0.1", "/hook", "POST", headers, set(), ctx)) is None
