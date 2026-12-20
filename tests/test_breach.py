"""Breached-password screening (gateway mode): the offline common-password / length checks, the HIBP
k-anonymity range lookup (with the network mocked), and the gateway refusing a weak password on a register path
before it reaches the app."""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_security import F  # noqa: E402,F401  (imports fortress_app, sets a valid env)

import pytest  # noqa: E402

from fortress import breach as B  # noqa: E402
from fortress import gateway as G  # noqa: E402


# ---------------------------------------------------------------- offline checks
def test_weak_reason_length_and_common():
    assert B.weak_reason("hunter2") and "short" in B.weak_reason("hunter2")      # 7 < 8
    assert B.weak_reason("password") and "common" in B.weak_reason("password")   # in the list
    assert B.weak_reason("P@ssw0rd") is None or "common" in (B.weak_reason("P@ssw0rd") or "")
    # a long, non-common password passes the offline checks (HIBP decides the rest)
    assert B.weak_reason("correct-horse-battery-staple-7齐") is None


def test_common_list_is_case_insensitive():
    assert B.weak_reason("PASSWORD") and "common" in B.weak_reason("PASSWORD")
    assert B.weak_reason("QwErTy123") and "common" in B.weak_reason("QwErTy123")   # >=8, common


# ---------------------------------------------------------------- field extraction
@pytest.mark.parametrize("body,ctype", [
    (b"username=bob&password=s3cr3t-long-enough", "application/x-www-form-urlencoded"),
    (b'{"username":"bob","password":"s3cr3t-long-enough"}', "application/json"),
])
def test_passwords_in_reads_the_field(body, ctype):
    assert B.passwords_in(body, ctype) == ["s3cr3t-long-enough"]


def test_passwords_in_none_when_no_password_field():
    assert B.passwords_in(b"username=bob", "application/x-www-form-urlencoded") == []


def test_passwords_in_fails_open_on_unparseable_body():
    # a multipart body with no boundary is unparseable -> we return [] rather than raise (the app will reject it)
    assert B.passwords_in(b"garbage", "multipart/form-data") == []


# ---------------------------------------------------------------- HIBP range lookup (network mocked)
class _Resp:
    def __init__(self, status, text):
        self.status_code, self.text = status, text


def _fake_client(status, text):
    class _C:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def get(self, url, headers=None):
            _C.last_url = url
            return _Resp(status, text)
    return _C


def _hibp(monkeypatch, status, text):
    import httpx
    monkeypatch.setattr(httpx, "AsyncClient", _fake_client(status, text))


def test_hibp_only_sends_the_prefix(monkeypatch):
    import httpx
    cls = _fake_client(200, "")
    monkeypatch.setattr(httpx, "AsyncClient", cls)
    asyncio.run(B._hibp_count("correct-horse-battery-staple"))
    # only the 5-char SHA-1 prefix is in the URL; the password / full hash never leaves
    sha1 = B._sha1_upper("correct-horse-battery-staple")
    assert cls.last_url.endswith("/" + sha1[:5])
    assert sha1 not in cls.last_url and sha1[5:] not in cls.last_url


def test_hibp_counts_a_matching_suffix(monkeypatch):
    pw = "correct-horse-battery-staple"
    suffix = B._sha1_upper(pw)[5:]
    _hibp(monkeypatch, 200, "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n%s:42\r\nAAAA:3" % suffix)
    assert asyncio.run(B._hibp_count(pw)) == 42


def test_hibp_absent_suffix_is_zero(monkeypatch):
    _hibp(monkeypatch, 200, "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\nAAAABBBBCCCC:3")
    assert asyncio.run(B._hibp_count("correct-horse-battery-staple")) == 0


def test_hibp_padding_entry_counts_zero(monkeypatch):
    pw = "correct-horse-battery-staple"
    suffix = B._sha1_upper(pw)[5:]
    _hibp(monkeypatch, 200, "%s:0" % suffix)     # HIBP padding row
    assert asyncio.run(B._hibp_count(pw)) == 0


def test_hibp_error_status_is_unknown(monkeypatch):
    _hibp(monkeypatch, 503, "")
    assert asyncio.run(B._hibp_count("correct-horse-battery-staple")) is None


# ---------------------------------------------------------------- screen() policy
def test_screen_rejects_weak_before_network(monkeypatch):
    called = []

    async def boom(_):
        called.append(1)
        return 0
    monkeypatch.setattr(B, "_hibp_count", boom)
    assert B_screen("password") and called == []        # common -> refused without touching HIBP


def B_screen(pw):
    return asyncio.run(B.screen(pw))


def test_screen_rejects_breached(monkeypatch):
    async def found(_):
        return 5
    monkeypatch.setattr(B, "_hibp_count", found)
    assert "breach" in B_screen("correct-horse-battery-staple")


def test_screen_allows_unbreached(monkeypatch):
    async def clean(_):
        return 0
    monkeypatch.setattr(B, "_hibp_count", clean)
    assert B_screen("correct-horse-battery-staple") is None


def test_screen_fail_open_vs_closed(monkeypatch):
    async def unknown(_):
        return None
    monkeypatch.setattr(B, "_hibp_count", unknown)
    monkeypatch.setattr(B, "BREACH_FAIL_OPEN", True)
    assert B_screen("correct-horse-battery-staple") is None
    monkeypatch.setattr(B, "BREACH_FAIL_OPEN", False)
    assert B_screen("correct-horse-battery-staple") is not None


# ---------------------------------------------------------------- is_register path matching
def test_is_register(monkeypatch):
    monkeypatch.setattr(B, "_PATHS", frozenset({"/signup"}))
    assert B.is_register("/signup", "POST") and B.is_register("/SIGNUP/", "PUT")
    assert not B.is_register("/signup", "GET") and not B.is_register("/login", "POST")


# ---------------------------------------------------------------- gateway end-to-end
def _proxy_register(monkeypatch, body, ctype=b"application/x-www-form-urlencoded", count=0):
    monkeypatch.setattr(B, "_PATHS", frozenset({"/signup"}))

    async def hibp(_):
        return count
    monkeypatch.setattr(B, "_hibp_count", hibp)

    async def app(r, w):
        await r.read(65536)
        w.write(b"HTTP/1.1 201 Created\r\ncontent-length: 0\r\n\r\n")
        await w.drain()
        w.close()

    async def main():
        srv = await asyncio.start_server(app, "127.0.0.1", 0)
        monkeypatch.setattr(G, "UPSTREAM_URL", "http://127.0.0.1:%d" % srv.sockets[0].getsockname()[1])
        monkeypatch.setattr(G, "_upstream", None)
        msgs = [{"type": "http.request", "body": body, "more_body": False}]
        sent, refused = [], []

        async def receive():
            return msgs.pop(0)

        async def send(m):
            sent.append(m)

        async def reject(*a):
            refused.append(a)
        s = {"type": "http", "method": "POST", "path": "/signup", "raw_path": b"/signup", "query_string": b"",
             "scheme": "http", "client": ("10.74.0.1", 1), "state": {},
             "headers": [(b"host", b"127.0.0.1"), (b"content-type", ctype),
                         (b"content-length", str(len(body)).encode())]}
        try:
            await G.proxy(s, receive, send, reject, {})
        finally:
            srv.close()
        return sent, refused
    return asyncio.run(main())


def test_gateway_refuses_weak_password(monkeypatch):
    sent, refused = _proxy_register(monkeypatch, b"username=bob&password=password")
    assert refused and refused[0][0] == 422 and not sent      # never forwarded


def test_gateway_refuses_breached_password(monkeypatch):
    sent, refused = _proxy_register(monkeypatch, b"username=bob&password=correct-horse-battery-staple", count=99)
    assert refused and refused[0][0] == 422 and not sent


def test_gateway_forwards_strong_unbreached_password(monkeypatch):
    sent, refused = _proxy_register(monkeypatch, b"username=bob&password=correct-horse-battery-staple", count=0)
    assert sent and not refused       # reached the app
