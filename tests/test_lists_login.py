"""Edges of the allow/block lists, the downloaded block lists and sign-in protection: the exact sizes, counts and
timings where each rule starts to apply."""
import asyncio
import ipaddress
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_security import F  # noqa: E402

import pytest  # noqa: E402

from fortress import acl as A  # noqa: E402
from fortress import feeds as FD  # noqa: E402
from fortress import gateway as G  # noqa: E402
from fortress import login as L  # noqa: E402

N = ipaddress.ip_network


# ---------------------------------------------------------------- admin lists
@pytest.mark.parametrize("net,kind,broad", [("10.0.0.0/8", "allow", False), ("10.0.0.0/7", "allow", True),
                                            ("2001:db8::/32", "allow", False), ("2001:db8::/31", "allow", True),
                                            ("0.0.0.0/1", "block", False), ("0.0.0.0/0", "block", True),
                                            ("::/1", "block", False), ("::/0", "block", True)])
def test_too_broad(net, kind, broad):
    assert A._too_broad(N(net), kind) is broad


def test_admin_lists_reread_every_few_seconds(monkeypatch):
    t = [time.time()]
    monkeypatch.setattr(A.time, "time", lambda: t[0])
    monkeypatch.setattr(A.ACL, "loaded", t[0])
    monkeypatch.setattr(A.ACL, "nets", {"block": [], "allow": []})
    tag = random.randrange(1, 250)
    six = "2001:db8:%x::/48" % tag
    asyncio.run(F.store.set("acl:block:" + six, 600))
    asyncio.run(F.store.set("acl:block:198.51.%d.0/24" % tag, 600))
    try:
        t[0] += A.ACL_REFRESH                    # not yet due: the old (empty) lists are used
        assert asyncio.run(A.ACL.match("2001:db8:%x::1" % tag)) is None
        t[0] += 0.5
        assert asyncio.run(A.ACL.match("2001:db8:%x::1" % tag)) == "block"
        assert asyncio.run(A.ACL.match("198.51.%d.9" % tag)) == "block"
        assert N(six) in A.ACL.nets["block"]
    finally:
        asyncio.run(F.store.delete("acl:block:" + six))
        asyncio.run(F.store.delete("acl:block:198.51.%d.0/24" % tag))


def test_one_refresh_at_a_time(monkeypatch):
    calls = []

    async def refresh():
        calls.append(1)
    monkeypatch.setattr(A.ACL, "refresh", refresh)
    monkeypatch.setattr(A.ACL, "loaded", 0.0)
    monkeypatch.setattr(A.ACL, "loading", object())          # another request is already refreshing
    asyncio.run(A.ACL.match("192.0.2.1"))
    assert calls == []
    monkeypatch.setattr(A.ACL, "loading", None)
    asyncio.run(A.ACL.match("192.0.2.1"))
    assert calls == [1] and A.ACL.loading is None


def test_refresh_survives_a_cancelled_caller(monkeypatch):
    done = []

    async def refresh():
        await asyncio.sleep(0.05)                 # in progress when the caller is cancelled
        A.ACL.nets = {"block": [ipaddress.ip_network("203.0.113.0/24")], "allow": []}
        done.append(1)
    monkeypatch.setattr(A.ACL, "refresh", refresh)
    monkeypatch.setattr(A.ACL, "loaded", 0.0)
    monkeypatch.setattr(A.ACL, "loading", None)

    async def run():
        t = asyncio.ensure_future(A.ACL.match("198.51.100.1"))
        await asyncio.sleep(0.01)                 # let the refresh start
        t.cancel()
        try:
            await t
        except asyncio.CancelledError:
            pass
        await asyncio.sleep(0.1)                  # the shielded refresh should finish on its own
    asyncio.run(run())
    assert done == [1] and A.ACL.loading is None and A.ACL.loaded > 0     # it completed and reset itself


# ---------------------------------------------------------------- downloaded block lists
@pytest.mark.parametrize("net,unsafe", [("4.0.0.0/8", False), ("4.0.0.0/7", True), ("2a00::/16", False),
                                        ("2a00::/15", True), ("10.1.2.3/32", True), ("45.155.205.0/24", False)])
def test_block_list_entries_too_broad_or_private(net, unsafe):
    assert FD._unsafe(N(net)) is unsafe


def test_block_list_entries_near_your_machines(monkeypatch):
    monkeypatch.setattr(FD, "TRUSTED", [N("2a00:1::/64")])
    monkeypatch.setattr(FD, "ALLOW_IPS", [N("45.1.1.1/32")])
    assert FD._unsafe(N("2a00:1::/48")) and FD._unsafe(N("45.1.0.0/16")) and not FD._unsafe(N("45.2.0.0/16"))
    assert FD._unsafe(N("45.0.0.0/8"))                              # holds your allowlisted machine


def test_block_list_comment_split_only_once():
    assert {str(n) for n in FD.parse("45.1.1.1 ; note # 45.2.2.2\n45.3.3.3")} == {"45.1.1.1/32", "45.3.3.3/32"}


def test_matcher_overlaps_edges():
    m = FD.Matcher([N("45.1.0.0/16"), N("45.9.9.9/32")])
    assert m.overlaps(N("45.1.0.0/16")) and m.overlaps(N("45.1.2.0/24")) and m.overlaps(N("45.0.0.0/8"))
    assert not m.overlaps(N("45.2.0.0/16")) and m.overlaps(N("45.9.9.0/24")) and not m.overlaps(N("45.9.8.0/24"))
    assert m.overlaps(N("45.9.9.9/32"))


def test_blocked_addresses_and_groups(monkeypatch):
    monkeypatch.setattr(FD, "URLS", ["https://lists.example/x"])
    monkeypatch.setattr(FD.Feeds, "next_refresh", time.time() + 3600)
    monkeypatch.setattr(FD.Feeds, "matcher", FD.Matcher([N("2a0d:1:2::5/128"), N("45.7.7.7/32")]))
    assert FD.Feeds.blocked("45.7.7.7") and not FD.Feeds.blocked("45.7.7.8")
    assert FD.Feeds.blocked("2a0d:1:2::/64") and not FD.Feeds.blocked("2a0d:1:3::/64")
    assert not FD.Feeds.blocked("garbage")
    monkeypatch.setattr(FD, "URLS", [])
    assert not FD.Feeds.blocked("45.7.7.7")                        # no lists configured


def test_refresh_scheduled_when_due_and_only_once(monkeypatch):
    started = []

    async def refresh():
        started.append(1)
    monkeypatch.setattr(FD.Feeds, "refresh", refresh)
    monkeypatch.setattr(FD, "URLS", ["https://lists.example/x"])
    monkeypatch.setattr(FD.Feeds, "task", None)

    async def run():
        now = time.time()
        FD.Feeds.next_refresh = now + 60
        FD.Feeds.blocked("45.1.1.1")                                 # not due
        await asyncio.sleep(0)
        assert started == []
        FD.Feeds.next_refresh = now - 1
        FD.Feeds.blocked("45.1.1.1")
        assert FD.Feeds.next_refresh >= now + FD.REFRESH - 1
        FD.Feeds.next_refresh = now - 1
        FD.Feeds.blocked("45.1.1.1")                                 # one still running: not a second one
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert started == [1]
        FD.Feeds.next_refresh = now - 1
        FD.Feeds.blocked("45.1.1.1")                                 # the last one finished: a new one starts
        await asyncio.sleep(0)
        assert started == [1, 1]
    monkeypatch.setattr(FD.Feeds, "next_refresh", 0.0)
    asyncio.run(run())


def test_refresh_keeps_a_list_that_shrank_too_much(monkeypatch, tmp_path):
    url = "https://lists.example/drop"
    monkeypatch.setattr(FD, "URLS", [url])
    monkeypatch.setattr(FD, "CACHE", str(tmp_path / "bl.json"))
    old = ["45.1.%d.%d/32" % divmod(i, 250) for i in range(101)]
    monkeypatch.setattr(FD.Feeds, "lists", {url: old})
    served = {}

    async def fetch(cls, client, u):
        return [N("45.9.0.%d" % i) for i in range(served["n"])]
    monkeypatch.setattr(FD.Feeds, "fetch", classmethod(fetch))
    served["n"] = 25                                                # 101 // 4 = 25: just enough
    asyncio.run(FD.Feeds.refresh())
    assert len(FD.Feeds.lists[url]) == 25 and FD.Feeds.matcher.size == 25
    assert os.path.exists(FD.CACHE)
    FD.Feeds.lists = {url: old[:100]}                               # 100 entries or fewer: any non-empty copy is fine
    served["n"] = 1
    asyncio.run(FD.Feeds.refresh())
    assert len(FD.Feeds.lists[url]) == 1
    FD.Feeds.lists = {url: old}
    served["n"] = 24
    asyncio.run(FD.Feeds.refresh())
    assert FD.Feeds.lists[url] == old


def test_cache_from_a_list_no_longer_configured_is_ignored(monkeypatch, tmp_path):
    import json
    cache = tmp_path / "bl.json"
    cache.write_text(json.dumps({"https://a.example/x": ["45.1.1.1"], "https://gone.example/y": ["45.2.2.2"],
                                 "https://b.example/z": "not a list"}))
    monkeypatch.setattr(FD, "CACHE", str(cache))
    monkeypatch.setattr(FD, "URLS", ["https://a.example/x", "https://b.example/z"])
    FD.Feeds.load_cache()
    assert FD.Feeds.lists == {"https://a.example/x": ["45.1.1.1/32"]}
    cache.write_text("{broken")
    FD.Feeds.load_cache()
    assert FD.Feeds.lists == {} and FD.Feeds.matcher.size == 0


def test_list_download_size_cap(monkeypatch):
    monkeypatch.setattr(FD, "MAX_BYTES", 10)

    class R:
        status_code = 200

        async def aiter_bytes(self):
            yield b"45.1.1.1\n"
            yield b"45.2.2.2\n"

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

    class C:
        def stream(self, method, url):
            return R()
    with pytest.raises(ValueError):
        asyncio.run(FD.Feeds.fetch(C(), "u"))
    monkeypatch.setattr(FD, "MAX_BYTES", 18)
    assert len(asyncio.run(FD.Feeds.fetch(C(), "u"))) == 2


# ---------------------------------------------------------------- sign-in protection
def test_is_login(monkeypatch):
    monkeypatch.setattr(L, "_PATHS", frozenset())
    assert not L.is_login("/login", "POST") and not L.is_login("/x", "POST")
    monkeypatch.setattr(L, "_PATHS", frozenset({"/login"}))
    assert L.is_login("/LOGIN/", "POST") and L.is_login("/a/../login", "PUT")
    assert not L.is_login("/login", "GET") and not L.is_login("/login", "OPTIONS") and not L.is_login("/x", "POST")


def test_account_name_edges(monkeypatch):
    monkeypatch.setattr(L, "LOGIN_FIELDS", ("username",))
    form = "&".join("f%d=1" % i for i in range(99)) + "&username=Bob"
    assert L.account_name(form.encode(), "application/x-www-form-urlencoded") == "bob"          # 100 fields
    with pytest.raises(L.MalformedLogin):                                                       # 101: refused
        L.account_name((form + "&x=1").encode(), "application/x-www-form-urlencoded")
    long = "a" * 300
    assert L.account_name(('{"username": "%s"}' % long).encode(), "application/json") == "a" * 256


def _login_cfg(monkeypatch):
    monkeypatch.setattr(L, "LOGIN_FAIL_STATUS", {401})
    monkeypatch.setattr(L, "LOGIN_ACCOUNT_MAX", 3)
    monkeypatch.setattr(L, "LOGIN_VISITOR_MAX", 4)


def test_visitor_failure_limit_edge(monkeypatch):
    _login_cfg(monkeypatch)
    struck = []

    async def strike(*a):
        struck.append(a)
    monkeypatch.setattr(L, "safe_strike", strike)
    ip = "10.71.%d.%d" % (random.randrange(250), random.randrange(1, 250))

    async def run():
        for _ in range(4):
            await L.judge(None, ip, None, 401, "/login")
        assert struck == []                                       # exactly the limit
        await L.judge(None, ip, None, 401, "/login")
        assert struck == [(ip, F.STRIKE_LIMIT, "login-failures", "/login", None)]
    asyncio.run(run())


@pytest.mark.parametrize("status,remembered", [(200, True), (302, True), (399, True), (400, False), (199, False),
                                               (500, False)])
def test_successful_sign_in_remembers_the_place(monkeypatch, status, remembered):
    _login_cfg(monkeypatch)
    acct = "acct%d" % random.randrange(10 ** 9)

    async def run():
        for _ in range(3):
            await L.judge(acct, "10.72.0.1", None, 401, "/login")
        assert not await L.allowed(acct, "10.72.0.2", None)         # locked for new places
        await L.judge(acct, "10.72.0.2", "sess", status, "/login")
        return await L.allowed(acct, "10.72.0.2", None), await L.allowed(acct, "10.72.0.3", "sess")
    assert asyncio.run(run()) == (remembered, remembered)


def _proxy_login(monkeypatch, allowed=None, judge=None, body=b"username=a", ctype=b"application/x-www-form-urlencoded"):
    monkeypatch.setattr(L, "_PATHS", frozenset({"/login"}))
    if allowed:
        monkeypatch.setattr(L, "allowed", allowed)
    if judge:
        monkeypatch.setattr(L, "judge", judge)

    async def app(r, w):
        await r.read(65536)
        w.write(b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\n\r\n")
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
        s = {"type": "http", "method": "POST", "path": "/login", "raw_path": b"/login", "query_string": b"",
             "scheme": "http", "client": ("10.73.0.1", 1), "state": {},
             "headers": [(b"host", b"127.0.0.1"), (b"content-type", ctype),
                         (b"content-length", str(len(body)).encode())]}
        try:
            await G.proxy(s, receive, send, reject, {})
        finally:
            srv.close()
        return sent, refused
    return asyncio.run(main())


def test_sign_in_form_size_cap(monkeypatch):
    monkeypatch.setattr(G, "LOGIN_MAX_BODY", 20)
    assert _proxy_login(monkeypatch, body=b"username=" + b"a" * 11)[1] == []          # 20 bytes
    assert _proxy_login(monkeypatch, body=b"username=" + b"a" * 12)[1] == [(413, "Payload too large.")]


def test_ct_boundary_parsing():
    # Direct checks of the exact boundary string so the quote-stripping and parameter parsing are pinned
    # (end-to-end the lenient parser can still read a field with a wrong boundary, which hides these).
    assert L._ct_boundary("multipart/form-data; boundary=abc") == "abc"          # unquoted token
    assert L._ct_boundary('multipart/form-data; boundary="abc"') == "abc"        # quoted -> stripped exactly
    assert L._ct_boundary('multipart/form-data; x="boundary=fake"; boundary=real') == "real"  # decoy param ignored
    assert L._ct_boundary('multipart/form-data; boundary=""') == ""              # 2-char quoted value -> empty
    assert L._ct_boundary("multipart/form-data") == ""                           # no boundary parameter
    assert L._ct_boundary("multipart/form-data; boundary=") == ""                # present but empty


def test_note_malformed_strikes_one_past_the_visitor_limit(monkeypatch):
    # A visitor sending malformed sign-ins is struck once its count passes LOGIN_VISITOR_MAX -- not at the limit
    # (pins the strict '>') and not never (pins that safe_strike is actually called).
    monkeypatch.setattr(L, "LOGIN_VISITOR_MAX", 3)
    struck = []

    async def spy(ip, weight, reason, path, who):
        struck.append(reason)
    monkeypatch.setattr(L, "safe_strike", spy)
    ip = "10.%d.0.9" % random.randrange(1, 250)

    async def run():
        for _ in range(3):                       # up to the limit: count 1,2,3 -> none exceeds 3
            await L.note_malformed(ip, None, "/login")
        assert struck == []
        await L.note_malformed(ip, None, "/login")   # count 4 > 3 -> struck
        assert struck == ["login-malformed"]
    asyncio.run(run())


def test_malformed_sign_in_is_refused_and_counted(monkeypatch):
    # A sign-in the gate can't pin to one account (here: parameter pollution, two usernames) must be refused with
    # 400 and recorded as a failed attempt (note_malformed), not forwarded uncounted -- otherwise a probe could
    # slip past the per-account lock for free.
    counted = []

    async def spy(ip, sid, path):
        counted.append((ip, path))
    monkeypatch.setattr(L, "note_malformed", spy)
    sent, refused = _proxy_login(monkeypatch, body=b"username=a&username=b")
    assert refused == [(400, "Bad request.")]        # refused with exactly 400, and never forwarded
    assert sent == [] and len(counted) == 1          # the malformed attempt was counted, not silently dropped


def test_sign_in_during_a_store_outage(monkeypatch):
    async def down(*a):
        raise F.StoreDown("down")
    monkeypatch.setattr(G, "FAIL_OPEN", False)
    assert _proxy_login(monkeypatch, allowed=down)[1] == [(503, "Service unavailable.")]
    monkeypatch.setattr(G, "FAIL_OPEN", True)
    sent, refused = _proxy_login(monkeypatch, allowed=down, judge=down)
    assert refused == [] and sent[0]["status"] == 401                # forwarded; the result just isn't recorded


def test_locked_account_refused_before_your_app(monkeypatch):
    async def no(*a):
        return False
    sent, refused = _proxy_login(monkeypatch, allowed=no)
    assert sent == [] and refused[0][0] == 429 and refused[0][2] == L.LOGIN_WINDOW
