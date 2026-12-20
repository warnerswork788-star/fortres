"""More exact edges, each one a planted bug (mutation testing) the other tests missed: sliding windows half way
through a period, exact status codes and Retry-After values, connection reuse in the gateway's pool, timers that
must be cancelled, and slot counts that must come back to where they were."""
import asyncio
import collections
import ipaddress
import os
import random
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_security import F, H, client, login, patch  # noqa: E402
from test_gate import gate, new_ip, new_net, session, setv, strikes  # noqa: E402
from test_entry import call  # noqa: E402
from test_connections import read_answer  # noqa: E402

from conftest import free_port  # noqa: E402

import pytest  # noqa: E402

from fortress import crawlers as CR  # noqa: E402
from fortress import feeds as FD  # noqa: E402
from fortress import gateway as G  # noqa: E402
from fortress import helpers as FH  # noqa: E402
from fortress import middleware as M  # noqa: E402
from fortress import networks as NW  # noqa: E402
from fortress import protocol as P  # noqa: E402
from fortress import routes as FR  # noqa: E402


# ---------------------------------------------------------------- sliding windows: half of the last period counts
def _half(clock, period):
    clock[0] = (int(clock[0]) // period) * period + period / 2
    return int(clock[0] // period)


def test_network_limit_half_window(clock, monkeypatch):
    patch(monkeypatch, "NET_RATE_MAX", 5)
    w = _half(clock, F.RATE_LIMIT_WINDOW)
    net = new_net()
    setv("rn:%s.0/24:%d" % (net, w - 1), 8)                         # counts as 4
    assert gate(net + ".1") is None                                   # 4 + 1 = the limit
    assert gate(net + ".2") == (429, "Too many requests.")


@pytest.mark.parametrize("what", ["rs", "sn"])
def test_verification_limits_half_window(clock, monkeypatch, what):
    m = _half(clock, 60)
    j = {"content-type": "application/json"}
    if what == "rs":
        ip, limit = new_ip(), F.AUTH_RATE_MAX
        setv("rs:%s:%d" % (ip, m - 1), 2 * (limit - 1))
        assert gate(ip, "/security/verify", "POST", j) is None
        assert gate(ip, "/security/verify", "POST", j)[0] == 429
    else:
        patch(monkeypatch, "NET_SESSION_MAX", 3)
        net = new_net()
        setv("sn:%s.0/24:%d" % (net, m - 1), 4)
        assert gate(net + ".1", "/security/verify", "POST", j) is None
        assert gate(net + ".2", "/security/verify", "POST", j) == (429, "Too many requests.")


def test_session_limits_half_window(clock):
    m = _half(clock, 60)
    ip = new_ip()
    h, _, who = session(ip)
    setv("rt:%s:%d" % (who[2:], m - 1), 2 * (F.SESSION_RATE_MAX - 1))
    assert gate(ip, "/", h=h) is None
    assert gate(ip, "/", h=h)[0] == 429
    ip2 = new_ip()
    h2, _, who2 = session(ip2)
    nav = dict(h2, **{"sec-fetch-mode": "navigate"})
    setv("nv:%s:%d" % (who2[2:], m - 1), 2 * (F.SESSION_NAV_MAX - 1))
    assert gate(ip2, "/p", upstream=True, h=nav) is None
    assert gate(ip2, "/p", upstream=True, h=nav)[0] == 429
    assert strikes(who2) == 1                                         # one strike, not more


def test_api_key_limit_half_window(clock, keyed):
    m = _half(clock, 60)
    setv("ak:%s:%d" % (keyed, m - 1), 4)                              # counts as 2; the limit is 3
    k = {"x-fortress-key": "fk_" + "g" * 43}
    assert gate(new_ip(), "/api/x", h=k, upstream=True) is None
    assert gate(new_ip(), "/api/x", h=k, upstream=True)[0] == 429


def test_ban_cache_ends_exactly(clock, keyed):
    ip = new_ip()
    F.BAN_CACHE[ip] = clock[0]                                        # expires now: no longer banned
    assert gate(ip, "/api/notes") == (401, "Clearance required.")
    h, _, who = session(ip)
    F.BAN_CACHE[who] = clock[0]
    assert gate(ip, "/", h=h) is None
    F.BAN_CACHE["k:" + keyed] = clock[0]
    assert gate(new_ip(), "/api/x", h={"x-fortress-key": "fk_" + "g" * 43}, upstream=True) is None
    bad = new_ip()
    F.BAN_CACHE[bad] = clock[0]
    assert gate(bad, "/api/x", h={"x-fortress-key": "nope"}, upstream=True) == (401, "Invalid API key.")


# ---------------------------------------------------------------- overload
@pytest.fixture
def load_counters():
    yield

    async def wipe():
        for prefix in ("gl:", "ov:"):
            for key, _ttl in await F.store.scan(prefix, 100000):
                await F.store.delete(key)
    asyncio.run(wipe())


def test_overload_edge_and_who_is_exempt(clock, load_counters):
    now = int(clock[0]) + random.randrange(1000, 10 ** 6) // 2 * 2       # unused by other tests; odd on purpose
    clock[0] = now + 0.5                                              # half of the last second counts
    setv("gl:%d" % (now - 1), 2 * (F.GLOBAL_RATE_MAX - 1), 30)
    xs = {"sec-fetch-site": "cross-site"}                             # forced requests are shed first
    assert gate(new_ip(), "/", h=xs) is None                          # exactly the limit
    assert gate(new_ip(), "/", h=xs) == (503, "Busy, retry shortly.", 5)
    assert gate(new_ip(), "/healthz") is None                         # health checks are never shed
    ip = new_ip()
    h, _, _ = session(ip)
    assert gate(ip, "/p", upstream=True, h=h) is None                 # verified visitors keep full service


# ---------------------------------------------------------------- search engines read, never write
def test_search_engine_only_reads_pages_in_gateway_mode(monkeypatch, clock):
    patch(monkeypatch, "verified_crawler", lambda addr, ua: asyncio.sleep(0, "googlebot"))
    bot = {"user-agent": "Googlebot/2.1", "sec-fetch-site": None}
    ctx = {}
    assert gate(new_ip(), "/p", h=bot, upstream=True, ctx=ctx) is None and ctx["crawler"] == "googlebot"
    assert gate(new_ip(), "/p", "POST", h=bot, upstream=True) == (401, "Clearance required.")
    assert gate(new_ip(), "/api/notes", h=bot) == (401, "Clearance required.")       # built-in app: no
    assert gate(new_ip(), "/p", h={"sec-fetch-site": None}, upstream=True) == (401, "Clearance required.")


# ---------------------------------------------------------------- exact addresses reach the lists
def test_plug_in_and_websocket_judge_the_exact_address(monkeypatch):
    seen = []

    async def match(addr):
        seen.append(addr)
    monkeypatch.setattr(M.ACL, "match", match)
    patch(monkeypatch, "FORWARD_AUTH", "caddy")
    call("/security/auth", headers=[(b"x-forwarded-uri", b"/p"), (b"x-forwarded-method", b"GET"),
                                    (b"x-forwarded-for", b"2001:db8:7::99")], client="127.0.0.1")
    assert seen[-1] == "2001:db8:7::99"
    patch(monkeypatch, "FORWARD_AUTH", "")
    patch(monkeypatch, "GATEWAY", True)

    async def receive():
        return {"type": "websocket.connect"}

    async def send(m):
        pass
    scope = {"type": "websocket", "path": "/chat", "raw_path": b"/chat", "query_string": b"", "headers":
             [(b"host", b"127.0.0.1")], "client": ("2001:db8:8::5", 1), "subprotocols": []}
    asyncio.run(F.app(scope, receive, send))
    assert seen[-1] == "2001:db8:8::5"


def test_websocket_open_paths_and_counts(monkeypatch):
    patch(monkeypatch, "GATEWAY", True)
    got = {}

    async def gate_(self, ip, path, method, h, dup, ctx):
        got.update(ctx)
    monkeypatch.setattr(M.Fortress, "gate", gate_)

    async def relay(*a):
        pass
    patch(monkeypatch, "ws_relay", relay)
    patch(monkeypatch, "_is_open", lambda path, raw: path.startswith("/hooks/"))
    monkeypatch.setitem(G._ws_open, "ip:10.9.9.9", 1)                 # another WebSocket from there is open

    async def receive():
        return {"type": "websocket.connect"}

    async def send(m):
        pass
    for path in ("/hooks/x", "/chat"):
        scope = {"type": "websocket", "path": path, "query_string": b"", "headers": [(b"host", b"127.0.0.1")],
                 "client": ("10.9.9.9", 1), "subprotocols": []}
        asyncio.run(F.app(scope, receive, send))
        assert got["open"] is (path == "/hooks/x") and got["raw"] == path.encode()
    assert G._ws_open["ip:10.9.9.9"] == 1                             # back to where it was, not removed


# ---------------------------------------------------------------- the front door
def test_scope_without_raw_path(monkeypatch):
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(m):
        sent.append(m)
    scope = {"type": "http", "method": "GET", "path": "/healthz", "query_string": b"",
             "headers": [(b"host", b"127.0.0.1"), (b"user-agent", b"pytest")], "client": (new_ip(), 1)}
    asyncio.run(F.app(scope, receive, send))
    assert sent[0]["status"] == 200


def test_check_page_served_for_a_challenge(monkeypatch):
    async def challenge(self, *a):
        return ("challenge",)
    monkeypatch.setattr(M.Fortress, "gate", challenge)
    status, h, body = call("/p")
    assert status == 401 and b"<!DOCTYPE html>" in body and "nonce-" in h["content-security-policy"]
    patch(monkeypatch, "FORWARD_AUTH", "nginx")
    nav = [(b"x-original-uri", b"/p"), (b"x-original-method", b"GET")]
    status, h, body = call("/security/auth", headers=nav, client="127.0.0.1")
    assert status == 401 and body == b"" and h["x-fortress-status"] == "401"
    patch(monkeypatch, "FORWARD_AUTH", "caddy")
    fwd = [(b"x-forwarded-uri", b"/p"), (b"x-forwarded-method", b"GET")]
    status, h, body = call("/security/auth", headers=fwd, client="127.0.0.1")
    assert status == 401 and b"<!DOCTYPE html>" in body


def test_websocket_question_answered_with_a_body(monkeypatch):
    patch(monkeypatch, "FORWARD_AUTH", "caddy")
    sent = []

    async def receive():
        return {"type": "websocket.connect"}

    async def send(m):
        sent.append(m)
    scope = {"type": "websocket", "path": "/security/auth", "raw_path": b"/security/auth", "query_string": b"",
             "headers": [(b"host", b"127.0.0.1"), (b"x-forwarded-uri", b"page"), (b"x-forwarded-method", b"GET")],
             "client": ("127.0.0.1", 1), "subprotocols": [], "extensions": {"websocket.http.response": {}}}
    asyncio.run(F.app(scope, receive, send))
    assert [m["type"] for m in sent] == ["websocket.http.response.start", "websocket.http.response.body"]
    assert b"Bad request" in sent[1]["body"]


# ---------------------------------------------------------------- the gateway's connection pool
def test_upstream_default_ports():
    assert G.Upstream("http://app").port == 80 and G.Upstream("https://app").port == 443
    assert G.Upstream("http://app:3000/base").prefix == b"/base"


def _pool_app(answers):
    """An app answering each request on a connection with the next answer in `answers` (then keep-alive)."""
    async def app(r, w):
        while True:
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = await r.read(65536)
                if not chunk:
                    return
                head += chunk
            if b"content-length: 2" in head.lower():
                while not head.endswith(b"ab"):
                    head += await r.read(65536)
            ans = answers.pop(0) if answers else b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"
            w.write(ans)
            await w.drain()
            if not ans.endswith(b"ok"):
                w.close()
                return
    return app


def _with_pool(app, test):
    async def main():
        count = [0]

        async def counted(r, w):
            count[0] += 1
            await app(r, w)
        srv = await asyncio.start_server(counted, "127.0.0.1", 0)
        pool = G.Upstream("http://127.0.0.1:%d" % srv.sockets[0].getsockname()[1])
        try:
            return await test(pool, count)
        finally:
            srv.close()
    return asyncio.run(main())


async def _get(pool, body=None):
    async def gen():
        yield body
    resp = await pool.request(b"POST" if body else b"GET", b"/x",
                              [(b"content-length", b"2")] if body else [], gen() if body else None)
    data = b"".join([c async for c in resp.aiter_raw()])
    await resp.aclose()
    return resp.status_code, data


def test_pool_reuses_only_fresh_connections(monkeypatch):
    t = [1000.0]
    monkeypatch.setattr(G.time, "monotonic", lambda: t[0])

    async def test(pool, count):
        await _get(pool)
        t[0] += pool.IDLE - 0.1
        await _get(pool)
        assert count[0] == 1                                          # young enough: reused
        t[0] += pool.IDLE
        await _get(pool)
        assert count[0] == 2                                          # too old: a new connection
        t[0] += 1.5
        await _get(pool, b"ab")
        assert count[0] == 3                                          # a body is only sent on a just-used one
        t[0] += 0.5
        await _get(pool, b"ab")
        assert count[0] == 3
        assert len(pool.idle) == 1 and pool.sem._value == pool.MAX
    _with_pool(_pool_app([]), test)


def test_old_idle_connections_are_closed(monkeypatch):
    t = [1000.0]
    monkeypatch.setattr(G.time, "monotonic", lambda: t[0])

    async def test(pool, count):
        await _get(pool)
        conn = pool.idle[0]
        t[0] += 60
        await _get(pool)
        assert conn[2].is_closing() and len(pool.idle) == 1
    _with_pool(_pool_app([]), test)


def test_partial_answer_is_never_retried():
    async def test(pool, count):
        await _get(pool)
        with pytest.raises(G.UpstreamError):
            await _get(pool)                                          # the app started answering, then died
        assert count[0] == 1 and pool.sem._value == pool.MAX
    _with_pool(_pool_app([b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok", b"HTTP/1.1 200 OK\r\ncontent-le"]),
               test)


def test_unfinished_exchange_is_not_reused():
    async def test(pool, count):
        resp = await pool.request(b"GET", b"/x", [], None)
        await resp.aclose()                                           # body never read
        assert pool.idle == [] and pool.sem._value == pool.MAX
    _with_pool(_pool_app([b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhe"]), test)


def test_proxy_releases_its_connection_and_works_without_raw_path(monkeypatch):
    async def main():
        srv = await asyncio.start_server(_pool_app([]), "127.0.0.1", 0)
        monkeypatch.setattr(G, "UPSTREAM_URL", "http://127.0.0.1:%d" % srv.sockets[0].getsockname()[1])
        monkeypatch.setattr(G, "_upstream", None)
        sent = []

        async def send(m):
            sent.append(m)

        async def reject(*a):
            sent.append(a)
        s = {"type": "http", "method": "GET", "path": "/x", "query_string": b"", "scheme": "http", "state": {},
             "headers": [(b"host", b"127.0.0.1")], "client": ("10.1.1.1", 1)}
        try:
            for _ in range(3):
                await G.proxy(dict(s, state={}), None, send, reject, {})
        finally:
            srv.close()
        return sent
    sent = asyncio.run(main())
    assert [m["status"] for m in sent if m.get("type") == "http.response.start"] == [200] * 3
    assert G._upstream.sem._value == G._upstream.MAX and len(G._upstream.idle) == 1


# ---------------------------------------------------------------- WebSocket relay: activity keeps it open
@pytest.mark.parametrize("side", ["visitor", "app"])
def test_websocket_activity_resets_the_idle_timer(monkeypatch, side):
    from test_gateway_parts import run_ws, text
    monkeypatch.setattr(G, "WS_IDLE_TIMEOUT", 1.5)

    async def chatty(ws):
        for _ in range(6):
            await ws.send("tick")
            await asyncio.sleep(0.5)

    async def quiet(ws):
        async for _ in ws:
            pass
    msgs = [x for _ in range(6) for x in (text("hi"), None, None)] if side == "visitor" else [None] * 15
    t = time.monotonic()
    _, _, closed = run_ws(monkeypatch, msgs, handler=quiet if side == "visitor" else chatty)
    assert time.monotonic() - t > 2.5 and closed[0] != 1001


def test_websocket_without_raw_path(monkeypatch):
    from websockets.asyncio.server import serve
    got = {}

    async def app(ws):
        got["path"] = ws.request.path

    async def main():
        async with serve(app, "127.0.0.1", 0) as srv:
            monkeypatch.setattr(G, "UPSTREAM_URL", "http://127.0.0.1:%d" % srv.sockets[0].getsockname()[1])
            s = {"type": "websocket", "path": "/chat", "query_string": b"", "scheme": "ws", "state": {},
                 "headers": [(b"host", b"127.0.0.1")], "client": ("10.1.1.1", 1), "subprotocols": []}

            async def receive():
                await asyncio.sleep(0.3)
                return {"type": "websocket.disconnect"}

            async def send(m):
                pass

            async def deny(code):
                pass
            await G.ws_relay(s, receive, send, {}, "10.1.1.1", None, time.time() + 60, deny)
    asyncio.run(main())
    assert got["path"] == "/chat"


# ---------------------------------------------------------------- the connection guard, piece by piece
class _Parent:
    """Stands in for uvicorn's protocol so the guard's own bookkeeping can be checked exactly."""
    lost, upgraded = 0, 0


def _guard(monkeypatch, ip="198.51.100.9"):
    monkeypatch.setattr(P._H11Protocol, "connection_lost", lambda self, exc: setattr(_Parent, "lost", 1))
    monkeypatch.setattr(P._H11Protocol, "handle_websocket_upgrade", lambda self, ev: setattr(_Parent, "upgraded", 1))
    monkeypatch.setattr(P.GuardedH11Protocol, "_per_ip", collections.Counter({ip: 2}))
    monkeypatch.setattr(P.GuardedH11Protocol, "_waiting", collections.OrderedDict())
    g = P.GuardedH11Protocol.__new__(P.GuardedH11Protocol)
    cancelled = []

    class Timer:
        def cancel(self):
            cancelled.append(1)
    g._guard, g._ip, g._counted, g._hdr = True, ip, True, Timer()
    g._waiting[g] = 1.0
    return g, cancelled


@pytest.mark.parametrize("how", ["lost", "upgrade"])
def test_guard_gives_back_its_slot_once(monkeypatch, how):
    g, cancelled = _guard(monkeypatch)
    for _ in range(2):                                                # a second call must not count twice
        g.connection_lost(None) if how == "lost" else g.handle_websocket_upgrade(None)
    assert g._per_ip["198.51.100.9"] == 1 and g not in g._waiting and cancelled and not g._counted
    g._per_ip["198.51.100.9"] = 1
    g._counted = True
    g.connection_lost(None) if how == "lost" else g.handle_websocket_upgrade(None)
    assert "198.51.100.9" not in g._per_ip                            # no empty entries left behind


def test_unguarded_upgrade_touches_nothing(monkeypatch):
    g, cancelled = _guard(monkeypatch)
    g._guard = False
    g.handle_websocket_upgrade(None)
    assert g._per_ip["198.51.100.9"] == 2 and cancelled == []


def test_keep_alive_timer_restarts_after_each_answer(monkeypatch):
    """The timer armed for the first request must not cut off the keep-alive wait that follows it."""
    import uvicorn
    import threading
    monkeypatch.setattr(P, "HEADER_TIMEOUT", 1)
    port = free_port()
    srv = uvicorn.Server(uvicorn.Config(F.app, host="127.0.0.1", port=port, http=P.GuardedH11Protocol,
                                       log_level="critical", lifespan="off", timeout_keep_alive=30))
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    while not srv.started:
        time.sleep(0.05)
    try:
        c = socket.create_connection(("127.0.0.1", port))
        c.settimeout(3)
        time.sleep(0.6)
        c.sendall(b"GET /healthz HTTP/1.1\r\nhost: 127.0.0.1\r\nuser-agent: pytest\r\n\r\n")
        assert read_answer(c).startswith(b"HTTP/1.1 200")
        t = time.monotonic()
        c.settimeout(0.7)
        with pytest.raises(socket.timeout):
            c.recv(1)                                                 # still open past the first timer's end
        c.settimeout(3)
        assert c.recv(1) == b"" and 0.8 < time.monotonic() - t < 2.0  # closed by the new one
    finally:
        srv.should_exit = True
        th.join(5)


# ---------------------------------------------------------------- odds and ends
def test_ban_cache_kept_when_purging_was_enough(monkeypatch):
    now = 1_000_000.0
    monkeypatch.setattr(FH.time, "time", lambda: now)
    cache = {"old": now - 1}
    cache.update({"y%d" % i: now + 5 for i in range(100_000)})
    monkeypatch.setattr(FH, "BAN_CACHE", cache)
    FH.cache_ban("z")                                                 # 100,001 -> purge -> 100,000 live: kept
    assert len(cache) == 100_001 and "old" not in cache


def test_single_address_owner_rows(monkeypatch, tmp_path):
    for name in ("starts", "ends", "asn"):
        monkeypatch.setattr(NW.Owners, name, {4: [], 6: []})
    p = tmp_path / "asn.tsv"
    p.write_text("45.80.0.7\t45.80.0.7\t64500\n")
    NW.Owners.load(str(p))
    assert NW.Owners.of("45.80.0.7") == 64500 and NW.Owners.of("45.80.0.8") is None


def test_hosting_check_failure_adds_no_work(monkeypatch):
    def broken(addr):
        raise RuntimeError("bug")
    monkeypatch.setattr(FR, "owner_verdict", broken)
    assert FR._hosting_bits({"client": ("45.1.1.1", 1), "headers": []}) == 0


def test_local_block_list_urls(monkeypatch):
    assert FD._urls("http://127.0.0.1:8080/x, http://localhost/y") == ["http://127.0.0.1:8080/x",
                                                                        "http://localhost/y"]
    with pytest.raises(SystemExit):
        FD._urls("http://lists.example/x")


def test_forward_dns_lookup():
    assert "127.0.0.1" in CR._resolve_fwd("localhost") or "::1" in CR._resolve_fwd("localhost")


def test_exact_refusal_codes(monkeypatch):
    patch(monkeypatch, "ALLOW_AUTOMATION", False)
    c = client()
    c.headers["user-agent"] = "HeadlessChrome"
    ch = c.get("/security/challenge").json()
    n = 0
    while not F.pow_ok(ch["challenge"], str(n), ch["difficulty"]):
        n += 1
    assert c.post("/security/verify", json={"challenge": ch["challenge"], "nonce": str(n)}).status_code == 403
    c = client()
    ch = c.get("/security/challenge").json()
    n = 0
    while not F.pow_ok(ch["challenge"], str(n), ch["difficulty"]):
        n += 1

    async def down(*a, **k):
        raise F.StoreDown("down")
    monkeypatch.setattr(F.store, "add", down)
    assert c.post("/security/verify", json={"challenge": ch["challenge"], "nonce": str(n)}).status_code == 503


def test_solved_sessions_are_counted(monkeypatch):
    from test_security import _clock
    t = _clock(monkeypatch, (int(time.time()) // 60 + 3) * 60 + 1.0)
    key = "gm:%d" % int(t[0] // 60)
    before = asyncio.run(F.store.incr(key, 120, 0))
    login(client())
    assert asyncio.run(F.store.incr(key, 120, 0)) == before + 1
    asyncio.run(F.store.delete(key))


def test_attack_pressure_raises_difficulty(monkeypatch):
    """Adaptive PoW: a burst of strikes this minute (an attack underway) makes new challenges harder, without
    anyone having to mint sessions."""
    from test_security import _clock
    t = _clock(monkeypatch, (int(time.time()) // 60 + 7) * 60 + 1.0)
    base = client().get("/security/challenge").json()["difficulty"]
    key = "gs:%d" % int(t[0] // 60)
    asyncio.run(F.store.incr(key, 120, F.ATTACK_SOFT * 4 + 1))     # ~2 doublings of pressure
    try:
        hard = client().get("/security/challenge").json()["difficulty"]
        assert hard > base and hard <= base + 3
    finally:
        asyncio.run(F.store.delete(key))


def test_logout_revocation_lasts_exactly_until_expiry(monkeypatch):
    c = client()
    csrf, _, _ = login(c)
    token = c.cookies.get(F.COOKIE_NAME)
    exp = int(token.split(".")[0])
    now = exp - 100
    monkeypatch.setattr(FR.time, "time", lambda: float(now))
    seen = {}
    real = F.store.set

    async def spy(key, ttl):
        seen[key[:4]] = ttl
        return await real(key, ttl)
    monkeypatch.setattr(F.store, "set", spy)
    assert c.post("/security/logout", json={}, headers=H(csrf)).status_code == 200
    assert seen["rev:"] == 101


@pytest.mark.parametrize("payload,detail", [
    ({"list": "neither", "cidr": "198.51.100.1"}, "list must be"),
    ({"cidr": "0.0.0.0/0"}, "Range too broad"),
    ({"cidr": "198.51.100.1", "ttl": -1}, "ttl must be"),
])
def test_admin_refusals_are_400(monkeypatch, payload, detail):
    patch(monkeypatch, "ADMIN_TOKEN", "a" * 32)
    c = client()
    c.headers["authorization"] = "Bearer " + "a" * 32
    action = "remove" if "list" in payload else "block"
    r = c.post(F.ADMIN_PATH + action, json=payload)
    assert r.status_code == 400 and detail in r.json()["detail"]


def test_admin_status_marks_permanent_entries(monkeypatch):
    from fortress import admin_api as AA
    patch(monkeypatch, "ADMIN_TOKEN", "a" * 32)
    c = client()
    c.headers["authorization"] = "Bearer " + "a" * 32
    net = "198.18.%d.0/24" % random.randrange(250)
    asyncio.run(F.store.set("acl:block:" + net, AA.ADMIN_FOREVER // 2 + 60))
    asyncio.run(F.store.set("acl:allow:" + net, AA.ADMIN_FOREVER // 2 - 60))
    st = c.get(F.ADMIN_PATH + "status").json()
    assert {b["cidr"]: b["seconds_left"] for b in st["blocked"]}[net] is None
    assert {b["cidr"]: b["seconds_left"] for b in st["allowed"]}[net] is not None
    for k in ("block", "allow"):
        asyncio.run(F.store.delete("acl:%s:%s" % (k, net)))
    assert ipaddress.ip_network(net)


def test_overload_sheds_neither_health_checks_nor_verified_visitors(clock, load_counters):
    now = int(clock[0]) + random.randrange(10 ** 6, 2 * 10 ** 6)
    clock[0] = now + 0.0
    setv("gl:%d" % (now - 1), int(F.OVERLOAD_CEILING * F.GLOBAL_RATE_MAX) + 50, 30)   # far past the ceiling
    xs = {"sec-fetch-site": "cross-site"}
    assert gate(new_ip(), "/", h=xs)[0] == 503 and gate(new_ip(), "/")[0] == 503
    assert gate(new_ip(), "/healthz", h=xs) is None                   # monitoring keeps working
    ip = new_ip()
    h, _, _ = session(ip)
    assert gate(ip, "/p", upstream=True, h=h) is None
    assert gate(ip, "/api/notes", h=h) is None


class _Conn:
    def __init__(self, log):
        self.transport = type("T", (), {"close": lambda s, me=self: log.append(me)})()


def _evictor(monkeypatch, limit, open_, waiting):
    log = []
    monkeypatch.setattr(P.GuardedH11Protocol, "_waiting", collections.OrderedDict())
    g = P.GuardedH11Protocol.__new__(P.GuardedH11Protocol)
    g.limit_concurrency = limit
    g.connections = set(range(open_))
    victims = [_Conn(log) for _ in range(waiting)]
    for v in victims:
        g._waiting[v] = 1.0
    return g, victims, log


@pytest.mark.parametrize("open_,closed", [(8, 0), (9, 1), (11, 3), (40, 16)])
def test_eviction_closes_just_the_excess(monkeypatch, open_, closed):
    g, victims, log = _evictor(monkeypatch, 10, open_, 20)          # pressure starts above 8 (80% of 10)
    g._evict_waiters()
    assert log == victims[:closed]                                    # oldest first, at most 16 at a time


def test_eviction_skips_the_new_connection_itself(monkeypatch):
    g, victims, log = _evictor(monkeypatch, 10, 10, 1)
    g._waiting.clear()
    g._waiting[g] = 1.0                                               # only the new connection is waiting
    g._evict_waiters()
    assert log == [] and list(g._waiting) == [g]
    g._waiting[victims[0]] = 1.0
    g._waiting.move_to_end(g, last=False)
    g._evict_waiters()
    assert log == [victims[0]]


def test_answer_cancels_the_old_header_timer(monkeypatch):
    monkeypatch.setattr(P._H11Protocol, "on_response_complete", lambda self: None)
    g, cancelled = _guard(monkeypatch)
    armed = []
    monkeypatch.setattr(P.GuardedH11Protocol, "_arm_header_timer", lambda self: armed.append(1))
    g.on_response_complete()
    assert cancelled == [1] and armed == [1]


def test_appeal_counter_down_is_503(monkeypatch):
    ip = "10.76.%d.%d" % (random.randrange(250), random.randrange(1, 250))
    asyncio.run(F.store.set("ban:" + ip, 600))
    c = client(ip=ip)
    ch = c.get("/security/challenge").json()
    n = 0
    while not F.pow_ok(ch["challenge"], str(n), ch["difficulty"]):
        n += 1

    async def down(*a, **k):
        raise F.StoreDown("down")
    monkeypatch.setattr(FR, "sliding_incr", down)
    assert c.post("/security/verify", json={"challenge": ch["challenge"], "nonce": str(n)}).status_code == 503
