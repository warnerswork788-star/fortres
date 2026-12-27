"""The last exact edges found by a full mutation run: overload shedding at its exact limits, the admin and plug-in
doors when switched off, encrypted connections to your app, HEAD answers, IPv6 rows in the admin status, the
search-engine name lookup, and the connection guard's bookkeeping."""
import asyncio
import collections
import os
import random
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_security import F, client, patch  # noqa: E402
from test_gate import gate, new_ip, new_net, setv  # noqa: E402
from test_entry import call  # noqa: E402
from test_gateway_parts import run_proxy, scope  # noqa: E402
from conftest import KEY, free_port  # noqa: E402

import pytest  # noqa: E402

from fortress import apikeys  # noqa: E402
from fortress import crawlers as CR  # noqa: E402
from fortress import gateway as G  # noqa: E402
from fortress import login as L  # noqa: E402
from fortress import middleware as M  # noqa: E402
from fortress import networks as NW  # noqa: E402
from fortress import protocol as P  # noqa: E402


# ---------------------------------------------------------------- overload: exact limits
@pytest.fixture
def overload(clock):
    """A second of its own, far from any other test's, at the middle of a rate window (now % 1 == 0, so the
    whole previous second counts). Load counters are wiped afterwards."""
    W = F.RATE_LIMIT_WINDOW
    now = (int(clock[0]) // W + random.randrange(10 ** 5, 10 ** 6)) * W + W // 2
    clock[0] = float(now)
    yield now

    async def wipe():
        for prefix in ("gl:", "ov:", "ok:"):
            for key, _ttl in await F.store.scan(prefix, 100000):
                await F.store.delete(key)
    asyncio.run(wipe())


def test_overload_share_exact_and_sliding(overload):
    W = F.RATE_LIMIT_WINDOW
    setv("gl:%d" % (overload - 1), 2 * F.GLOBAL_RATE_MAX, 30)          # overloaded, far below the hard ceiling
    ip = new_ip()
    setv("ov:%s:%d" % (ip, overload // W - 1), 2 * (F.OVERLOAD_IP_MAX - 1), 2 * W)   # half of it still counts
    assert gate(ip, "/", upstream=True) is None                       # its share, exactly
    assert gate(ip, "/", upstream=True) == (503, "Busy, retry shortly.", 5)


def test_recently_verified_address_keeps_service(overload):
    W = F.RATE_LIMIT_WINDOW
    setv("gl:%d" % (overload - 1), 2 * F.GLOBAL_RATE_MAX, 30)
    ip = new_ip()
    setv("ov:%s:%d" % (ip, overload // W), 10 * F.OVERLOAD_IP_MAX, 2 * W)   # share used up
    assert gate(ip, "/", upstream=True)[0] == 503
    asyncio.run(F.store.set("ok:" + ip, 60))                          # solved a check a moment ago
    assert gate(ip, "/", upstream=True) is None


def test_overload_ceiling_exact(overload):
    ceiling = int(F.OVERLOAD_CEILING * F.GLOBAL_RATE_MAX)
    setv("gl:%d" % (overload - 1), ceiling - 1, 30)                   # this request makes it exactly the ceiling
    assert gate(new_ip(), "/", upstream=True) is None
    assert gate(new_ip(), "/", upstream=True) == (503, "Busy, retry shortly.", 5)


def test_counters_not_asked_for_count_as_zero(clock, monkeypatch):
    patch(monkeypatch, "AUTH_RATE_MAX", 1)
    patch(monkeypatch, "NET_SESSION_MAX", 1)
    patch(monkeypatch, "SESSION_RATE_MAX", 1)
    assert gate(new_ip(), "/healthz") is None                         # no verification attempt, no session


# ---------------------------------------------------------------- doors that are switched off
def test_no_admin_token_means_no_admin_door(monkeypatch):
    patch(monkeypatch, "ADMIN_TOKEN", "")
    status, _, body = call(F.ADMIN_PATH + "status", headers=[(b"authorization", b"Bearer ")], client="127.0.0.1")
    assert b"blocked" not in body and status != 200


def test_no_plug_in_mode_means_no_auth_door(monkeypatch):
    patch(monkeypatch, "FORWARD_AUTH", "")
    status, h, _ = call("/security/auth", headers=[(b"x-forwarded-uri", b"/p"), (b"x-forwarded-method", b"GET")],
                        client="127.0.0.1")
    assert "x-fortress-verified" not in h and status != 200


def test_websocket_auth_question_only_in_plug_in_mode(monkeypatch):
    sent = []

    async def receive():
        return {"type": "websocket.connect"}

    async def send(m):
        sent.append(m)
    s = {"type": "websocket", "path": "/security/auth", "raw_path": b"/security/auth", "query_string": b"",
         "headers": [(b"host", b"127.0.0.1"), (b"x-forwarded-uri", b"/chat"), (b"x-forwarded-method", b"GET")],
         "client": ("127.0.0.1", 1), "subprotocols": [], "extensions": {"websocket.http.response": {}}}
    patch(monkeypatch, "FORWARD_AUTH", "")
    asyncio.run(F.app(dict(s), receive, send))
    assert sent == [{"type": "websocket.close", "code": 1008}]
    patch(monkeypatch, "FORWARD_AUTH", "caddy")
    sent.clear()
    asyncio.run(F.app(dict(s, path="/chat", raw_path=b"/chat"), receive, send))
    assert sent == [{"type": "websocket.close", "code": 1008}]        # only the auth path is a question


def test_query_checked_even_if_the_client_sends_its_own_copy():
    status, _, _ = call("/healthz", qs=b"q=1'%20OR%201=1--", headers=[(b"x-query", b"harmless")])
    assert status == 400


# ---------------------------------------------------------------- plug-in mode
def test_plug_in_api_key_with_path_rules(monkeypatch, keyed):
    monkeypatch.setattr(apikeys, "PATHS", ("/api/",))
    patch(monkeypatch, "FORWARD_AUTH", "caddy")
    fwd = [(b"x-forwarded-uri", b"/api/items"), (b"x-forwarded-method", b"GET"),
           (apikeys.HEADER.encode(), KEY.encode())]
    status, h, body = call("/security/auth", headers=fwd, client="127.0.0.1")
    assert status == 200 and body == b"", (status, body)


def test_plug_in_refusal_bodies(monkeypatch):
    patch(monkeypatch, "FORWARD_AUTH", "nginx")

    async def busy(self, *a):
        return 503, "Busy, retry shortly.", 5
    monkeypatch.setattr(M.Fortress, "gate", busy)
    status, h, body = call("/security/auth", headers=[(b"x-original-uri", b"/p"), (b"x-original-method", b"GET")],
                           client="127.0.0.1")
    assert status == 403 and body == b"" and h["x-fortress-status"] == "503" and h["retry-after"] == "5"


def test_plug_in_websocket_check_page(monkeypatch):
    patch(monkeypatch, "FORWARD_AUTH", "caddy")

    async def challenge(self, *a):
        return ("challenge",)
    monkeypatch.setattr(M.Fortress, "gate", challenge)
    sent = []

    async def receive():
        return {"type": "websocket.connect"}

    async def send(m):
        sent.append(m)
    s = {"type": "websocket", "path": "/security/auth", "raw_path": b"/security/auth", "query_string": b"",
         "headers": [(b"host", b"127.0.0.1"), (b"x-forwarded-uri", b"/chat"), (b"x-forwarded-method", b"GET")],
         "client": ("127.0.0.1", 1), "subprotocols": [], "extensions": {"websocket.http.response": {}}}
    asyncio.run(F.app(s, receive, send))
    body = sent[1]["body"].decode()
    nonce = body.split('nonce="')[1].split('"')[0]
    assert sent[0]["status"] == 401 and len(nonce) >= 16 and "__N__" not in body


# ---------------------------------------------------------------- gateway
def test_sign_in_form_forwarded_with_its_headers(monkeypatch):
    monkeypatch.setattr(L, "_PATHS", frozenset({"/login"}))
    body = b"username=alice"
    s = scope([(b"content-type", b"application/x-www-form-urlencoded"), (b"content-length", b"99")],
              method="POST", path="/login")
    seen, sent, refused = run_proxy(monkeypatch, s, body_msgs=[{"type": "http.request", "body": body}])
    assert refused == [] and seen["body"] == body
    assert seen["headers"][b"content-type"] == b"application/x-www-form-urlencoded"
    assert seen["headers"][b"content-length"] == str(len(body)).encode()


def test_https_app_reached_over_tls(monkeypatch):
    seen = []

    async def fake_open(host, port, ssl=None, server_hostname=None, limit=None):
        seen.append((host, port, ssl, server_hostname))
        raise OSError("not really")

    async def fake_pin(host, port=0):
        return "10.0.0.5"                       # connect-time pinning resolves the host to a validated IP
    monkeypatch.setattr(G.asyncio, "open_connection", fake_open)
    monkeypatch.setattr(G.egress, "pinned_ip", fake_pin)
    up = G.Upstream("https://app.internal")
    for _ in range(2):
        with pytest.raises(G.UpstreamError):
            asyncio.run(up._open())
    import ssl
    assert all(isinstance(s[2], ssl.SSLContext) for s in seen) and seen[0][2] is seen[1][2]
    # connect goes to the pinned IP, but TLS SNI / cert verification still use the real hostname
    assert seen[0][0] == "10.0.0.5" and seen[0][3] == "app.internal"
    assert seen[0][3] == "app.internal" and seen[0][1] == 443
    seen.clear()
    with pytest.raises(G.UpstreamError):
        asyncio.run(G.Upstream("http://app.internal")._open())
    assert seen[0][2] is None and seen[0][3] is None


def test_head_answer_with_length_reuses_the_connection(monkeypatch):
    """A HEAD answer says how long the body would be, but has none: the connection is free again at once."""
    heads, conns = [], []

    async def app(r, w):
        conns.append(1)
        while True:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = await r.read(65536)
                if not chunk:
                    return
                data += chunk
            heads.append(data.split(b" ", 1)[0])
            w.write(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n" + (b"" if data.startswith(b"HEAD") else b"hello"))
            await w.drain()

    async def main():
        srv = await asyncio.start_server(app, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        monkeypatch.setattr(G, "UPSTREAM_URL", "http://127.0.0.1:%d" % port)
        monkeypatch.setattr(G, "_upstream", None)
        out = []
        for method in ("HEAD", "GET"):
            sent = []

            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(m, sent=sent):
                sent.append(m)

            async def reject(*a, sent=sent):
                sent.append(("refused",) + a)
            await asyncio.wait_for(G.proxy(scope(method=method), receive, send, reject, {}), 5)
            out.append((sent[0].get("status") if isinstance(sent[0], dict) else sent[0],
                        b"".join(m.get("body", b"") for m in sent if isinstance(m, dict))))
        srv.close()
        return out
    assert asyncio.run(main()) == [(200, b""), (200, b"hello")]
    assert heads == [b"HEAD", b"GET"] and len(conns) == 1           # one connection for both


# ---------------------------------------------------------------- admin status, ASN database, crawler lookup
def test_admin_status_lists_ipv6_ranges(monkeypatch):
    patch(monkeypatch, "ADMIN_TOKEN", "a" * 32)
    c = client()
    c.headers["authorization"] = "Bearer " + "a" * 32
    net = "2001:db8:%x::/48" % random.randrange(1, 65535)
    assert c.post(F.ADMIN_PATH + "block", json={"cidr": net}).status_code == 200
    try:
        r = c.get(F.ADMIN_PATH + "status")
        assert r.status_code == 200 and net in [b["cidr"] for b in r.json()["blocked"]]
    finally:
        c.post(F.ADMIN_PATH + "remove", json={"list": "block", "cidr": net})


@pytest.mark.parametrize("payload", [b"[1, 2]", b"not json"])
def test_admin_bad_body_is_400(monkeypatch, payload):
    patch(monkeypatch, "ADMIN_TOKEN", "a" * 32)
    c = client()
    c.headers["authorization"] = "Bearer " + "a" * 32
    r = c.post(F.ADMIN_PATH + "block", content=payload, headers={"content-type": "application/json"})
    assert r.status_code == 400 and r.json()["detail"] == "JSON object expected."
    r = c.post(F.ADMIN_PATH + "block", json={"cidr": "not a range"})
    assert r.status_code == 400 and r.json()["detail"].startswith("cidr must be")


def test_unreadable_asn_database_says_so(tmp_path):
    with pytest.raises(SystemExit) as e:
        NW.Owners.load(str(tmp_path / "missing.tsv"))
    assert "Cannot read ASN_DB" in str(e.value)


def test_crawler_name_lookup_takes_the_host_name(monkeypatch):
    monkeypatch.setattr(CR.socket, "gethostbyaddr", lambda a: ("crawl-1.googlebot.com", ["alias"], [a]))
    assert CR._resolve_ptr("66.249.66.1") == "crawl-1.googlebot.com"


# ---------------------------------------------------------------- connection guard bookkeeping
class _Timer:
    def __init__(self, log):
        self.log = log

    def cancel(self):
        self.log.append("cancel")


def test_re_armed_connection_goes_to_the_back_of_the_queue(monkeypatch):
    monkeypatch.setattr(P.GuardedH11Protocol, "_waiting", collections.OrderedDict())

    class Loop:
        def call_later(self, *a):
            return _Timer([])
    a, b = (P.GuardedH11Protocol.__new__(P.GuardedH11Protocol) for _ in range(2))
    for g in (a, b):
        g.loop, g.cycle = Loop(), object()
        g._arm_header_timer()
    a._arm_header_timer()                                             # a finished a request and waits again
    assert list(P.GuardedH11Protocol._waiting) == [b, a]              # b has waited longest: evicted first


def test_request_in_progress_is_never_evicted(monkeypatch):
    monkeypatch.setattr(P.GuardedH11Protocol, "_waiting", collections.OrderedDict())
    monkeypatch.setattr(P._H11Protocol, "handle_events", lambda self: setattr(self, "cycle", object()))
    g = P.GuardedH11Protocol.__new__(P.GuardedH11Protocol)
    log = []
    g._hdr, g._cycle_at_arm, g.cycle = _Timer(log), None, None
    g._waiting[g] = 1.0
    g.handle_events()                                                 # a request head arrived: a new cycle
    assert g not in g._waiting and log == ["cancel"]


@pytest.fixture
def ws_server(monkeypatch):
    import uvicorn
    monkeypatch.setattr(P, "HEADER_TIMEOUT", 5)
    monkeypatch.setattr(P.GuardedH11Protocol, "_per_ip", collections.Counter())
    monkeypatch.setattr(P.GuardedH11Protocol, "_waiting", collections.OrderedDict())

    async def app(scope, receive, send):
        if scope["type"] == "websocket":
            await receive()
            await send({"type": "websocket.accept"})
            m = await receive()
            if m["type"] == "websocket.receive":
                await send({"type": "websocket.send", "text": "echo " + m["text"]})
                await receive()
            return
        if scope["type"] == "http":
            await receive()
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"2")]})
            await send({"type": "http.response.body", "body": b"ok"})
    port = free_port()
    cfg = uvicorn.Config(app, host="127.0.0.1", port=port, http=P.GuardedH11Protocol, ws="websockets-sansio",
                         log_level="critical", lifespan="off", limit_concurrency=50)
    srv = uvicorn.Server(cfg)
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield srv, port
    srv.should_exit = True
    t.join(5)


@pytest.mark.skipif(P._H11Protocol is None, reason="uvicorn not installed")
def test_websocket_through_the_guarded_server(ws_server):
    from websockets.sync.client import connect
    _, port = ws_server
    with connect("ws://127.0.0.1:%d/chat" % port, open_timeout=3, proxy=None) as ws:
        ws.send("hi")
        assert ws.recv(timeout=3) == "echo hi"


@pytest.mark.skipif(P._H11Protocol is None, reason="uvicorn not installed")
def test_closed_connections_leave_the_server(ws_server):
    srv, port = ws_server
    conns = []
    for i in range(3):
        c = socket.create_connection(("127.0.0.1", port), timeout=3, source_address=("127.0.0.%d" % (30 + i), 0))
        c.sendall(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n")
        assert c.recv(4096).startswith(b"HTTP/1.1 200")
        conns.append(c)
    time.sleep(0.2)
    assert len(srv.server_state.connections) == 3
    for c in conns:
        c.close()
    for _ in range(50):
        if not srv.server_state.connections:
            break
        time.sleep(0.05)
    assert len(srv.server_state.connections) == 0


def test_visitor_leaving_closes_the_connection_to_your_app(monkeypatch):
    from test_gateway_parts import run_ws, text
    ended = []

    async def app(ws):
        async def echo():
            async for m in ws:
                await ws.send(m)
        try:
            await asyncio.wait_for(echo(), 2)
            ended.append(ws.close_code)
        except asyncio.TimeoutError:
            ended.append("still open")
            await ws.close()
    got, sent, closed = run_ws(monkeypatch, [text("hi")], handler=app)
    assert closed == [1000] and ended == [1000]                       # your app saw a clean close, not a dropped line


# ---------------------------------------------------------------- sliding windows: exactly half, in two different minutes
@pytest.mark.parametrize("minute", [0, 1])
def test_network_sessions_weigh_last_minute_by_exactly_half(clock, monkeypatch, minute):
    clock[0] = (int(clock[0]) // 60 + minute) * 60 + 30                 # half way through a minute
    m = int(clock[0] // 60)
    patch(monkeypatch, "NET_SESSION_MAX", 61)
    net = new_net()
    setv("sn:%s.0/24:%d" % (net, m - 1), 120)                         # counts as exactly 60
    j = {"content-type": "application/json"}
    assert gate(net + ".1", "/security/verify", "POST", j) is None    # 60 + 1 = the limit
    assert gate(net + ".2", "/security/verify", "POST", j) == (429, "Too many requests.")


@pytest.mark.parametrize("minute", [0, 1])
def test_api_key_weighs_last_minute_by_exactly_half(clock, monkeypatch, keyed, minute):
    clock[0] = (int(clock[0]) // 60 + minute) * 60 + 30
    m = int(clock[0] // 60)
    monkeypatch.setattr(apikeys, "RATE_MAX", 61)
    setv("ak:%s:%d" % (keyed, m - 1), 120)                            # counts as exactly 60
    k = {apikeys.HEADER: KEY}
    assert gate(new_ip(), "/api/x", h=k, upstream=True) is None
    assert gate(new_ip(), "/api/x", h=k, upstream=True)[0] == 429
