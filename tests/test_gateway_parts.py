"""Gateway mode piece by piece: the headers your app receives, the proxying of requests and answers, and the
WebSocket relay's limits. Each is called directly against a small fake app, so every rule is checked on its own."""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_security import F  # noqa: E402

import pytest  # noqa: E402

from fortress import gateway as G  # noqa: E402


def scope(headers=(), client=("203.0.113.7", 5555), scheme="http", method="GET", path="/p", qs=b"", kind="http"):
    return {"type": kind, "method": method, "path": path, "raw_path": path.encode(), "query_string": qs,
            "scheme": scheme, "headers": [(b"host", b"127.0.0.1")] + list(headers), "client": client, "state": {}}


def fwd(s, ctx=None, drop=()):
    out = G.forward_headers(s, ctx or {}, drop)
    return out, {k.decode(): v.decode() for k, v in out}


# ---------------------------------------------------------------- headers for your app
def test_spoofable_and_own_headers_never_reach_your_app():
    s = scope([(b"x-forwarded-for", b"6.6.6.6"), (b"x-real-ip", b"6.6.6.6"), (b"x-fortress-verified", b"1"),
               (b"x-fortress-key", b"fk_x"), (b"connection", b"keep-alive, X-Secret-Hop"), (b"x-secret-hop", b"1"),
               (b"keep-alive", b"5"), (b"x-app", b"kept"), (b"x-drop-me", b"1")])
    out, h = fwd(s, drop={"x-drop-me"})
    assert h["x-forwarded-for"] == h["x-real-ip"] == "203.0.113.7"
    assert h["x-fortress-verified"] == "0" and "x-fortress-key" not in h
    assert "x-secret-hop" not in h and "connection" not in h and "keep-alive" not in h and "x-drop-me" not in h
    assert h["x-app"] == "kept" and h["x-forwarded-host"] == "127.0.0.1"
    assert "host" not in h                                           # the connection to your app sets its own
    assert sum(k == b"x-forwarded-for" for k, _ in out) == 1
    assert h["x-fortress-crawler"] == "none"


def test_ja4h_header_set_and_client_copy_stripped():
    # the gate computes and forwards the JA4H fingerprint; a client-sent x-fortress-ja4h is dropped first
    s = scope([(b"user-agent", b"Mozilla/5.0"), (b"accept", b"text/html"), (b"x-fortress-ja4h", b"spoofed")])
    _, h = fwd(s)
    assert "x-fortress-ja4h" in h and h["x-fortress-ja4h"] != "spoofed"
    assert h["x-fortress-ja4h"].count("_") == 3                      # ja4h_a_b_c_d


def test_underscore_header_aliases_are_dropped():
    # Backends that fold "_" to "-" (CGI/WSGI, PHP-FPM) would otherwise see the client's spoofed alias collide
    # with the real header the gate sets.
    s = scope([(b"x_fortress_verified", b"key:admin"), (b"x_forwarded_for", b"10.0.0.1"),
               (b"x_real_ip", b"10.0.0.1"), (b"weird_name", b"1")])
    _, h = fwd(s)
    assert h["x-fortress-verified"] == "0" and h["x-forwarded-for"] == "203.0.113.7"
    assert all("_" not in k for k in h), h


def test_gate_cookie_removed_other_cookies_kept():
    _, h = fwd(scope([(b"cookie", b"zt_clearance=secret; app=1")]))
    assert h["cookie"] == "app=1"
    _, h = fwd(scope([(b"cookie", b"__Host-zt_clearance=secret")]))
    assert "cookie" not in h                                         # nothing left: no empty header


@pytest.mark.parametrize("client,want", [(("::ffff:203.0.113.9", 1), "203.0.113.9"),
                                         (("2001:db8::5", 1), "2001:db8::5"), (None, None)])
def test_client_address_forwarded(client, want):
    _, h = fwd(scope(client=client))
    assert h.get("x-forwarded-for") == want and h.get("x-real-ip") == want


@pytest.mark.parametrize("scheme,want", [("http", "http"), ("https", "https"), ("ws", "http"), ("wss", "https")])
def test_forwarded_proto(scheme, want):
    assert fwd(scope(scheme=scheme))[1]["x-forwarded-proto"] == want


def test_what_the_gate_verified(monkeypatch):
    assert fwd(scope(), {"sid": "abc"})[1]["x-fortress-verified"] == "1"
    assert fwd(scope(), {"api_key": "billing"})[1]["x-fortress-verified"] == "key:billing"
    assert fwd(scope(), {"allowlisted": True})[1]["x-fortress-verified"] == "allowlist"
    assert fwd(scope(), {"crawler": "googlebot"})[1]["x-fortress-crawler"] == "googlebot"
    assert "x-fortress-auth" not in fwd(scope())[1]
    monkeypatch.setattr(G, "GATEWAY_SECRET", "s" * 32)
    assert fwd(scope())[1]["x-fortress-auth"] == "s" * 32


def test_cache_and_cookie_rewrites():
    assert G._private_cache("public, max-age=60, s-maxage=600") == "private, max-age=60"
    assert G._private_cache("") == "private"
    assert G._strip_own_cookie(" a=1 ;zt_clearance=x; ; b=2") == "a=1 ; b=2"


def test_foreign_websocket_origin(monkeypatch):
    h = {"host": "127.0.0.1"}
    assert not G.foreign_ws_origin(h, {})                            # no Origin: not a browser
    assert not G.foreign_ws_origin(dict(h, origin="http://127.0.0.1"), {})
    assert G.foreign_ws_origin(dict(h, origin="http://evil.example"), {})
    assert not G.foreign_ws_origin(dict(h, origin="http://evil.example"), {"open": True})
    assert G.foreign_ws_origin(dict(h, origin="http://[::1"), {})   # unparseable
    monkeypatch.setattr(G, "ALLOWED_HOSTS", set())
    h6 = {"host": "[2001:db8::1]:8080"}
    assert not G.foreign_ws_origin(dict(h6, origin="https://[2001:db8::1]"), {})
    assert G.foreign_ws_origin(dict(h6, origin="https://[2001:db8::2]"), {})


# ---------------------------------------------------------------- proxying
async def _read_request(r):
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = await r.read(65536)
        if not chunk:
            return None, b""
        head += chunk
    head, _, rest = head.partition(b"\r\n\r\n")
    return head, rest


def run_proxy(monkeypatch, s, body_msgs=(), answer=None, ctx=None, app=None):
    """Proxy one request to a fake app; returns (what the app received, what the visitor got, refusals)."""
    seen = {}
    answer = answer or (b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nset-cookie: zt_clearance=planted\r\n"
                        b"set-cookie: app=1\r\nserver: leaky/1.0\r\nx-powered-by: php\r\n"
                        b"cache-control: public, max-age=9\r\n\r\nok")

    async def default_app(r, w):
        head, rest = await _read_request(r)
        seen["head"] = head
        lines = head.split(b"\r\n")
        seen["line"] = lines[0]
        hdrs = dict(x.split(b": ", 1) for x in lines[1:])
        seen["headers"] = hdrs
        if b"content-length" in hdrs:
            while len(rest) < int(hdrs[b"content-length"]):
                rest += await r.read(65536)
        elif hdrs.get(b"transfer-encoding") == b"chunked":
            while not rest.endswith(b"0\r\n\r\n"):
                rest += await r.read(65536)
        seen["body"] = rest
        w.write(answer)
        await w.drain()
        w.close()

    async def main():
        srv = await asyncio.start_server(app or default_app, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        monkeypatch.setattr(G, "UPSTREAM_URL", "http://127.0.0.1:%d/base" % port)
        monkeypatch.setattr(G, "_upstream", None)
        msgs, sent, refused = list(body_msgs), [], []

        async def receive():
            return msgs.pop(0) if msgs else {"type": "http.disconnect"}

        async def send(m):
            sent.append(m)

        async def reject(*a):
            refused.append(a)
        try:
            await G.proxy(s, receive, send, reject, ctx or {})
        finally:
            srv.close()
        return seen, sent, refused
    return asyncio.run(main())


def test_request_and_answer_rewritten(monkeypatch):
    s = scope([(b"cookie", b"zt_clearance=x")], qs=b"a=1&b=2")
    seen, sent, refused = run_proxy(monkeypatch, s, ctx={"sid": "s1"})
    assert refused == [] and seen["line"] == b"GET /base/p?a=1&b=2 HTTP/1.1"
    assert b"cookie" not in seen["headers"] and seen["headers"][b"x-fortress-verified"] == b"1"
    start = sent[0]
    h = [(k.decode(), v.decode()) for k, v in start["headers"]]
    assert start["status"] == 200 and s["state"]["proxied"]
    assert ("set-cookie", "app=1") in h and not any("planted" in v for _, v in h)
    assert dict(h)["cache-control"] == "private, max-age=9"
    assert "server" not in dict(h) and "x-powered-by" not in dict(h)
    assert dict(h)["x-content-type-options"] == "nosniff" and dict(h)["x-frame-options"] == "SAMEORIGIN"
    assert "strict-transport-security" not in dict(h)
    assert b"".join(m.get("body", b"") for m in sent[1:]) == b"ok" and sent[-1]["more_body"] is False


def test_chunked_response_drops_backend_content_length(monkeypatch):
    # A backend that sends BOTH Content-Length and Transfer-Encoding (a response desync / smuggling shape, or
    # just a buggy app): Transfer-Encoding wins and is hop-by-hop (stripped), so the stale Content-Length must be
    # dropped too -- forwarding it would make the client wait for bytes that never come (a hang). RFC 9112.
    ans = b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n"
    _, sent, refused = run_proxy(monkeypatch, scope(), answer=ans, ctx={"sid": "s1"})
    h = dict((k.decode().lower(), v.decode()) for k, v in sent[0]["headers"])
    assert refused == [] and "content-length" not in h and "transfer-encoding" not in h
    assert b"".join(m.get("body", b"") for m in sent[1:]) == b""        # dechunked empty body, no hang


def test_no_query_no_question_mark_and_hsts_with_secure_cookies(monkeypatch):
    monkeypatch.setattr(G, "COOKIE_SECURE", True)
    seen, sent, _ = run_proxy(monkeypatch, scope(), answer=b"HTTP/1.1 204 No Content\r\nx-frame-options: DENY\r\n\r\n")
    assert seen["line"] == b"GET /base/p HTTP/1.1"
    h = dict((k.decode(), v.decode()) for k, v in sent[0]["headers"])
    assert h["strict-transport-security"].startswith("max-age=63072000") and h["x-frame-options"] == "DENY"
    assert h["cache-control"] == "private"


def test_head_answer_has_no_body(monkeypatch):
    _, sent, _ = run_proxy(monkeypatch, scope(method="HEAD"),
                           answer=b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n")
    assert [m for m in sent if m.get("body")] == [] and sent[-1] == {"type": "http.response.body", "body": b"",
                                                                       "more_body": False}


def test_bodies_streamed_with_their_framing(monkeypatch):
    msgs = [{"type": "http.request", "body": b"ab", "more_body": True},
            {"type": "http.request", "body": b"", "more_body": True},
            {"type": "http.request", "body": b"cd", "more_body": False}]
    seen, _, _ = run_proxy(monkeypatch, scope([(b"content-length", b"4")], method="POST"), msgs)
    assert seen["headers"][b"content-length"] == b"4" and seen["body"] == b"abcd"
    seen, _, _ = run_proxy(monkeypatch, scope([(b"transfer-encoding", b"chunked")], method="POST"), msgs)
    assert b"content-length" not in seen["headers"] and seen["body"] == b"2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n"
    seen, _, _ = run_proxy(monkeypatch, scope([(b"content-length", b"0")], method="POST"))
    assert b"content-length" not in seen["headers"] and b"transfer-encoding" not in seen["headers"]
    assert seen["body"] == b""


def test_visitor_leaving_mid_body_is_not_forwarded_as_complete(monkeypatch):
    msgs = [{"type": "http.request", "body": b"ab", "more_body": True}]          # then http.disconnect
    with pytest.raises((G.UpstreamBroke, G.UpstreamError)):
        run_proxy(monkeypatch, scope([(b"content-length", b"4")], method="POST"), msgs)


def test_app_down_or_slow(monkeypatch):
    async def closed(r, w):
        w.close()
    _, sent, refused = run_proxy(monkeypatch, scope(), app=closed)
    assert refused == [(502, "Upstream unavailable.")] and sent == []

    async def slow(r, w):
        await asyncio.sleep(5)
    monkeypatch.setattr(G, "GATEWAY_TIMEOUT", 0.2)
    _, sent, refused = run_proxy(monkeypatch, scope(), app=slow)
    assert refused == [(504, "Upstream timed out.")] and sent == []


# ---------------------------------------------------------------- WebSocket relay
def run_ws(monkeypatch, msgs, ctx=None, sid=None, deadline=None, upstream_down=False, handler=None, ip="203.0.113.8",
           qs=b""):
    """Relay a WebSocket to a fake echo app. msgs: what the visitor sends (None = wait a little)."""
    from websockets.asyncio.server import serve
    got = {"headers": None, "path": None, "msgs": []}

    async def echo(ws):
        got["headers"], got["path"] = dict(ws.request.headers), ws.request.path
        async for m in ws:
            got["msgs"].append(m)
            await ws.send(m)

    async def main():
        async with serve(handler or echo, "127.0.0.1", 0) as srv:
            port = srv.sockets[0].getsockname()[1] if not upstream_down else 1
            monkeypatch.setattr(G, "UPSTREAM_URL", "http://127.0.0.1:%d/base" % port)
            q, sent, closed = list(msgs), [], []

            async def receive():
                while q:
                    m = q.pop(0)
                    if m is None:
                        await asyncio.sleep(0.2)
                        continue
                    return m
                await asyncio.sleep(0.3)                 # let the app's answers arrive, then leave
                return {"type": "websocket.disconnect", "code": 1000}

            async def send(m):
                sent.append(m)

            async def deny(code):
                closed.append(code)
            s = scope(kind="websocket", scheme="ws", path="/chat", qs=qs)
            s["subprotocols"] = []
            await G.ws_relay(s, receive, send, ctx or {}, ip, sid, deadline or F.time.time() + 3600, deny)
            return got, sent, closed
    return asyncio.run(main())


def text(t):
    return {"type": "websocket.receive", "text": t}


def test_ws_messages_relayed_both_ways(monkeypatch):
    got, sent, closed = run_ws(monkeypatch, [text("hi"), {"type": "websocket.receive", "bytes": b"\x00\x01"},
                                             {"type": "websocket.receive"}], ctx={"sid": "x"}, qs=b"room=1")
    assert got["msgs"] == ["hi", b"\x00\x01"] and got["path"] == "/base/chat?room=1"
    assert got["headers"]["x-fortress-verified"] == "1"
    assert sent[0]["type"] == "websocket.accept"
    assert {"type": "websocket.send", "text": "hi"} in sent and {"type": "websocket.send", "bytes": b"\x00\x01"} in sent
    assert closed == [1000]


def test_ws_too_big_message(monkeypatch):
    monkeypatch.setattr(G, "WS_MAX_MESSAGE", 4)
    got, _, closed = run_ws(monkeypatch, [text("1234"), text("é234")])          # 5 bytes in UTF-8
    assert got["msgs"] == ["1234"] and closed == [1009]


def test_ws_flood(monkeypatch):
    monkeypatch.setattr(G, "WS_RATE_MAX", 3)
    struck = []

    async def strike(*a):
        struck.append(a)
    monkeypatch.setattr(G, "safe_strike", strike)
    got, _, closed = run_ws(monkeypatch, [text(str(i)) for i in range(5)], sid="abc")
    assert got["msgs"] == ["0", "1", "2"] and closed == [1008]
    assert struck == [("203.0.113.8", 1, "websocket-flood", "/chat", "s:abc")]


@pytest.mark.parametrize("banned", ["ip", "session"])
def test_ws_ban_ends_the_connection(monkeypatch, banned):
    ip = "203.0.113.%d" % (20 + (banned == "session"))
    key = ip if banned == "ip" else "s:sid1"
    monkeypatch.setitem(F.BAN_CACHE, key, F.time.time() + 30)        # banned while the connection is open
    got, _, closed = run_ws(monkeypatch, [text("a")], ip=ip, sid="sid1")
    assert got["msgs"] == [] and closed == [1008]
    monkeypatch.setitem(F.BAN_CACHE, key, F.time.time() - 1)         # expired
    got, _, closed = run_ws(monkeypatch, [text("a")], ip=ip, sid="sid1")
    assert got["msgs"] == ["a"] and closed == [1000]


@pytest.mark.parametrize("ban", ["session", "ip"])
def test_ws_ban_closes_a_silent_client_via_the_watchdog(monkeypatch, ban):
    # A client that never sends but keeps reading server pushes must still be cut off once it earns a ban:
    # client_to_app checks the ban only on an inbound frame, so the once-a-second watchdog has to enforce it.
    # A session is set so who != ip, which pins that the watchdog checks BOTH the session and the address (an
    # 'and' in that condition would miss a ban on only one of them).
    ip, sid = "203.0.113.77", "wd-sid"
    key = ("s:" + sid) if ban == "session" else ip
    monkeypatch.setitem(F.BAN_CACHE, key, F.time.time() + 30)
    got, _, closed = run_ws(monkeypatch, [None] * 12, ip=ip, sid=sid)   # silent ~2.4s; watchdog fires at ~1s
    assert got["msgs"] == [] and closed == [1008]


def test_ws_idle_and_session_end(monkeypatch):
    monkeypatch.setattr(G, "WS_IDLE_TIMEOUT", 0)
    _, _, closed = run_ws(monkeypatch, [None] * 10)
    assert closed == [1001]
    monkeypatch.setattr(G, "WS_IDLE_TIMEOUT", 3600)
    _, _, closed = run_ws(monkeypatch, [None] * 10, deadline=F.time.time() - 1)
    assert closed == [1000]


def test_ws_app_down(monkeypatch):
    _, sent, closed = run_ws(monkeypatch, [], upstream_down=True)
    assert closed == [1011] and sent == []


def test_ws_app_closes(monkeypatch):
    async def bye(ws):
        await ws.close()
    _, _, closed = run_ws(monkeypatch, [None] * 10, handler=bye)
    assert closed == [1000]
