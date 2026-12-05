"""Fortress's front door, called the way a server calls it (ASGI): size limits on the request head, the metrics and
admin doors, plug-in (forward-auth) mode for nginx/Traefik/Caddy/Envoy, the request body limits and the WebSocket
gate. Every refusal is checked at its exact edge, and what must still get through is checked too."""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_security import F, patch  # noqa: E402

import pytest  # noqa: E402

from fortress import middleware as M  # noqa: E402
from fortress import gateway as G  # noqa: E402

_n = [0]


def new_ip():
    _n[0] += 1
    return "10.%d.%d.%d" % (200 + os.getpid() % 50, _n[0] // 250, _n[0] % 250 + 1)


def call(path="/", method="GET", headers=(), raw_path=None, qs=b"", body=None, client=None, kind="http",
         receive=None, asgi=None):
    """One request through the whole middleware; returns (status, headers dict, body bytes)."""
    sent = []
    msgs = list(body) if isinstance(body, list) else [{"type": "http.request", "body": body or b"",
                                                         "more_body": False}]

    async def rcv():
        if msgs:
            return msgs.pop(0)
        await asyncio.sleep(3600)

    async def send(m):
        sent.append(m)
    scope = {"type": kind, "asgi": {"version": "3.0"}, "http_version": "1.1", "scheme": "http", "method": method,
             "path": path, "raw_path": path.encode() if raw_path is None else raw_path, "query_string": qs,
             "root_path": "", "headers": [(b"host", b"127.0.0.1"), (b"user-agent", b"pytest")]
             + ([] if any(k == b"sec-fetch-site" for k, _ in headers) else [(b"sec-fetch-site", b"same-origin")])
             + list(headers),
             "client": (client or new_ip(), 1234), "server": ("127.0.0.1", 80)}
    asyncio.run((asgi or F.app)(scope, receive or rcv, send))
    start = next((m for m in sent if m["type"] == "http.response.start"), None)
    if start is None:
        return None, {}, b""
    hdrs = {k.decode().lower(): v.decode() for k, v in start["headers"]}
    return start["status"], hdrs, b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")


# ---------------------------------------------------------------- request head limits
def test_url_length_edge():
    room = F.MAX_URL_BYTES - len("/x?")
    assert call("/x", raw_path=b"/x", qs=b"a" * (F.MAX_URL_BYTES - 2))[0] != 414
    assert call("/x", raw_path=b"/x", qs=b"a" * (F.MAX_URL_BYTES - 1))[0] == 414
    assert room > 0


def test_header_size_edge():
    base = sum(len(k) + len(v) + 4 for k, v in [(b"host", b"127.0.0.1"), (b"user-agent", b"pytest"),
                                                 (b"sec-fetch-site", b"same-origin")])
    pad = F.MAX_HEADER_BYTES - base - len(b"x-pad") - 4
    assert call(headers=[(b"x-pad", b"a" * pad)])[0] != 431
    assert call(headers=[(b"x-pad", b"a" * (pad + 1))])[0] == 431


def test_only_origin_form_targets():
    assert call("*", raw_path=b"*")[0] == 400
    assert call("http://evil.example/", raw_path=b"http://evil.example/")[0] == 400


def test_security_headers_and_retry_after():
    status, h, _ = call("/")
    assert status == 200 and h["x-frame-options"] == "DENY" and "nonce-" in h["content-security-policy"]
    ip = new_ip()
    asyncio.run(F.store.incr("tp:" + ip, 60, 1))
    status, h, _ = call("/", headers=[(b"sec-fetch-site", b"cross-site")], client=ip)
    assert status == 429 and h["retry-after"] == str(F.SOFT_TTL)


def test_metrics_door(monkeypatch):
    patch(monkeypatch, "METRICS_TOKEN", "m" * 32)
    ok = [(b"authorization", b"Bearer " + b"m" * 32)]
    status, h, body = call(F.METRICS_PATH, headers=ok)
    assert status == 200 and b"fortress_" in body and h["cache-control"] == "no-store"
    assert call(F.METRICS_PATH, headers=[(b"authorization", b"Bearer " + b"x" * 32)])[0] in (401, 404)
    assert b"fortress_" not in call(F.METRICS_PATH, "HEAD", headers=ok)[2]   # only GET serves the numbers


def test_admin_door_needs_the_network_too(monkeypatch):
    import ipaddress
    patch(monkeypatch, "ADMIN_TOKEN", "a" * 32)
    ok = [(b"authorization", b"Bearer " + b"a" * 32)]
    patch(monkeypatch, "ADMIN_NETWORKS", [ipaddress.ip_network("192.0.2.0/24")])
    assert call(F.ADMIN_PATH + "status", headers=ok)[0] == 403
    patch(monkeypatch, "ADMIN_NETWORKS", [ipaddress.ip_network("10.0.0.0/8")])
    assert call(F.ADMIN_PATH + "status", headers=ok)[0] == 200


def test_body_limits_while_reading(monkeypatch):
    j = [(b"content-type", b"application/json")]

    async def reader(scope, receive, send):
        while (await receive()).get("more_body"):
            pass
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    def chunks(n):                     # no Content-Length: the limit is enforced while the body arrives
        return [{"type": "http.request", "body": b"x" * (n - 1), "more_body": True},
                {"type": "http.request", "body": b"", "more_body": True},
                {"type": "http.request", "body": b"x", "more_body": False}]
    assert call("/", "POST", j, body=chunks(F.MAX_BODY), asgi=M.Fortress(reader))[0] == 204
    assert call("/", "POST", j, body=chunks(F.MAX_BODY + 1), asgi=M.Fortress(reader))[0] == 413
    monkeypatch.setattr(M, "BODY_TIMEOUT", 0.2)

    async def stalled():
        await asyncio.sleep(5)
    seen = []

    async def app(scope, receive, send):
        seen.append(1)
        await receive()
    assert call("/", "POST", j, receive=lambda: stalled(), asgi=M.Fortress(app))[0] == 408
    assert seen == [1]


def test_app_crash_is_a_500_without_details(monkeypatch):
    async def app(scope, receive, send):
        raise RuntimeError("secret detail")
    status, _, body = call("/", asgi=M.Fortress(app))
    assert status == 500 and b"secret" not in body


def test_app_sees_only_what_the_gate_set(monkeypatch):
    got = {}

    async def app(scope, receive, send):
        got.update(scope["state"])
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})
    assert call("/", asgi=M.Fortress(app))[0] == 204
    assert got["sid"] is None and got["appeal"] is False


# ---------------------------------------------------------------- plug-in (forward-auth) mode
def ask(kind, uri="/page", method="GET", extra=(), client="127.0.0.1", path="/security/auth", raw=None):
    if kind == "nginx":
        h = [(b"x-original-uri", uri.encode()), (b"x-original-method", method.encode())]
    elif kind == "envoy":
        h, path, raw = [], "/security/auth" + uri.split("?")[0], (raw or ("/security/auth" + uri.split("?")[0]).encode())
    else:
        h = [(b"x-forwarded-uri", uri.encode()), (b"x-forwarded-method", method.encode()),
             (b"x-forwarded-host", b"127.0.0.1")]
    qs = uri.split("?", 1)[1].encode() if kind == "envoy" and "?" in uri else b""
    return call(path, method if kind == "envoy" else "GET", h + [(b"x-forwarded-for", new_ip().encode())]
                + list(extra), raw_path=raw, client=client, qs=qs)


@pytest.fixture(params=["nginx", "caddy", "envoy"])
def fa(request, monkeypatch):
    patch(monkeypatch, "FORWARD_AUTH", request.param)
    return request.param


def test_forward_auth_only_answers_your_proxy(fa):
    assert ask(fa, client="10.66.0.1")[0] == 403


def test_forward_auth_verdicts(fa, monkeypatch):
    status, h, body = ask(fa)
    assert status == 401 and h["x-fortress-status"] if fa == "nginx" else status == 401
    assert (body == b"") == (fa == "nginx")                               # nginx shows its own check page
    assert ask(fa, "/.env")[0] == (403 if fa == "nginx" else 404)
    assert ask(fa, "/.env")[1]["x-fortress-status"] in ("403", "404")
    assert ask(fa, "/security/challenge")[0] == (403 if fa == "nginx" else 400)   # never "your app"

    async def ok(self, ip, path, method, h, dup, ctx):
        ctx["sid"] = "0123456789abcdef"
    monkeypatch.setattr(M.Fortress, "gate", ok)
    status, h, _ = ask(fa)
    assert status == 200 and h["x-fortress-verified"] == "1" and h["x-fortress-crawler"] == "none"
    assert "x-fortress-auth" not in h and "x-fortress-status" not in h
    patch(monkeypatch, "GATEWAY_SECRET", "g" * 32)
    assert ask(fa)[1]["x-fortress-auth"] == "g" * 32

    async def slow(self, ip, path, method, h, dup, ctx):
        return 429, "Too many requests.", 60
    monkeypatch.setattr(M.Fortress, "gate", slow)
    status, h, _ = ask(fa)
    assert status == (403 if fa == "nginx" else 429) and h["retry-after"] == "60" and h["x-fortress-status"] == "429"

    async def broken(self, *a):
        raise RuntimeError("bug")
    monkeypatch.setattr(M.Fortress, "gate", broken)
    assert ask(fa)[1]["x-fortress-status"] == "400"

    async def down(self, *a):
        raise F.StoreDown("down")
    monkeypatch.setattr(M.Fortress, "gate", down)
    assert ask(fa)[1]["x-fortress-status"] == "503"


@pytest.mark.parametrize("uri,method", [("page", "GET"), ("/a b", "GET"), ("/a\x01", "GET"), ("/p", "get"),
                                        ("/p", ""), ("/p", "A" * 17), ("/" + "a" * F.MAX_URL_BYTES, "GET")])
def test_forward_auth_bad_descriptions(fa, uri, method):
    if fa == "envoy" and (method != "GET" or not uri.startswith("/") or " " in uri):
        pytest.skip("Envoy describes the request by its own request line")
    if fa == "envoy" and len(uri) > F.MAX_URL_BYTES:
        assert ask(fa, uri, method)[0] == 414                             # refused before it is even judged
        return
    assert ask(fa, uri, method)[1].get("x-fortress-status") == "400"


def test_forward_auth_longest_allowed_description(fa):
    assert ask(fa, "/" + "a" * (F.MAX_URL_BYTES - 1))[1].get("x-fortress-status") != "400"
    if fa != "envoy":
        assert ask(fa, "/p", "A" * 16)[1].get("x-fortress-status") != "400"


@pytest.mark.parametrize("extra", [[(b"x-original-uri", b"/hooks/x")], [(b"x-forwarded-uri", b"/hooks/x")],
                                   [(b"x-forwarded-host", b"a"), (b"x-forwarded-host", b"b")]])
def test_forward_auth_conflicting_descriptions(fa, extra):
    if fa == "caddy" and extra[0][0] == b"x-forwarded-uri":
        extra = extra + extra                                             # a second copy of its own header
    assert ask(fa, extra=extra)[1].get("x-fortress-status") == "400"


def test_nginx_full_url(monkeypatch):
    patch(monkeypatch, "FORWARD_AUTH", "nginx")
    seen = {}

    async def gate(self, ip, path, method, h, dup, ctx):
        seen.update(path=path, host=h.get("host"), q=h.get("x-query"))
    monkeypatch.setattr(M.Fortress, "gate", gate)
    url = [(b"x-original-url", b"https://shop.example/a%20b?x=1")]
    assert call("/security/auth", headers=url + [(b"x-forwarded-for", b"10.1.1.1")], client="127.0.0.1")[0] == 200
    assert seen == {"path": "/a b", "host": "shop.example", "q": "x=1"}
    both = url + [(b"x-original-uri", b"/a%20b?x=1")]
    assert call("/security/auth", headers=both, client="127.0.0.1")[0] == 200
    other = url + [(b"x-original-uri", b"/admin")]
    assert call("/security/auth", headers=other, client="127.0.0.1")[0] == 403


def test_envoy_needs_its_prefix(monkeypatch):
    patch(monkeypatch, "FORWARD_AUTH", "envoy")
    assert "x-fortress-status" not in call("/security/authx", client="127.0.0.1")[1]   # not a question
    assert call("/security/auth", raw_path=b"/security/auth", client="127.0.0.1")[1].get("x-fortress-status") == "400"


def test_forward_auth_mode_serves_nothing_else(monkeypatch):
    patch(monkeypatch, "FORWARD_AUTH", "caddy")
    assert call("/anything")[0] == 404
    assert call("/security/challenge")[0] == 200


def test_forward_auth_websocket_origin(monkeypatch):
    patch(monkeypatch, "FORWARD_AUTH", "caddy")

    async def ok(self, ip, path, method, h, dup, ctx):
        ctx["sid"] = "0123456789abcdef"
    monkeypatch.setattr(M.Fortress, "gate", ok)
    for ws in ([(b"upgrade", b"WebSocket")], [(b"sec-websocket-key", b"x")]):
        assert ask("caddy", extra=ws + [(b"origin", b"https://evil.example")])[0] == 403
        assert ask("caddy", extra=ws + [(b"origin", b"http://127.0.0.1")])[0] == 200
    assert ask("caddy", extra=[(b"origin", b"https://evil.example")])[0] == 200        # not a WebSocket


# ---------------------------------------------------------------- the WebSocket gate (gateway mode)
def ws(path="/chat", headers=(), client=None, first="websocket.connect"):
    sent = []

    async def receive():
        return {"type": first}

    async def send(m):
        sent.append(m)
    scope = {"type": "websocket", "asgi": {"version": "3.0"}, "http_version": "1.1", "scheme": "ws", "path": path,
             "raw_path": path.encode(), "query_string": b"q=1", "root_path": "",
             "headers": [(b"host", b"127.0.0.1"), (b"user-agent", b"pytest")] + list(headers),
             "client": (client or new_ip(), 1), "server": ("127.0.0.1", 80), "subprotocols": [], "state": {}}
    asyncio.run(F.app(scope, receive, send))
    return sent


@pytest.fixture
def gw(monkeypatch):
    patch(monkeypatch, "GATEWAY", True)
    relayed = []

    async def relay(scope, receive, send, ctx, ip, sid, deadline, deny):
        relayed.append({"ctx": dict(ctx), "ip": ip, "sid": sid, "deadline": deadline,
                        "open": dict(G._ws_open)})
    patch(monkeypatch, "ws_relay", relay)
    seen = {}

    async def gate(self, ip, path, method, h, dup, ctx):
        seen.update(path=path, method=method, q=h.get("x-query"), raw=ctx.get("raw"))
        if path == "/no":
            return 401, "Clearance required."
        if path == "/bot":
            ctx["crawler"] = "googlebot"
            return None
        if "cookie" in h:
            ctx["sid"] = "0123456789abcdef"
    monkeypatch.setattr(M.Fortress, "gate", gate)
    return relayed, seen


def test_ws_gate(gw):
    relayed, seen = gw
    assert ws("/no") == [{"type": "websocket.close", "code": 1008}] and relayed == []
    assert ws("/bot") == [{"type": "websocket.close", "code": 1008}] and relayed == []     # search engines: pages only
    assert ws("/security/x") == [{"type": "websocket.close", "code": 1008}]
    assert ws(first="websocket.disconnect") == []
    assert ws(headers=[(b"origin", b"https://evil.example")]) == [{"type": "websocket.close", "code": 1008}]
    assert ws() == [] and relayed[-1]["sid"] is None
    assert seen == {"path": "/chat", "method": "GET", "q": "q=1", "raw": b"/chat"}
    assert relayed[-1]["deadline"] > F.time.time() + F.SESSION_TTL - 5


def test_ws_session_deadline_and_counts(gw, monkeypatch):
    relayed, _ = gw
    ip = new_ip()
    cookie = [(b"cookie", ("%s=1900000000.x.y" % F.COOKIE_NAME).encode())]
    assert ws(headers=cookie, client=ip) == []
    r = relayed[-1]
    assert r["sid"] == "0123456789abcdef" and r["deadline"] == 1900000000
    assert r["open"]["ip:" + ip] == 1 and r["open"]["s:0123456789abcdef"] == 1
    assert "ip:" + ip not in G._ws_open and "s:0123456789abcdef" not in G._ws_open     # released afterwards
    monkeypatch.setitem(G._ws_open, "s:0123456789abcdef", M.WS_PER_SESSION)
    assert ws(headers=cookie) == [{"type": "websocket.close", "code": 1013}]
    monkeypatch.setitem(G._ws_open, "s:0123456789abcdef", M.WS_PER_SESSION - 1)
    assert ws(headers=cookie) == []
    assert G._ws_open["s:0123456789abcdef"] == M.WS_PER_SESSION - 1
    monkeypatch.setitem(G._ws_open, "ip:" + ip, M.WS_PER_IP - 1)
    assert ws(client=ip) == []


def test_ws_without_gateway_is_refused(monkeypatch):
    assert ws() == [{"type": "websocket.close", "code": 1008}]
