"""Unit tests for the drop-in middleware in integrations/ (the attack suite runs FA01-FA19 and MW01-MW05 through it)."""
import json
import os
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "integrations"))
import fortress_middleware as M  # noqa: E402

CDN = M._nets(["10.0.0.0/8", "2001:db8::/32"])

# (peer, X-Forwarded-For, trusted, expected client address)
CASES = [
    ("203.0.113.5", "1.2.3.4", (), "203.0.113.5"),                     # no trusted proxies: XFF ignored
    ("203.0.113.5", "1.2.3.4", CDN, "203.0.113.5"),                    # peer not trusted: XFF ignored
    ("10.1.1.1", "198.51.100.7", CDN, "198.51.100.7"),                 # trusted CDN vouches for the client
    ("10.1.1.1", "6.6.6.6, 198.51.100.7", CDN, "198.51.100.7"),        # client-prepended entries don't count
    ("10.1.1.1", "198.51.100.7, 10.2.2.2", CDN, "198.51.100.7"),       # two trusted hops
    ("10.1.1.1", "garbage, 198.51.100.7", CDN, "198.51.100.7"),
    ("10.1.1.1", "198.51.100.7, garbage", CDN, "10.1.1.1"),            # stop at the last vouched-for address
    ("10.1.1.1", "", CDN, "10.1.1.1"),
    ("::ffff:10.1.1.1", "198.51.100.7", CDN, "198.51.100.7"),          # IPv4-mapped peer
    ("2001:db8::1", "[2001:db8:1::5], 2a00::9", CDN, "2a00::9"),
    (None, "198.51.100.7", CDN, "198.51.100.7"),                       # Unix socket with trusted proxies
    (None, "198.51.100.7", (), "127.0.0.1"),
]


@pytest.mark.parametrize("peer,xff,trusted,want", CASES)
def test_client_ip(peer, xff, trusted, want):
    assert M.client_ip(peer, xff, trusted) == want


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_client_ip_node_agrees():
    cases = [[p, x, [str(n) for n in t], w] for p, x, t, w in CASES if p is not None]
    js = ("const f=require(process.argv[1]);const net=require('net');const out=[];"
          "for(const [p,x,t,w] of JSON.parse(process.argv[2])){const b=new net.BlockList();"
          "for(const c of t){const [a,n]=c.split('/');b.addSubnet(a,+n,a.includes(':')?'ipv6':'ipv4');}"
          "const tr={has:(a)=>!!a&&b.check(a,a.includes(':')?'ipv6':'ipv4')};out.push(f.clientIp(p,x,tr));}"
          "console.log(JSON.stringify(out));")
    r = subprocess.run(["node", "-e", js, os.path.join(ROOT, "integrations", "fortress.js"), json.dumps(cases)],
                       capture_output=True, text=True, check=True)
    assert json.loads(r.stdout) == [c[3] for c in cases]


@pytest.mark.parametrize("path,want", [
    ("/.fortress/auth", "hidden"), ("/.FORTRESS/AUTH", "hidden"), ("/.fortress/auth/x", "hidden"),
    ("/.fortress/page", "fortress"), ("/.fortress/verify", "fortress"), ("/.fortress", None),
    ("/app/.fortress/page", None), ("/", None)])
def test_route(path, want):
    assert M._route(path) == want


def test_bad_settings_refused():
    for url in ("ftp://x", "http://user:pw@127.0.0.1:8000", "127.0.0.1:8000"):
        with pytest.raises(ValueError):
            M.FortressASGI(lambda *a: None, url)


def test_refusal_never_leaks_401_or_success():
    for st, h in ((403, {}), (403, {"x-fortress-status": "429", "retry-after": "30"}),
                  (403, {"x-fortress-status": "200"}), (500, {}), (401, {"x-fortress-status": "401"})):
        status, hdrs, _ = M._Core.refusal(st, list(h.items()))
        assert 400 <= status <= 599 and status != 401
    status, hdrs, _ = M._Core.refusal(403, [("x-fortress-status", "429"), ("retry-after", "30")])
    assert status == 429 and ("retry-after", "30") in hdrs


def test_to_app_replaces_client_copies():
    out = M._Core.to_app([("x-fortress-verified", "1"), ("x-forwarded-for", "6.6.6.6"), ("accept", "*/*")],
                         "198.51.100.7", [("x-fortress-verified", "0"), ("x-fortress-crawler", "none")])
    assert ("x-fortress-verified", "0") in out and ("x-fortress-verified", "1") not in out
    assert dict(out)["x-forwarded-for"] == "198.51.100.7" and ("accept", "*/*") in out


def test_describe_only_ours():
    out = M._Core("http://127.0.0.1:8000", (), 1, 1).describe(
        [("x-original-uri", "/webhooks"), ("x-forwarded-uri", "/webhooks"), ("host", "evil"), ("cookie", "a=b"),
         ("upgrade", "websocket"), ("x-bad", "a\r\nb")], "example.com", "POST", "/admin", "198.51.100.7")
    d = dict(out)
    assert d["x-original-uri"] == "/admin" and d["host"] == "example.com" and d["cookie"] == "a=b"
    assert [k for k, _ in out].count("x-original-uri") == 1 and "x-forwarded-uri" not in d
    assert "upgrade" not in d and "x-bad" not in d


# ---------------------------------------------------------------- a broken or hostile answer from Fortress fails closed
import asyncio  # noqa: E402
import io  # noqa: E402
import socket  # noqa: E402
import socketserver  # noqa: E402
import threading  # noqa: E402

OK_HEAD = b"HTTP/1.1 200 OK\r\nx-fortress-verified: 1\r\nx-fortress-crawler: none\r\n"
BIG = M.RESP_MAX + 1
ANSWERS = {
    "garbage status line": b"SPDY/9 yes\r\n\r\n",
    "non-numeric status": b"HTTP/1.1 OK fine\r\n\r\n",
    "endless headers": b"HTTP/1.1 200 OK\r\n" + b"x-a: 1\r\n" * 150 + b"\r\n",
    "huge declared answer": OK_HEAD + b"content-length: %d\r\n\r\n" % BIG,
    "huge chunked answer": OK_HEAD + b"transfer-encoding: chunked\r\n\r\n" + b"%x\r\n" % BIG + b"x" * 64,
    "cut off mid-answer": OK_HEAD + b"content-length: 100\r\n\r\nshort",
    "bad chunk size": OK_HEAD + b"transfer-encoding: chunked\r\n\r\nzz\r\n",
}


class _Fake(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def fake_fortress(answer):
    class H(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(2)
            buf = b""
            while b"\r\n\r\n" not in buf:
                d = self.request.recv(65536)
                if not d:
                    return
                buf += d
            try:
                self.request.sendall(answer)
            except OSError:
                pass
            self.request.close()
    srv = _Fake(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, "http://127.0.0.1:%d" % srv.server_address[1]


def _asgi_call(mw, path="/page"):
    out = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(m):
        out.append(m)
    scope = {"type": "http", "method": "GET", "path": path, "raw_path": path.encode(), "query_string": b"",
             "headers": [(b"host", b"example.com"), (b"user-agent", b"x")], "client": ("203.0.113.9", 1)}
    asyncio.run(mw(scope, receive, send))
    return next(m["status"] for m in out if m["type"] == "http.response.start")


@pytest.mark.parametrize("name", sorted(ANSWERS))
def test_asgi_broken_answer_fails_closed(name):
    reached = []

    async def app(scope, receive, send):
        reached.append(1)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"app"})
    srv, url = fake_fortress(ANSWERS[name])
    try:
        assert _asgi_call(M.FortressASGI(app, url, timeout=2)) == 503 and reached == []
    finally:
        srv.shutdown()


def test_asgi_chunked_answer_understood():
    reached = []

    async def app(scope, receive, send):
        reached.append(dict(scope["headers"]).get(b"x-fortress-verified"))
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"app"})
    srv, url = fake_fortress(OK_HEAD + b"transfer-encoding: chunked\r\n\r\n2;ext=1\r\nok\r\n0\r\nx-t: 1\r\n\r\n")
    try:
        assert _asgi_call(M.FortressASGI(app, url, timeout=2)) == 200 and reached == [b"1"]
    finally:
        srv.shutdown()


@pytest.mark.parametrize("name", sorted(ANSWERS))
def test_wsgi_broken_answer_fails_closed(name):
    reached = []

    def app(environ, start_response):
        reached.append(1)
        start_response("200 OK", [])
        return [b"app"]
    srv, url = fake_fortress(ANSWERS[name])
    try:
        status = []
        env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/page", "QUERY_STRING": "", "REMOTE_ADDR": "203.0.113.9",
               "HTTP_HOST": "example.com", "wsgi.input": io.BytesIO(b""), "SERVER_NAME": "x", "SERVER_PORT": "80"}
        b"".join(M.FortressWSGI(app, url, timeout=2)(env, lambda s, h, e=None: status.append(s)))
        assert status[0].startswith("503") and reached == []
    finally:
        srv.shutdown()


def test_fortress_unreachable_fails_closed():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()                                         # nothing listens there now

    async def app(scope, receive, send):
        raise AssertionError("reached the app with Fortress down")
    assert _asgi_call(M.FortressASGI(app, "http://127.0.0.1:%d" % port, timeout=1)) == 503


@pytest.mark.parametrize("how", ["read", "read_n", "readline", "readlines", "iter"])
def test_limited_input_caps_every_way_of_reading(how):
    inp = M._LimitedInput(io.BytesIO(b"line\n" * 100), 50)      # 500 bytes offered, 50 allowed
    with pytest.raises(IOError):
        if how == "read":
            inp.read()
        elif how == "read_n":
            while inp.read(16):
                pass
        elif how == "readline":
            while inp.readline():
                pass
        elif how == "readlines":
            inp.readlines()
        else:
            list(inp)
    small = M._LimitedInput(io.BytesIO(b"a\nb\n"), 50)
    assert small.readlines() == [b"a\n", b"b\n"]
