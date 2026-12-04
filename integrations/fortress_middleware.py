"""Fortress as drop-in middleware for Python web apps: no nginx, Traefik or Caddy needed.

  ASGI (FastAPI, Starlette, Django ASGI, Quart, Litestar):   app = FortressASGI(app)
  WSGI (Flask, Django, Pyramid, Bottle, Falcon):             app.wsgi_app = FortressWSGI(app.wsgi_app)   # Flask
                                                              application = FortressWSGI(get_wsgi_application())  # Django

Run Fortress next to your app in plug-in mode (it never needs a public port):

  FORWARD_AUTH=nginx TRUSTED_PROXIES=127.0.0.1 SERVER_SECRET=... ALLOWED_HOSTS=example.com \\
      uvicorn fortress_app:app --host 127.0.0.1 --port 8000

Every request is described to Fortress (/.fortress/auth) before your app sees it, the same way nginx's auth_request does:
  * allowed       -> your app runs, with X-Fortress-Verified / X-Fortress-Crawler / X-Fortress-Auth set by Fortress
                     (never the client's copies), X-Forwarded-For / X-Real-IP / REMOTE_ADDR set to the real client
  * no session    -> the visitor gets the "Checking your browser" page instead
  * refused       -> 403 / 429 / ... and your app never runs
  * Fortress down -> 503 (fail closed: nothing gets through unjudged)
/.fortress/* (the check page, challenge, verify) is passed to Fortress; /.fortress/auth is never reachable from outside.

Standard library only; copy this one file into your project. Mount it OUTSIDE everything else (first middleware).
"""
import asyncio
import http.client
import ipaddress
import socket
import ssl
import threading
from http import HTTPStatus
from urllib.parse import quote, unquote, urlsplit

__all__ = ["FortressASGI", "FortressWSGI"]

SEC = "/.fortress/"
AUTH = "/.fortress/auth"
MiB = 1024 * 1024
SEC_BODY_MAX = 64 * 1024                 # the check page's own requests are tiny
RESP_MAX = 2 * MiB                       # largest Fortress answer we accept

# never copied from the client into what Fortress is told: these describe the request, and only we may describe it
_DESCRIBE = {"x-original-uri", "x-original-url", "x-original-method", "x-forwarded-uri", "x-forwarded-method",
             "x-forwarded-host", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-port", "x-forwarded-prefix",
             "x-real-ip", "forwarded", "host"}
_HOP = {"connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "content-length",
        "expect", "http2-settings", "proxy-authorization"}
# never reach your app as the client sent them (what nginx.conf in examples/ blanks out)
_TO_APP_DROP = {"x-fortress-verified", "x-fortress-crawler", "x-fortress-auth", "x-original-url", "x-original-uri",
                "x-original-method", "x-rewrite-url", "x-http-method-override", "x-http-method", "x-method-override",
                "forwarded", "true-client-ip", "x-client-ip", "x-forwarded-for", "x-real-ip"}
_FROM_FORTRESS = ("x-fortress-verified", "x-fortress-crawler", "x-fortress-auth")
_RESP_DROP = {"connection", "keep-alive", "transfer-encoding", "content-length", "trailer", "upgrade"}


class FortressUnavailable(Exception):
    pass


def _nets(items):
    out = []
    for n in items or ():
        out.append(ipaddress.ip_network(n.strip(), strict=False))
    return tuple(out)


def _addr(s):
    try:
        a = ipaddress.ip_address(s.strip().strip("[]"))
    except ValueError:
        return None
    return a.ipv4_mapped or a if a.version == 6 else a


def client_ip(peer, xff, trusted):
    """The visitor's address: the peer, or, only when the peer is one of your trusted proxies, the right-most
    X-Forwarded-For entry that isn't one of them. A client can prepend anything to X-Forwarded-For; it can't
    change what your own proxy appended."""
    pa = _addr(peer) if peer else None
    if peer is None:            # Unix socket: only a local process (your own proxy) can be on the other end
        trusted_peer = bool(trusted)
    else:
        trusted_peer = pa is not None and any(pa in n for n in trusted)
    if not trusted_peer:
        return str(pa) if pa is not None else (peer or "127.0.0.1")
    ip = str(pa) if pa is not None else "127.0.0.1"
    for hop in reversed([h for h in (xff or "").split(",") if h.strip()]):
        a = _addr(hop)
        if a is None:
            break               # garbage: stop at the last address a trusted proxy vouched for
        ip = str(a)
        if not any(a in n for n in trusted):
            break
    return ip


def _clean(v):
    return "\r" not in v and "\n" not in v and "\0" not in v


class _Core:
    def __init__(self, fortress_url, trusted_proxies, max_body, timeout):
        u = urlsplit(fortress_url)
        if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
            raise ValueError("fortress_url must be http(s)://host:port")
        self.host, self.tls = u.hostname, u.scheme == "https"
        self.port = u.port or (443 if self.tls else 80)
        self.ctx = ssl.create_default_context() if self.tls else None
        self.trusted = _nets(trusted_proxies)
        self.max_body, self.timeout = int(max_body), float(timeout)

    def describe(self, headers, host, method, uri, ip):
        """Headers for the decision request: the client's own headers, plus our description of the request."""
        out = [(k, v) for k, v in headers if k not in _DESCRIBE and k not in _HOP and k != "upgrade" and _clean(v)]
        return out + [("host", host), ("x-original-uri", uri), ("x-original-method", method), ("x-forwarded-for", ip)]

    def to_fortress(self, headers, host, ip, body_len):
        out = [(k, v) for k, v in headers if k not in _DESCRIBE and k not in _HOP and k != "upgrade" and _clean(v)]
        out += [("host", host), ("x-forwarded-for", ip)]
        if body_len:
            out.append(("content-length", str(body_len)))
        return out

    @staticmethod
    def to_app(headers, ip, verdict_headers):
        out = [(k, v) for k, v in headers if k not in _TO_APP_DROP]
        out += [("x-forwarded-for", ip), ("x-real-ip", ip)]
        got = dict(verdict_headers)
        out += [(k, got[k]) for k in _FROM_FORTRESS if got.get(k)]
        return out

    @staticmethod
    def refusal(status, headers):
        """What the visitor gets when Fortress says no (other than 'show the check page')."""
        h = dict(headers)
        try:
            real = int(h.get("x-fortress-status", status))
        except ValueError:
            real = status
        if not 400 <= real <= 599 or real == 401:
            real = 403
        out = [("content-type", "text/plain; charset=utf-8"), ("cache-control", "no-store")]
        if h.get("retry-after", "").isdigit():
            out.append(("retry-after", h["retry-after"]))
        return real, out, b"Access denied.\n" if real == 403 else (HTTPStatus(real).phrase + ".\n").encode()

    @staticmethod
    def relay_headers(headers):
        return [(k, v) for k, v in headers if k not in _RESP_DROP]


def _route(path):
    """'fortress' for the check page's own paths, 'hidden' for the decision endpoint, None for your app."""
    p = path.lower()
    if p == AUTH or p.startswith(AUTH + "/") or p.startswith(AUTH + "?"):
        return "hidden"
    return "fortress" if path.startswith(SEC) else None


_UNAVAILABLE = (503, [("content-type", "text/plain; charset=utf-8"), ("cache-control", "no-store"),
                      ("retry-after", "5")], b"Service unavailable.\n")
_NOT_FOUND = (404, [("content-type", "text/plain; charset=utf-8")], b"Not found.\n")
_TOO_BIG = (413, [("content-type", "text/plain; charset=utf-8"), ("connection", "close")], b"Request too large.\n")


# ---------------------------------------------------------------------------------------------------- ASGI
class _Stale(Exception):
    pass


class _AsyncClient:
    """Minimal keep-alive HTTP/1.1 client for talking to Fortress (localhost, small answers)."""
    IDLE_MAX = 64

    def __init__(self, core):
        self.c, self.idle = core, []

    async def _connect(self):
        return await asyncio.open_connection(self.c.host, self.c.port, ssl=self.c.ctx,
                                             server_hostname=self.c.host if self.c.tls else None)

    async def request(self, method, target, headers, body=b""):
        for attempt in (0, 1):
            reused = bool(self.idle)
            r, w = self.idle.pop() if reused else await asyncio.wait_for(self._connect(), self.c.timeout)
            try:
                status, hdrs, data, keep = await asyncio.wait_for(
                    self._exchange(r, w, method, target, headers, body), self.c.timeout)
            except _Stale:
                w.close()
                if reused and attempt == 0:
                    continue        # Fortress closed an idle connection: nothing was processed, try a fresh one
                raise FortressUnavailable("connection closed") from None
            except BaseException:
                w.close()
                raise
            if keep and len(self.idle) < self.IDLE_MAX:
                self.idle.append((r, w))
            else:
                w.close()
            return status, hdrs, data
        raise FortressUnavailable("unreachable")

    async def _exchange(self, r, w, method, target, headers, body):
        lines = ["%s %s HTTP/1.1" % (method, target)] + ["%s: %s" % kv for kv in headers]
        if body:
            lines.append("content-length: %d" % len(body))
        w.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)
        await w.drain()
        line = await r.readline()
        if not line:
            raise _Stale()
        parts = line.decode("latin-1").split(" ", 2)
        if len(parts) < 2 or not parts[0].startswith("HTTP/1.") or not parts[1].isdigit():
            raise FortressUnavailable("bad answer")
        status, hdrs = int(parts[1]), []
        while True:
            h = await r.readline()
            if h in (b"\r\n", b"\n"):
                break
            if not h or len(hdrs) > 100:
                raise FortressUnavailable("bad answer")
            k, _, v = h.decode("latin-1").partition(":")
            hdrs.append((k.strip().lower(), v.strip()))
        hd = dict(hdrs)
        keep = hd.get("connection", "").lower() != "close"
        if method == "HEAD" or status in (204, 304) or 100 <= status < 200:
            data = b""
        elif "chunked" in hd.get("transfer-encoding", "").lower():
            data = b""
            while True:
                size = int((await r.readline()).split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while (await r.readline()) not in (b"\r\n", b"\n", b""):
                        pass
                    break
                if len(data) + size > RESP_MAX:
                    raise FortressUnavailable("answer too large")
                data += await r.readexactly(size)
                await r.readexactly(2)
        elif "content-length" in hd:
            n = int(hd["content-length"])
            if n > RESP_MAX:
                raise FortressUnavailable("answer too large")
            data = await r.readexactly(n)
        else:
            data, keep = await r.read(RESP_MAX), False
        return status, hdrs, data, keep


class FortressASGI:
    """Wrap an ASGI app so Fortress judges every HTTP request and WebSocket handshake before the app sees it.

    fortress_url     where Fortress listens (FORWARD_AUTH=nginx); keep it private
    trusted_proxies  CIDRs of your own load balancer/CDN, if any, whose X-Forwarded-For is believed
    max_body         largest request body your app accepts (bytes); bigger ones get 413 before the app runs
    timeout          seconds to wait for Fortress; after that the request is refused with 503
    """

    def __init__(self, app, fortress_url="http://127.0.0.1:8000", trusted_proxies=(), max_body=10 * MiB, timeout=5.0):
        self.app = app
        self.core = _Core(fortress_url, trusted_proxies, max_body, timeout)
        self.client = _AsyncClient(self.core)

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        ws = scope["type"] == "websocket"
        headers = [(k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in scope.get("headers", [])]
        hd = {}
        for k, v in headers:
            hd[k] = hd[k] + ", " + v if k in hd else v
        peer = (scope.get("client") or (None, 0))[0]
        ip = client_ip(peer, hd.get("x-forwarded-for", ""), self.core.trusted)
        raw = scope.get("raw_path") or quote(scope["path"]).encode("latin-1")
        qs = scope.get("query_string", b"")
        uri = raw.decode("latin-1") + ("?" + qs.decode("latin-1") if qs else "")
        host = hd.get("host", "")
        method = "GET" if ws else scope["method"]
        if ws:
            first = await receive()
            if first["type"] != "websocket.connect":
                return
        route = _route(scope["path"])
        if route and ws:
            return await send({"type": "websocket.close", "code": 1008})
        if route == "hidden":
            return await self._send(send, *_NOT_FOUND)
        if not ws:
            cl = hd.get("content-length", "")
            if cl and (not cl.strip().isdigit() or int(cl) > (SEC_BODY_MAX if route else self.core.max_body)):
                return await self._send(send, *_TOO_BIG)
        try:
            if route == "fortress":
                body = b""
                while True:
                    m = await receive()
                    if m["type"] == "http.disconnect":
                        return
                    body += m.get("body", b"")
                    if len(body) > SEC_BODY_MAX:
                        return await self._send(send, *_TOO_BIG)
                    if not m.get("more_body"):
                        break
                st, rh, data = await self.client.request(
                    method, uri, self.core.to_fortress(headers, host, ip, len(body)), body)
                return await self._send(send, st, self.core.relay_headers(rh), data)
            st, rh, data = await self.client.request("GET", AUTH, self.core.describe(headers, host, method, uri, ip))
            if st == 401 and not ws:          # no session yet: the check page, as nginx's error_page does
                st, rh, data = await self.client.request("GET", SEC + "page", self.core.to_fortress(headers, host, ip, 0))
                return await self._send(send, st, self.core.relay_headers(rh), data)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, FortressUnavailable, ValueError):
            if ws:
                return await send({"type": "websocket.close", "code": 1011})
            return await self._send(send, *_UNAVAILABLE)
        if not 200 <= st < 300:
            if ws:
                return await send({"type": "websocket.close", "code": 1008})
            return await self._send(send, *self.core.refusal(st, rh))
        inner = dict(scope, headers=[(k.encode("latin-1"), v.encode("latin-1"))
                                     for k, v in self.core.to_app(headers, ip, rh)],
                     client=(ip, (scope.get("client") or (None, 0))[1]))
        if ws:
            replay = [first]

            async def ws_receive():
                return replay.pop() if replay else await receive()
            return await self.app(inner, ws_receive, send)
        return await self.app(inner, self._limited(receive), send)

    def _limited(self, receive):
        left = [self.core.max_body]

        async def limited():
            m = await receive()
            if m["type"] == "http.request":
                left[0] -= len(m.get("body", b""))
                if left[0] < 0:          # chunked upload past the limit: the app sees the client go away
                    return {"type": "http.disconnect"}
            return m
        return limited

    @staticmethod
    async def _send(send, status, headers, body):
        hdrs = [(k.encode("latin-1"), v.encode("latin-1")) for k, v in headers]
        hdrs.append((b"content-length", str(len(body)).encode()))
        await send({"type": "http.response.start", "status": status, "headers": hdrs})
        await send({"type": "http.response.body", "body": body})


# ---------------------------------------------------------------------------------------------------- WSGI
class _SyncClient:
    """One keep-alive connection to Fortress per worker thread."""

    def __init__(self, core):
        self.c, self.local = core, threading.local()

    def _new(self):
        cls = http.client.HTTPSConnection if self.c.tls else http.client.HTTPConnection
        kw = {"context": self.c.ctx} if self.c.tls else {}
        return cls(self.c.host, self.c.port, timeout=self.c.timeout, **kw)

    def request(self, method, target, headers, body=b""):
        for attempt in (0, 1):
            conn = getattr(self.local, "conn", None)
            reused = conn is not None
            if not reused:
                conn = self.local.conn = self._new()
            try:
                conn.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
                for k, v in headers:
                    conn.putheader(k, v)
                if body:
                    conn.putheader("content-length", str(len(body)))
                conn.endheaders(body or None)
                resp = conn.getresponse()
                if resp.length is not None and resp.length > RESP_MAX:
                    raise FortressUnavailable("answer too large")
                data = resp.read(RESP_MAX + 1)
                if len(data) > RESP_MAX:
                    raise FortressUnavailable("answer too large")
                if resp.length:                       # read(n) returns short instead of raising when the answer is cut off
                    raise FortressUnavailable("answer cut off")
                hdrs = [(k.lower(), v) for k, v in resp.getheaders()]
                if resp.will_close:
                    conn.close()
                    self.local.conn = None
                return resp.status, hdrs, data
            except (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError) as e:
                conn.close()
                self.local.conn = None
                if not (reused and attempt == 0):
                    raise FortressUnavailable(str(e)) from e
            except BaseException:
                conn.close()
                self.local.conn = None
                raise
        raise FortressUnavailable("unreachable")


class _LimitedInput:
    """wsgi.input that refuses to deliver more than max_body bytes (for uploads without Content-Length)."""

    def __init__(self, inp, left):
        self.inp, self.left = inp, left

    def _take(self, data):
        self.left -= len(data)
        if self.left < 0:
            raise IOError("request body too large")
        return data

    def read(self, n=-1):
        return self._take(self.inp.read(n) if n is not None and n >= 0 else self.inp.read())

    def readline(self, n=-1):
        return self._take(self.inp.readline(n) if n is not None and n >= 0 else self.inp.readline())

    def readlines(self, hint=-1):
        return list(iter(self.readline, b""))

    def __iter__(self):
        return iter(self.readline, b"")


class FortressWSGI:
    """Wrap a WSGI app so Fortress judges every request before the app sees it. Same options as FortressASGI.
    WSGI has no WebSockets; serve those through FortressASGI or a proxy."""

    def __init__(self, app, fortress_url="http://127.0.0.1:8000", trusted_proxies=(), max_body=10 * MiB, timeout=5.0):
        self.app = app
        self.core = _Core(fortress_url, trusted_proxies, max_body, timeout)
        self.client = _SyncClient(self.core)

    @staticmethod
    def _reply(start_response, status, headers, body):
        start_response("%d %s" % (status, HTTPStatus(status).phrase if status in HTTPStatus._value2member_map_
                                  else "Unknown"), list(headers) + [("content-length", str(len(body)))])
        return [body]

    def __call__(self, environ, start_response):
        headers = [(k[5:].replace("_", "-").lower(), v) for k, v in environ.items() if k.startswith("HTTP_")]
        for k, name in (("CONTENT_TYPE", "content-type"), ("CONTENT_LENGTH", "content-length")):
            if environ.get(k):
                headers.append((name, environ[k]))
        hd = dict(headers)
        ip = client_ip(environ.get("REMOTE_ADDR") or None, hd.get("x-forwarded-for", ""), self.core.trusted)
        path = environ.get("SCRIPT_NAME", "") + environ.get("PATH_INFO", "")
        uri = environ.get("RAW_URI") or environ.get("REQUEST_URI") or (
            quote(path.encode("latin-1")) + ("?" + environ["QUERY_STRING"] if environ.get("QUERY_STRING") else ""))
        method, host = environ["REQUEST_METHOD"], hd.get("host") or environ.get("SERVER_NAME", "")
        route = _route(unquote(path) if "%" in path else path)
        if route == "hidden":
            return self._reply(start_response, *_NOT_FOUND)
        cl = environ.get("CONTENT_LENGTH") or ""
        if cl and (not cl.strip().isdigit() or int(cl) > (SEC_BODY_MAX if route else self.core.max_body)):
            return self._reply(start_response, *_TOO_BIG)
        try:
            if route == "fortress":
                body = environ["wsgi.input"].read(int(cl)) if cl else b""
                st, rh, data = self.client.request(method, uri, self.core.to_fortress(headers, host, ip, len(body)), body)
                return self._reply(start_response, st, self.core.relay_headers(rh), data)
            st, rh, data = self.client.request("GET", AUTH, self.core.describe(headers, host, method, uri, ip))
            if st == 401:
                st, rh, data = self.client.request("GET", SEC + "page", self.core.to_fortress(headers, host, ip, 0))
                return self._reply(start_response, st, self.core.relay_headers(rh), data)
        except (OSError, socket.timeout, http.client.HTTPException, FortressUnavailable, ValueError):
            return self._reply(start_response, *_UNAVAILABLE)
        if not 200 <= st < 300:
            return self._reply(start_response, *self.core.refusal(st, rh))
        inner = {k: v for k, v in environ.items() if not k.startswith("HTTP_")}
        for k, v in self.core.to_app([h for h in headers if h[0] not in ("content-type", "content-length")], ip, rh):
            key = "HTTP_" + k.upper().replace("-", "_")
            inner[key] = inner[key] + "," + v if key in inner else v
        inner["REMOTE_ADDR"] = ip
        inner["wsgi.input"] = _LimitedInput(environ["wsgi.input"], self.core.max_body)
        return self.app(inner, start_response)
