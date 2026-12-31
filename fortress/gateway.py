"""Fortress: gateway. Part of the fortress package; see fortress_app.py for the documentation."""
from __future__ import annotations
import asyncio
import collections
import h11
import ipaddress
import re
import time
from fastapi.responses import HTMLResponse
from urllib.parse import urlsplit
from .config import (ALLOWED_HOSTS, COOKIE_SECURE, FAIL_OPEN, GATEWAY_OPEN_PATHS, GATEWAY_SECRET, GATEWAY_TIMEOUT,
    LOGIN_MAX_BODY, LOGIN_WINDOW, MAX_HEADER_BYTES, SEC, UPSTREAM_CA, UPSTREAM_CLIENT_CERT, UPSTREAM_CLIENT_KEY,
    UPSTREAM_SOCKET, UPSTREAM_TLS_VERIFY, UPSTREAM_URL, WS_IDLE_TIMEOUT, WS_MAX_MESSAGE, WS_RATE_MAX, _PLAIN_PATH,
    DPOP_COOKIE, SESSION_TTL, log)
from .observability import (gauge, upstream_down)
from .helpers import (BAN_CACHE, SlidingCount, client_addr, client_ip, hostname, safe_strike)
from .stores import StoreDown
from . import tenancy
from . import egress
from . import stream as _stream
from . import login as _login
from . import breach as _breach
from . import fingerprint as _fingerprint

class UpstreamBroke(Exception):
    """Your app's connection failed after its response had started: the client connection is just closed."""

# Never forwarded: hop-by-hop headers, and every header a client could use to lie to your app about who it is,
# where the request came from, or which path/method it really is (path/method overrides would let a request the
# gate checked as "GET /page" reach your app as "DELETE /admin").
_HOP = {"connection", "keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization", "te",
        "trailer", "transfer-encoding", "upgrade", "expect", "host", "content-length", "http2-settings"}
_STRIP_REQ = _HOP | {
    "forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port",
    "x-forwarded-prefix", "x-forwarded-server", "x-forwarded-ssl", "x-forwarded-scheme", "front-end-https",
    "x-real-ip", "x-client-ip", "x-cluster-client-ip", "true-client-ip", "cf-connecting-ip", "fastly-client-ip",
    "x-original-url", "x-rewrite-url", "x-original-uri", "x-original-method", "x-http-method-override",
    "x-http-method", "x-method-override", "x-url-scheme", "x-scheme",
    # Less common, but trusted by some apps, frameworks and meshes: a client must not be able to set them either.
    "x-originating-ip", "x-remote-ip", "x-remote-addr", "x-proxyuser-ip", "x-host",
    "x-original-host", "x-forwarded-by", "x-forwarded-uri", "x-forwarded-method"}
_STRIP_RESP = {"connection", "keep-alive", "proxy-connection", "proxy-authenticate", "te", "trailer",
               "transfer-encoding", "upgrade", "server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
               "alt-svc", "date"}      # the server adds its own Date
_COOKIE_NAMES = {"__host-zt_clearance", "zt_clearance"}
class UpstreamError(Exception):
    """Couldn't get a response from your app (before anything was sent to the visitor)."""
    def __init__(self, why, timeout=False):
        super().__init__(why)
        self.why, self.timeout = why, timeout


class _UpstreamResponse:
    def __init__(self, pool, conn, status, headers):
        self.pool, self.conn, self.status_code, self.headers = pool, conn, status, headers
        self.done = False

    async def aiter_raw(self):
        h11c, reader, _w = self.conn[0], self.conn[1], self.conn[2]
        while True:
            try:
                ev = h11c.next_event()
            except h11.RemoteProtocolError as e:      # e.g. your app closed the connection mid-body
                raise UpstreamBroke(str(e)) from None
            if ev is h11.NEED_DATA:
                try:
                    data = await asyncio.wait_for(reader.read(65536), GATEWAY_TIMEOUT)
                except (OSError, asyncio.TimeoutError) as e:
                    raise UpstreamBroke(type(e).__name__) from None
                h11c.receive_data(data)
                continue
            if isinstance(ev, h11.Data):
                if ev.data:
                    yield bytes(ev.data)
            elif isinstance(ev, h11.EndOfMessage):
                self.done = True
                return
            else:
                raise UpstreamBroke("unexpected %s" % type(ev).__name__)

    async def aclose(self):
        await self.pool.release(self.conn, reuse=self.done)


def upstream_ssl_context():
    """TLS context for connecting to an https/wss backend: verify it against UPSTREAM_CA (or the system trust
    store), optionally present a client certificate for mutual TLS, and -- dev only, refused in production --
    skip verification. Shared by the HTTP client and the WebSocket relay so both enforce the same policy."""
    import ssl
    ctx = ssl.create_default_context(cafile=UPSTREAM_CA or None)
    if UPSTREAM_CLIENT_CERT:
        ctx.load_cert_chain(UPSTREAM_CLIENT_CERT, keyfile=UPSTREAM_CLIENT_KEY or None)
    if not UPSTREAM_TLS_VERIFY:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


class Upstream:
    """Small keep-alive HTTP/1.1 client for gateway mode (h11 over asyncio streams). It replaced httpx here:
    httpx's connection pool checked every pooled socket with a system call on each request, which capped
    gateway mode at ~300 requests/s per process. Bounded (200 concurrent), with connect/read timeouts."""
    MAX = 200
    IDLE = 4.0          # drop idle connections before typical app servers (5 s keep-alive) close them

    def __init__(self, url, uds=None):
        u = urlsplit(url)
        self.tls = u.scheme == "https"
        self.host, self.port = u.hostname, u.port or (443 if self.tls else 80)
        self.netloc, self.prefix, self.uds = u.netloc.encode(), u.path.rstrip("/").encode(), uds
        self.idle, self.sem, self.ssl = [], None, None

    async def _open(self):
        if self.tls and self.ssl is None:
            self.ssl = upstream_ssl_context()
        try:
            if self.uds:
                r, w = await asyncio.wait_for(asyncio.open_unix_connection(self.uds, limit=1 << 20), 5)
            else:
                # Resolve + validate HERE, at connect, and dial the validated IP -- so the address we checked is
                # the one we connect to (no DNS-rebinding TOCTOU). server_hostname keeps TLS/SNI on the real name.
                try:
                    addr = await egress.pinned_ip(self.host, self.port)
                except egress.EgressBlocked as e:
                    raise UpstreamError("egress blocked: %s" % e) from None
                r, w = await asyncio.wait_for(asyncio.open_connection(
                    addr, self.port, ssl=self.ssl, server_hostname=self.host if self.tls else None,
                    limit=1 << 20), 5)
        except asyncio.TimeoutError:
            raise UpstreamError("connect timed out", timeout=True) from None
        except OSError as e:
            raise UpstreamError(type(e).__name__) from None
        return [h11.Connection(h11.CLIENT, max_incomplete_event_size=MAX_HEADER_BYTES * 4), r, w, 0.0]

    def _take_idle(self, max_age):
        now = time.monotonic()
        while self.idle:
            c = self.idle.pop()
            if now - c[3] < max_age and not c[1].at_eof() and not c[2].is_closing():
                return c
            c[2].close()
        return None

    async def release(self, conn, reuse):
        try:
            h11c = conn[0]
            # Only pool a connection that finished cleanly AND has NO leftover bytes. A backend that sent extra
            # bytes after its response (an overrun, a pipelined second response, or a CL/TE desync) leaves
            # trailing_data; reusing such a socket would hand those stale bytes to the NEXT request as its
            # response -- cross-request poisoning. When that happens, drop the connection instead of pooling it.
            if (reuse and h11c.our_state is h11.DONE and h11c.their_state is h11.DONE
                    and not h11c.trailing_data[0]):
                h11c.start_next_cycle()
                conn[3] = time.monotonic()
                self.idle.append(conn)
            else:
                conn[2].close()
        except h11.LocalProtocolError:
            conn[2].close()
        finally:
            self.sem.release()

    async def request(self, method, target, headers, body):
        self.sem = self.sem or asyncio.Semaphore(self.MAX)
        try:
            await asyncio.wait_for(self.sem.acquire(), GATEWAY_TIMEOUT)
        except asyncio.TimeoutError:
            raise UpstreamError("too many requests to your app at once", timeout=True) from None
        try:
            # a request with a body can't be replayed, so it only reuses a connection that was just used
            conn = self._take_idle(self.IDLE if body is None else 1.0)
            fresh = conn is None
            try:
                conn = conn or await self._open()
                return await self._exchange(conn, method, target, headers, body)
            except _Stale:
                if fresh or body is not None:
                    raise UpstreamError("connection closed by your app") from None
                conn = await self._open()                      # the pooled socket had gone stale: once more
                return await self._exchange(conn, method, target, headers, body)
        except BaseException:
            self.sem.release()
            raise

    async def _exchange(self, conn, method, target, headers, body):
        h11c, reader, writer = conn[0], conn[1], conn[2]
        hdrs = [(b"host", self.netloc)] + headers
        if body is not None and not any(k == b"content-length" for k, _ in headers):
            hdrs.append((b"transfer-encoding", b"chunked"))
        got_bytes = False
        try:
            writer.write(h11c.send(h11.Request(method=method, target=self.prefix + target, headers=hdrs)))
            if body is not None:
                async for chunk in body:
                    writer.write(h11c.send(h11.Data(data=chunk)))
                    await writer.drain()
            writer.write(h11c.send(h11.EndOfMessage()))
            await writer.drain()
            while True:
                ev = h11c.next_event()
                if ev is h11.NEED_DATA:
                    data = await asyncio.wait_for(reader.read(65536), GATEWAY_TIMEOUT)
                    got_bytes = got_bytes or bool(data)
                    h11c.receive_data(data)
                    continue
                if isinstance(ev, h11.InformationalResponse):       # 100 Continue etc.
                    continue
                if isinstance(ev, h11.Response):
                    return _UpstreamResponse(self, conn, ev.status_code, list(ev.headers))
                raise h11.RemoteProtocolError("unexpected %s" % type(ev).__name__)
        except asyncio.TimeoutError:
            writer.close()
            raise UpstreamError("timed out", timeout=True) from None
        except (OSError, h11.RemoteProtocolError, h11.LocalProtocolError) as e:
            writer.close()
            if not got_bytes and isinstance(e, (ConnectionError, h11.RemoteProtocolError)):
                raise _Stale() from None
            raise UpstreamError(type(e).__name__) from None
        except UpstreamBroke:
            writer.close()
            raise


class _Stale(Exception):
    pass


_upstream = None        # the default (no-tenant / UPSTREAM_URL) keep-alive pool, created lazily
_pools = {}             # per-tenant backends: tenant.upstream_url -> its own Upstream pool, created lazily

def _active_upstream():
    """(url, uds) for THIS request's backend: the bound tenant's own upstream_url when set, else the global
    UPSTREAM_URL/UPSTREAM_SOCKET. A tenant with no upstream_url falls back to the global default."""
    t = tenancy.current()
    if t is not None and t.upstream_url:
        return t.upstream_url, None
    return UPSTREAM_URL, UPSTREAM_SOCKET

def _active_upstream_pool():
    """The Upstream pool for THIS request's backend. The default backend keeps using the module-level _upstream;
    each tenant backend gets its own pool so connections are never shared across tenants."""
    global _upstream
    t = tenancy.current()
    if t is not None and t.upstream_url:
        p = _pools.get(t.upstream_url)
        if p is None:
            p = _pools[t.upstream_url] = Upstream(t.upstream_url, None)
        return p
    _upstream = _upstream or Upstream(UPSTREAM_URL, UPSTREAM_SOCKET)
    return _upstream

def _strip_own_cookie(value):
    """Your app never sees the gate's session cookie (no token leaks into its logs)."""
    keep = [c for c in value.split(";") if c.strip() and c.split("=", 1)[0].strip().lower() not in _COOKIE_NAMES]
    return ";".join(keep).strip()

def _private_cache(value):
    """Gated content must never be stored by a shared cache (CDN) and handed to unverified visitors."""
    parts = [x.strip() for x in value.split(",") if x.strip()]
    keep = [x for x in parts if x.split("=", 1)[0].strip().lower() not in ("public", "s-maxage", "private")]
    return ", ".join(["private"] + keep)

def verified_value(ctx):
    """What the gate verified, for your app: 1 (a visitor who passed the check), key:NAME (an API client),
    allowlist (ALLOW_IPS / admin allowlist) or 0 (nothing: open paths, search engines)."""
    if ctx.get("sid"):
        return "1"
    if ctx.get("api_key"):
        return "key:" + ctx["api_key"]
    return "allowlist" if ctx.get("allowlisted") else "0"


def forward_headers(scope, ctx, drop=()):
    """Headers for your app: the client's, minus everything spoofable, plus what the gate verified."""
    hin = scope["headers"]
    named_hop = {t.strip().lower() for k, v in hin if k == b"connection" for t in v.decode("latin1").split(",")}
    out, host = [], ""
    for k, v in hin:
        name = k.decode("latin1").lower()
        if name == "host":
            host = v.decode("latin1")
        # Drop header names with "_": many backends (CGI/WSGI, PHP-FPM) fold "_" to "-", so a client's
        # "X_Fortress_Verified" or "X_Forwarded_For" would otherwise collide with the real header the gate sets.
        # nginx drops these by default for the same reason.
        # x-envoy-*: an Envoy/Istio sidecar behind the gate would honour a client's copy (external address, original
        # path, retry and timeout overrides) as if Fortress had set it.
        if ("_" in name or name in _STRIP_REQ or name in named_hop or name.startswith(("x-fortress-", "x-envoy-"))
                or name in drop):
            continue
        if name == "cookie":
            v = _strip_own_cookie(v.decode("latin1")).encode("latin1")
            if not v:
                continue
        out.append((k, v))
    try:
        addr = ipaddress.ip_address(client_addr(scope))
        addr = str(addr.ipv4_mapped or addr) if addr.version == 6 else str(addr)
    except ValueError:
        addr = None
    if addr:
        out += [(b"x-forwarded-for", addr.encode()), (b"x-real-ip", addr.encode())]
    secure = COOKIE_SECURE or scope.get("scheme") in ("https", "wss")
    out += [(b"x-forwarded-proto", b"https" if secure else b"http"),
            (b"x-forwarded-host", host.encode("latin1")),
            (b"x-fortress-verified", verified_value(ctx).encode())]
    # Always present ("none" for people): proxies that copy headers then never leave a gap a client could fill.
    out.append((b"x-fortress-crawler", (ctx.get("crawler") or "none").encode()))
    fp = _fingerprint.observe(scope)        # JA4H request fingerprint, for your app / SIEM / WAF
    if fp:
        out.append((b"x-fortress-ja4h", fp.encode()))
    if GATEWAY_SECRET:
        out.append((b"x-fortress-auth", GATEWAY_SECRET.encode()))
    return out


async def proxy(scope, receive, send, reject, ctx):
    hin = scope["headers"]
    cl = next((v for k, v in hin if k == b"content-length"), None)
    chunked = any(k == b"transfer-encoding" for k, _ in hin)
    out = forward_headers(scope, ctx)

    content = None
    if chunked or (cl is not None and cl != b"0"):
        if cl is not None:
            out.append((b"content-length", cl))      # streamed with its declared length (no re-framing)

        async def body():
            while True:
                msg = await receive()
                if msg["type"] != "http.request":
                    raise UpstreamBroke("client went away")
                if msg.get("body"):
                    yield msg["body"]
                if not msg.get("more_body", False):
                    return
        content = body()

    # Login/register protection must match the RAW forwarded target, not the ASGI-decoded path: a servlet
    # strips a ";"-matrix segment hiding an encoded slash, so /;x=%2f;/login routes to /login -- classify
    # what we forward so the rate-limit/breach check can't be dodged by obscuring the path (canon decodes).
    _rawp = (scope.get("raw_path") or b"").decode("latin-1", "replace") or scope["path"]
    acct, sign_in = None, _login.is_login(_rawp, scope["method"])
    register = _breach.is_register(_rawp, scope["method"])
    if sign_in or register:     # read the (small) form to inspect it, then forward exactly those bytes
        raw = b""
        if content is not None:
            async for chunk in content:
                raw += chunk
                if len(raw) > LOGIN_MAX_BODY:
                    return await reject(413, "Payload too large.")
        ctype = next((v.decode("latin1") for k, v in hin if k == b"content-type"), "")
        if register:
            # Screen any password the visitor is SETTING before it reaches the app (NIST 800-63B). Refuse a
            # breached or trivially weak one. Never touches the login/account path, so a store outage here does
            # not matter -- the screen is independent of the security store.
            try:
                why = await _breach.check(raw, ctype, scope.get("query_string", b""), client_ip(scope),
                                          scope["path"])
            except Exception:       # noqa: BLE001 - screening must never 500 a registration
                why = None
            if why:
                return await reject(422, "That password can't be used: %s. Please choose a different one." % why)
    if sign_in:
        try:
            name = _login.account_name(raw, next((v.decode("latin1") for k, v in hin if k == b"content-type"), ""),
                                        scope.get("query_string", b""))
        except _login.MalformedLogin:
            # A sign-in POST we cannot pin to one account: refuse it rather than forward it uncounted (that would
            # let a malformed or parameter-polluted body slip past the per-account lock).
            await _login.note_malformed(client_ip(scope), ctx.get("sid"), scope["path"])
            return await reject(400, "Bad request.")
        acct = _login.account_key(name) if name else None
        try:
            ok = await _login.allowed(acct, client_ip(scope), ctx.get("sid"))
        except StoreDown:
            log.error("sign-in refused: security store unavailable")
            if not FAIL_OPEN:
                return await reject(503, "Service unavailable.")
            ok = True
        if not ok:
            return await reject(429, "Too many failed sign-ins for this account. Try again later, or from a "
                                     "device that signed in to it before.", LOGIN_WINDOW)
    if sign_in or register:
        # The body was buffered to inspect it; forward exactly those bytes with a matching Content-Length.
        out = [(k, v) for k, v in out if k != b"content-length"] + [(b"content-length", str(len(raw)).encode())]

        async def once():
            yield raw
        content = once() if raw else None

    up = _active_upstream_pool()
    target = scope.get("raw_path") or scope["path"].encode()
    qs = scope.get("query_string", b"")
    try:
        resp = await up.request(scope["method"].encode(), target + (b"?" + qs if qs else b""), out, content)
    except UpstreamError as e:
        upstream_down(e.why)
        return await (reject(504, "Upstream timed out.") if e.timeout else reject(502, "Upstream unavailable."))
    if sign_in:
        try:
            await _login.judge(acct, client_ip(scope), ctx.get("sid"), resp.status_code, scope["path"])
        except StoreDown:
            log.error("sign-in result not recorded: security store unavailable")
    try:
        headers = []
        seen = set()
        # If the backend response was chunked, Transfer-Encoding (hop-by-hop) is stripped below and the body is
        # re-framed by the ASGI server. Its Content-Length must then be dropped too: keeping it would (a) hand the
        # client a length that no longer matches the re-framed body, and (b) if the backend sent CL+TE together
        # (a response desync / smuggling signal), forward the bogus smuggling length. RFC 9112: TE supersedes CL.
        had_te = any(k.decode("latin1").lower() == "transfer-encoding" for k, _ in resp.headers)
        for k, v in resp.headers:
            name = k.decode("latin1").lower()
            if name in _STRIP_RESP:
                continue
            if name == "content-length" and had_te:
                continue
            if name == "set-cookie" and v.decode("latin1").split("=", 1)[0].strip().lower() in _COOKIE_NAMES:
                continue
            if name == "cache-control":
                v = _private_cache(v.decode("latin1")).encode("latin1")
            seen.add(name)
            headers.append((k, v))
        defaults = {"x-content-type-options": "nosniff", "referrer-policy": "strict-origin-when-cross-origin",
                    "x-frame-options": "SAMEORIGIN", "cache-control": "private"}
        if COOKIE_SECURE:
            defaults["strict-transport-security"] = "max-age=63072000; includeSubDomains"
        for name, v in defaults.items():
            if name not in seen:
                headers.append((name.encode(), v.encode()))
        if ctx.get("dpop_bind"):        # DPoP: bind the session to the client's key on its first protected request
            _dpop_attrs = "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax%s" % (
                DPOP_COOKIE, ctx["dpop_bind"], SESSION_TTL, "; Secure" if COOKIE_SECURE else "")
            headers.append((b"set-cookie", _dpop_attrs.encode("latin1")))
        # Long-lived SSE/gRPC responses get per-stream abuse controls (idle/duration/byte caps + a per-identity
        # concurrency cap). A client over the concurrency cap is refused BEFORE the body starts.
        skind = _stream.classify(resp.headers)
        stream_ident = None
        stream_tenant = None
        if skind and _stream.concurrency_enabled():
            stream_ident = ctx.get("sid") or client_ip(scope)
            _t = tenancy.current()
            stream_tenant = _t.id if _t is not None else None
            if not _stream.acquire(stream_ident, stream_tenant):
                log.info("stream refused: concurrency cap for %s (kind=%s)", stream_ident, skind)
                return await reject(429, "Too many concurrent streams. Close some and retry.")
        try:
            scope["state"]["proxied"] = True
            await send({"type": "http.response.start", "status": resp.status_code, "headers": headers})
            head = scope["method"] == "HEAD"
            body = _stream.guard(resp.aiter_raw(), skind) if (skind and not head) else resp.aiter_raw()
            # Read a HEAD answer to its end too (it has no body): the connection to your app can then be reused.
            async for chunk in body:
                if not head:
                    await send({"type": "http.response.body", "body": chunk, "more_body": True})
            await send({"type": "http.response.body", "body": b"", "more_body": False})
        finally:
            if stream_ident is not None:
                _stream.release(stream_ident, stream_tenant)
    finally:
        await resp.aclose()

def _is_open(path, raw_path):
    """True only for a plain path under one of GATEWAY_OPEN_PATHS (see _PLAIN_PATH)."""
    return (bool(GATEWAY_OPEN_PATHS) and _PLAIN_PATH.fullmatch(raw_path) is not None
            and not re.search(rb"(^|/)\.{1,2}(/|$)", raw_path) and b"//" not in raw_path
            and any(path == o or path.startswith(o.rstrip("/") + "/") for o in GATEWAY_OPEN_PATHS))

def foreign_ws_origin(h, ctx):
    """Cross-site WebSocket hijacking: a browser always sends Origin; it must be one of your own names."""
    origin = h.get("origin")
    if origin is None or ctx.get("open"):
        return False
    try:
        oh = (urlsplit(origin.strip()).hostname or "").rstrip(".")
    except ValueError:
        return True
    own = ALLOWED_HOSTS or {hostname(h.get("host", "")).strip("[]")}
    return oh not in {x.strip("[]") for x in own}

_ws_open = collections.Counter()
gauge("fortress_websockets_open", "WebSockets currently relayed (gateway mode).",
      lambda: sum(v for k, v in _ws_open.items() if k.startswith("ip:")))
_WS_DROP = {"sec-websocket-key", "sec-websocket-version", "sec-websocket-extensions", "sec-websocket-protocol"}

async def ws_relay(scope, receive, send, ctx, ip, sid, deadline, deny):
    """Relay one gated WebSocket to your app, enforcing size, rate, idle-time, session-expiry and ban limits."""
    from websockets.asyncio.client import connect, unix_connect
    from websockets.exceptions import WebSocketException
    _url, _uds = _active_upstream()
    base = urlsplit(_url)
    raw = (base.path.rstrip("/").encode() + (scope.get("raw_path") or scope["path"].encode())).decode("latin1")
    qs = scope.get("query_string", b"").decode("latin1")
    uri = "%s://%s%s%s" % ("wss" if base.scheme == "https" else "ws", base.netloc, raw, "?" + qs if qs else "")
    fwd = [(k.decode("latin1"), v.decode("latin1")) for k, v in forward_headers(scope, ctx, drop=_WS_DROP)]
    opts = dict(additional_headers=fwd, user_agent_header=None,
                subprotocols=scope.get("subprotocols") or None, max_size=WS_MAX_MESSAGE, open_timeout=5,
                ping_interval=20, ping_timeout=20, close_timeout=5)
    try:
        if _uds:
            up = await unix_connect(_uds, uri, **opts)
        elif base.scheme == "https":
            up = await connect(uri, proxy=None, ssl=upstream_ssl_context(), **opts)   # mutual TLS / private CA
        else:
            up = await connect(uri, proxy=None, **opts)
    except (OSError, asyncio.TimeoutError, WebSocketException) as e:
        log.error("upstream websocket failed (%s)", type(e).__name__)
        return await deny(1011)
    await send({"type": "websocket.accept", "subprotocol": up.subprotocol})
    last = [time.time()]
    who = "s:" + sid if sid else ip
    reason = [1000]

    async def client_to_app():
        rate = SlidingCount(10)
        while True:
            m = await receive()
            if m["type"] != "websocket.receive":
                return
            data = m.get("bytes") if m.get("bytes") is not None else m.get("text")
            if data is None:
                continue
            size = len(data) if isinstance(data, bytes) else len(data.encode("utf-8", "surrogatepass"))
            if size > WS_MAX_MESSAGE:
                reason[0] = 1009
                return
            now = time.time()
            if rate.hit(now) > WS_RATE_MAX:
                await safe_strike(ip, 1, "websocket-flood", scope["path"], "s:" + sid if sid else None)
                reason[0] = 1008
                return
            if BAN_CACHE.get(who, 0) > now or BAN_CACHE.get(ip, 0) > now:
                reason[0] = 1008
                return
            last[0] = now
            await up.send(data)

    async def app_to_client():
        async for data in up:
            last[0] = time.time()
            await send({"type": "websocket.send", "bytes": data} if isinstance(data, bytes)
                       else {"type": "websocket.send", "text": data})
        reason[0] = 1000

    async def watchdog():
        while True:
            await asyncio.sleep(1)
            now = time.time()
            # A ban earned after the socket opened must close it even if the client stays silent and only reads
            # server pushes: client_to_app checks the ban only on an inbound frame, and app_to_client keeps the
            # idle timer alive, so otherwise a banned client keeps receiving until the session deadline.
            if BAN_CACHE.get(who, 0) > now or BAN_CACHE.get(ip, 0) > now:
                reason[0] = 1008
                return
            if now - last[0] > WS_IDLE_TIMEOUT or now >= deadline:
                reason[0] = 1000 if now >= deadline else 1001
                return

    tasks = [asyncio.ensure_future(x()) for x in (client_to_app, app_to_client, watchdog)]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        try:
            await up.close()
        except Exception as e:      # the app's side is already gone: nothing left to close
            log.debug("upstream websocket close: %s", type(e).__name__)
        await deny(reason[0])

GATE_PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>Checking your browser</title><style nonce="__N__">body{font-family:system-ui,sans-serif;max-width:32rem;
margin:4rem auto;padding:0 1rem;text-align:center;color:#222}</style></head><body>
<h1>One moment…</h1><p id="st">Checking your browser before continuing.</p>
<noscript><p>Please enable JavaScript, then reload this page.</p></noscript>
<script nonce="__N__">
const st=document.getElementById("st");
const lz=b=>{let n=0;for(const x of new Uint8Array(b)){if(x===0){n+=8;continue}return n+Math.clz32(x)-24}return n};
async function solve(c,d){const e=new TextEncoder();
for(let n=0;;n++){if(lz(await crypto.subtle.digest("SHA-256",e.encode(c+":"+n)))>=d)return String(n);}}
async function start(){
const t=await fetch("__SEC__/csrf");
if(t.ok){const j=await t.json();if(j.csrf)return;}            // returning visitor: no proof-of-work
for(let i=0;i<3;i++){
const c=await (await fetch("__SEC__/challenge")).json();
const r=await fetch("__SEC__/verify",{method:"POST",headers:{"Content-Type":"application/json"},
body:JSON.stringify({challenge:c.challenge,nonce:await solve(c.challenge,c.difficulty),env:{wd:navigator.webdriver===true,hl:/Headless/.test(navigator.userAgent)}})});
if(r.ok)return;const j=await r.json();if(!j.retry)throw 0;}
throw 0;}
start().then(()=>{
const K="fortress-loop",now=Date.now(),v=JSON.parse(sessionStorage.getItem(K)||"[]").filter(x=>now-x<20000);
if(v.length>=3){sessionStorage.removeItem(K);st.textContent="Please allow cookies for this site, then reload.";return;}
v.push(now);sessionStorage.setItem(K,JSON.stringify(v));
let to=location.href;const rd=new URLSearchParams(location.search).get("rd");       // ?rd= back to the page asked for
if(location.pathname==="__SEC__/page"&&rd){try{const u=new URL(rd,location.origin);
if(u.origin===location.origin&&!u.pathname.startsWith("__SEC__/"))to=u.href;else to="/";}catch(e){to="/";}}
location.replace(to);
}).catch(()=>{st.textContent="Verification failed. Reload the page to try again.";});
</script></body></html>""".replace("__SEC__", SEC)

async def gate_page(scope, send):
    body = GATE_PAGE.replace("__N__", scope["state"]["nonce"]).encode()
    await HTMLResponse(body, status_code=401)(scope, None, send)
