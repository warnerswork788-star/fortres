#!/usr/bin/env python3
"""Coverage-guided fuzzing (atheris / libFuzzer) of whole requests through Fortress in plug-in mode.

Each input becomes either a decision request from the proxy (/.fortress/auth describing any method, URI and
headers) or a request straight to Fortress (check page, challenge, verify, anything). What must hold for EVERY input:
  * the app never raises and never answers 500, and every response header is free of CR/LF/NUL
  * no request without a valid session is ever allowed (200), unless its path really is under the open path /hook
    (".." segments, encodings and the like must not count as open)
  * a request is marked verified only when it carries the session the harness made, with that session's browser
  * a cross-site POST/PUT/PATCH/DELETE is never allowed outside the open path, even with a valid session (CSRF)
Sessions are HMAC-signed, so random input can't forge one. To reach the code behind the check too, the harness
solves real browser checks and the fuzzer decides per input whether to send a real session (rotated often, so
bans and per-session limits caused by earlier inputs don't hide the rest of the code).

    pip install atheris==3.1.0
    python fuzz/fuzz_requests.py -dict=fuzz/fortress.dict -max_total_time=300 CORPUS_DIR
A crash writes crash-<hash>; replay it with: python fuzz/fuzz_requests.py crash-<hash>
"""
import asyncio
import hashlib
import itertools
import json
import os
import posixpath
import sys
import tempfile
from urllib.parse import unquote

import atheris

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.update(
    SERVER_SECRET="f" * 64, FORTRESS_DATA_DIR=tempfile.mkdtemp(), COOKIE_SECURE="false", STORE="memory",
    FORWARD_AUTH="nginx", TRUSTED_PROXIES="127.0.0.1", ALLOWED_HOSTS="127.0.0.1", GATEWAY_OPEN_PATHS="/hook",
    GATEWAY_SECRET="g" * 40, POW_BITS="8", LOG_LEVEL="CRITICAL",
    # every input gets its own client address; raise the all-clients limits so coverage isn't stuck behind them
    GLOBAL_RATE_MAX="1000000000", RATE_LIMIT_MAX="1000000",
)

with atheris.instrument_imports(include=["fortress_app", "fortress"]):
    import fortress_app as F


def _no_dns(*a, **k):
    raise OSError("no DNS while fuzzing")       # crawler checks fail closed, as with a broken resolver


F.crawlers._resolve_ptr = F.crawlers._resolve_fwd = _no_dns

LOOP = asyncio.new_event_loop()
_ips = itertools.count(1)
METHODS = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE", "get", "PROPFIND", ""]
NAMES = [b"cookie", b"user-agent", b"sec-fetch-site", b"sec-fetch-mode", b"sec-fetch-dest", b"origin", b"referer",
         b"host", b"content-type", b"content-length", b"accept", b"x-forwarded-for", b"x-original-url",
         b"x-original-uri", b"x-original-method", b"x-forwarded-uri", b"x-forwarded-method", b"x-forwarded-host",
         b"upgrade", b"sec-websocket-key", b"x-csrf-token", b"authorization", b"transfer-encoding", b"x-real-ip",
         b"cf-connecting-ip", b"x-fortress-verified", b"accept-language", b"sec-ch-ua", b"forwarded"]


def _lifespan():
    started = LOOP.create_future()

    async def receive():
        if not started.done():
            return {"type": "lifespan.startup"}
        await asyncio.Event().wait()           # never shut down

    async def send(m):
        if m["type"].startswith("lifespan.startup") and not started.done():
            started.set_result(m["type"])
    LOOP.create_task(F.app({"type": "lifespan", "asgi": {"version": "3.0"}, "state": {}}, receive, send))
    assert LOOP.run_until_complete(started) == "lifespan.startup.complete"


SESSION_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36"
_session = {"left": 0}


def _direct(method, path, ip, body=b"", extra=()):
    headers = [(b"host", b"127.0.0.1"), (b"user-agent", SESSION_UA.encode()), (b"x-forwarded-for", ip.encode()),
               (b"sec-fetch-site", b"same-origin")] + list(extra)
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http",
             "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "", "headers": headers,
             "client": ("127.0.0.1", 40000), "server": ("127.0.0.1", 8000), "state": {}}
    return _call(scope, body)


def session():
    """A real session (cookie value, its address), solved like a browser would; a fresh one every 25 uses."""
    if _session["left"] <= 0:
        n = next(_ips)
        ip = "10.200.%d.%d" % (n >> 8 & 255, n & 255)
        ch = json.loads(b"".join(m.get("body", b"") for m in _direct("GET", "/.fortress/challenge", ip)))
        nonce = next(i for i in itertools.count() if int.from_bytes(hashlib.sha256(
            ("%s:%d" % (ch["challenge"], i)).encode()).digest(), "big") >> (256 - ch["difficulty"]) == 0)
        out = _direct("POST", "/.fortress/verify", ip, json.dumps({"challenge": ch["challenge"], "nonce": str(nonce)})
                      .encode(), [(b"content-type", b"application/json")])
        start = [m for m in out if m["type"] == "http.response.start"][0]
        assert start["status"] == 200, "could not make a session: %r" % out
        cookie = next(v for k, v in start["headers"] if k == b"set-cookie" and v.startswith(b"zt_clearance="))
        _session.update(left=25, cookie=cookie.split(b";")[0], ip=ip)
    _session["left"] -= 1
    return _session["cookie"], _session["ip"]


def _call(scope, body):
    sent, msgs = [False], []

    async def receive():
        if not sent[0]:
            sent[0] = True
            return {"type": "http.request", "body": body, "more_body": False}
        await asyncio.sleep(0)
        return {"type": "http.disconnect"}

    async def send(m):
        msgs.append(m)
    LOOP.run_until_complete(asyncio.wait_for(F.app(scope, receive, send), 10))
    return msgs


def _open(uri):
    """Independent of Fortress's own code: is this URI's path really under /hook?"""
    raw = uri.split("?", 1)[0]
    once = unquote(raw)
    if unquote(once) != once:                  # double encoding: a proxy might decode it again
        return False
    segs = once.split("/")
    if "." in segs or ".." in segs or "\\" in once or "//" in once:
        return False
    norm = posixpath.normpath(once)
    return norm == "/hook" or norm.startswith("/hook/")


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    decision = fdp.ConsumeBool()
    with_session = fdp.ConsumeBool()
    method = METHODS[fdp.ConsumeIntInRange(0, len(METHODS) - 1)] if fdp.ConsumeBool() else \
        fdp.ConsumeBytes(8).decode("latin-1")
    uri = fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 160)).decode("latin-1")
    headers = []
    for _ in range(fdp.ConsumeIntInRange(0, 12)):
        name = NAMES[fdp.ConsumeIntInRange(0, len(NAMES) - 1)] if fdp.ConsumeBool() else fdp.ConsumeBytes(12).lower()
        headers.append((name, fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 120))))
    body = fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 600))
    n = next(_ips)
    ip = "10.%d.%d.%d" % (n >> 16 & 255, n >> 8 & 255, n & 255)
    cookie = None
    if with_session:                           # the real browser: its session, its address, its User-Agent
        cookie, ip = session()
        headers = [(b"cookie", cookie), (b"user-agent", SESSION_UA.encode())] + headers
    if decision:                               # nginx asking about a visitor's request
        path, raw, qs = "/.fortress/auth", b"/.fortress/auth", b""
        headers += [(b"host", b"127.0.0.1"), (b"x-original-uri", uri.encode("latin-1")),
                    (b"x-original-method", method.encode("latin-1")), (b"x-forwarded-for", ip.encode())]
        method, body = "GET", b""
    else:                                      # straight to Fortress (via the proxy's /.fortress/ location)
        if not uri.startswith("/"):
            uri = "/.fortress/" + uri
        raw_s, _, qs_s = uri.partition("?")
        path, raw, qs = unquote(raw_s), raw_s.encode("latin-1"), qs_s.encode("latin-1")
        headers += [(b"x-forwarded-for", ip.encode())]
        if not any(k == b"host" for k, _ in headers):
            headers.append((b"host", b"127.0.0.1"))
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method or "GET",
             "scheme": "http", "path": path, "raw_path": raw, "query_string": qs, "root_path": "",
             "headers": headers, "client": ("127.0.0.1", 40000), "server": ("127.0.0.1", 8000), "state": {}}
    msgs = _call(scope, body)
    start = [m for m in msgs if m["type"] == "http.response.start"]
    assert len(start) == 1, "no single response start: %r" % msgs[:2]
    status = start[0]["status"]
    assert status != 500, "500 for %r" % (scope,)
    for k, v in start[0].get("headers", []):
        assert not any(c in k + v for c in (b"\r", b"\n", b"\0")), "header injection: %r: %r" % (k, v)
    if decision and status == 200:
        hv = dict(start[0]["headers"])
        verified = hv.get(b"x-fortress-verified")
        assert verified in (b"0", b"1"), "bad verified flag: %r" % hv
        if verified == b"1":
            uas = [v for k, v in headers if k == b"user-agent"]
            assert cookie is not None and uas == [SESSION_UA.encode()], \
                "marked verified without the real session and browser: %r" % (headers,)
        else:
            assert _open(uri), "request without a session allowed: %s %r (headers %r)" % (method, uri, headers)
        sites = [v.strip().lower() for k, v in headers if k == b"sec-fetch-site"]
        if sites == [b"cross-site"] and method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
            assert _open(uri), "cross-site %s allowed: %r" % (method, uri)


def main():
    _lifespan()
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
