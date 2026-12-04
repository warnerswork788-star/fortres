#!/usr/bin/env python3
"""Coverage-guided fuzzing (atheris / libFuzzer) of whole requests through Fortress in plug-in mode.

Each input becomes either a decision request from the proxy (/.fortress/auth describing any method, URI and
headers) or a request straight to Fortress (check page, challenge, verify, anything). What must hold for EVERY input:
  * the app never raises and never answers 500, and every response header is free of CR/LF/NUL
  * no request without a valid session is ever allowed (200), unless its path really is under the open path /hook
    (".." segments, encodings and the like must not count as open)
Sessions are HMAC-signed, so random input can't hold a valid one; the attack suite covers verified visitors.

    pip install atheris==3.1.0
    python fuzz/fuzz_requests.py -dict=fuzz/fortress.dict -max_total_time=300 CORPUS_DIR
A crash writes crash-<hash>; replay it with: python fuzz/fuzz_requests.py crash-<hash>
"""
import asyncio
import itertools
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
        assert hv.get(b"x-fortress-verified") == b"0", "unverified request marked verified: %r" % hv
        assert _open(uri), "request without a session allowed: %s %r (headers %r)" % (method, uri, headers)


def main():
    _lifespan()
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
