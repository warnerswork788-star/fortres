"""Egress screening sidecar: a tiny forward proxy that refuses SSRF targets before connecting.

Point any client's proxy settings at this process and every outbound destination is screened through
``fortress.ssrfguard`` first, so a compromised or tricked app cannot reach cloud-metadata / link-local addresses
(or anything outside an optional allowlist). Both HTTPS (via CONNECT tunnels) and plain-HTTP (absolute-form
requests) are screened; the destination is checked *before* any socket to it is opened.

    fortress egress-proxy [--host 127.0.0.1] [--port 8088] [--allow api.acme.com,10.0.0.0/8]

    HTTPS_PROXY=http://127.0.0.1:8088 curl https://example.com/         # allowed -> tunneled
    HTTPS_PROXY=http://127.0.0.1:8088 curl https://169.254.169.254/     # 403, never connects

If --allow is omitted the EGRESS_ALLOW environment variable (comma-separated) is used; with neither, only the
always-blocked metadata/link-local set is refused. This screens *destinations*; it is not an authenticating proxy
-- run it bound to localhost or an internal interface next to the workload it protects.
"""
import argparse
import asyncio
import os
import sys
from urllib.parse import urlsplit

from fortress import ssrfguard

_HOP = {"proxy-connection", "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
        "te", "trailers", "transfer-encoding", "upgrade"}


def _allowlist(arg):
    src = arg if arg is not None else os.environ.get("EGRESS_ALLOW", "")
    return [x.strip() for x in src.split(",") if x.strip()]


async def _reply(w, code, text):
    try:
        w.write(("HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s"
                 % (code, text, len(text), text)).encode("latin1", "replace"))
        await w.drain()
    except OSError:
        pass
    _close(w)


def _close(w):
    try:
        w.close()
    except OSError:
        pass


async def _pump(r, w):
    try:
        while True:
            b = await r.read(65536)
            if not b:
                break
            w.write(b)
            await w.drain()
    except (OSError, asyncio.CancelledError):
        pass
    finally:
        _close(w)


class Proxy:
    def __init__(self, allow):
        self.allow = allow

    async def handle(self, creader, cwriter):
        try:
            line = await asyncio.wait_for(creader.readline(), 30)
            if not line:
                return _close(cwriter)
            parts = line.decode("latin1").split()
            if len(parts) < 2:
                return await _reply(cwriter, 400, "Bad Request")
            method, target = parts[0].upper(), parts[1]
            headers = []
            while True:
                h = await asyncio.wait_for(creader.readline(), 30)
                if h in (b"\r\n", b"\n", b""):
                    break
                headers.append(h)
            if method == "CONNECT":
                await self._connect(creader, cwriter, target)
            else:
                await self._forward(creader, cwriter, method, target, headers)
        except (asyncio.TimeoutError, OSError, ValueError):
            _close(cwriter)

    async def _connect(self, creader, cwriter, target):
        host, _, port = target.partition(":")
        host = host.strip("[]")
        try:
            port = int(port or "443")
        except ValueError:
            return await _reply(cwriter, 400, "Bad Request")
        ok, why = ssrfguard.check("https://%s:%d/" % (host, port), self.allow)
        if not ok:
            return await _reply(cwriter, 403, "Forbidden (egress): " + why)
        try:
            ureader, uwriter = await asyncio.wait_for(asyncio.open_connection(host, port), 10)
        except (OSError, asyncio.TimeoutError):
            return await _reply(cwriter, 502, "Bad Gateway")
        cwriter.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await cwriter.drain()
        await asyncio.gather(_pump(creader, uwriter), _pump(ureader, cwriter))

    async def _forward(self, creader, cwriter, method, target, headers):
        u = urlsplit(target)
        host, port = u.hostname, (u.port or 80)
        if not host:
            return await _reply(cwriter, 400, "Bad Request")
        ok, why = ssrfguard.check(target, self.allow)
        if not ok:
            return await _reply(cwriter, 403, "Forbidden (egress): " + why)
        path = (u.path or "/") + (("?" + u.query) if u.query else "")
        clen = 0
        kept = []
        for h in headers:
            name = h.split(b":", 1)[0].strip().lower().decode("latin1", "replace")
            if name in _HOP:
                continue
            if name == "content-length":
                try:
                    clen = int(h.split(b":", 1)[1].strip())
                except ValueError:
                    clen = 0
            kept.append(h)
        body = await creader.readexactly(clen) if clen > 0 else b""
        try:
            ureader, uwriter = await asyncio.wait_for(asyncio.open_connection(host, port), 10)
        except (OSError, asyncio.TimeoutError):
            return await _reply(cwriter, 502, "Bad Gateway")
        req = ("%s %s HTTP/1.1\r\n" % (method, path)).encode("latin1") + b"".join(kept) + b"Connection: close\r\n\r\n"
        uwriter.write(req + body)
        await uwriter.drain()
        await _pump(ureader, cwriter)
        _close(uwriter)


async def _serve(host, port, allow):
    proxy = Proxy(allow)
    server = await asyncio.start_server(proxy.handle, host, port)
    sys.stderr.write("egress-proxy screening on %s:%d (allow=%s)\n" % (host, port, allow or "metadata-only"))
    async with server:
        await server.serve_forever()


def main(argv):
    ap = argparse.ArgumentParser(prog="fortress egress-proxy", add_help=True)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8088)
    ap.add_argument("--allow", default=None, help="comma-separated hosts/CIDRs (else $EGRESS_ALLOW)")
    args = ap.parse_args(argv)
    try:
        asyncio.run(_serve(args.host, args.port, _allowlist(args.allow)))
    except KeyboardInterrupt:
        pass
    return 0
