"""The egress screening sidecar (tools/egress_proxy.py): it refuses SSRF targets BEFORE opening any socket, for
both CONNECT tunnels and absolute-form HTTP, and tunnels/forwards allowed destinations."""
import asyncio
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tools.egress_proxy import Proxy   # noqa: E402


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


async def _proxy(allow=()):
    p = Proxy(list(allow))
    srv = await asyncio.start_server(p.handle, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


async def _echo():
    async def cb(r, w):
        while True:
            b = await r.read(4096)
            if not b:
                break
            w.write(b)
            await w.drain()
        w.close()
    srv = await asyncio.start_server(cb, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


async def _http(body=b"hi"):
    async def cb(r, w):
        await r.readuntil(b"\r\n\r\n")
        w.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
        await w.drain()
        w.close()
    srv = await asyncio.start_server(cb, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


def test_connect_metadata_is_refused():
    async def go():
        srv, port = await _proxy()
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(b"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: x\r\n\r\n")
        await w.drain()
        line = await asyncio.wait_for(r.readline(), 5)
        w.close()
        srv.close()
        await srv.wait_closed()
        return line
    assert run(go()).startswith(b"HTTP/1.1 403")


def test_connect_allowed_tunnels_bytes():
    async def go():
        esrv, eport = await _echo()
        srv, port = await _proxy()
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(("CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n" % eport).encode())
        await w.drain()
        status = await asyncio.wait_for(r.readline(), 5)   # HTTP/1.1 200 Connection established
        await r.readline()                                 # blank line ending the proxy response
        w.write(b"ping")
        await w.drain()
        echo = await asyncio.wait_for(r.readexactly(4), 5)
        w.close()
        for sv in (srv, esrv):
            sv.close()
            await sv.wait_closed()
        return status, echo
    status, echo = run(go())
    assert status.startswith(b"HTTP/1.1 200") and echo == b"ping"


def test_http_absolute_form_metadata_is_refused():
    async def go():
        srv, port = await _proxy()
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(b"GET http://169.254.169.254/ HTTP/1.1\r\nHost: x\r\n\r\n")
        await w.drain()
        line = await asyncio.wait_for(r.readline(), 5)
        w.close()
        srv.close()
        await srv.wait_closed()
        return line
    assert run(go()).startswith(b"HTTP/1.1 403")


def test_http_absolute_form_allowed_is_forwarded():
    async def go():
        hsrv, hport = await _http(b"hi")
        srv, port = await _proxy()
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(("GET http://127.0.0.1:%d/ HTTP/1.1\r\nHost: x\r\n\r\n" % hport).encode())
        await w.drain()
        data = await asyncio.wait_for(r.read(4096), 5)
        w.close()
        for sv in (srv, hsrv):
            sv.close()
            await sv.wait_closed()
        return data
    data = run(go())
    assert b"200 OK" in data and data.rstrip().endswith(b"hi")
