"""Gateway mode's client to your app (fortress.gateway.Upstream) when your app misbehaves: refuses connections,
hangs, closes early, sends garbage, or a pooled connection goes stale. Every failure must surface as
UpstreamError (before anything reached the visitor) or UpstreamBroke (mid-response), never hang, and never
leak a slot of the 200-request limit."""
import asyncio
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("FORTRESS_DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("ALLOWED_HOSTS", "127.0.0.1")
os.environ.setdefault("COOKIE_SECURE", "false")
sys.path.insert(0, ROOT)

import pytest  # noqa: E402

import fortress_app  # noqa: E402,F401  (loads the package the normal way)
from fortress import gateway as G  # noqa: E402

OK = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"


async def _read_head(reader):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = await reader.read(65536)
        if not chunk:
            return None
        data += chunk
    return data


def run_with_app(handler, test):
    """Start a fake app whose connections go to `handler(reader, writer, n)`, then run `test(pool)`."""
    async def main():
        count = [0]

        async def serve(r, w):
            count[0] += 1
            try:
                await handler(r, w, count[0])
            finally:
                w.close()
        srv = await asyncio.start_server(serve, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        try:
            return await test(G.Upstream("http://127.0.0.1:%d" % port), count)
        finally:
            srv.close()
    return asyncio.run(main())


async def get(pool, body=None):
    resp = await pool.request(b"GET" if body is None else b"POST", b"/x", [], body)
    data = b"".join([c async for c in resp.aiter_raw()])
    await resp.aclose()
    return resp.status_code, data


def free_slots(pool):
    return pool.sem._value


def test_normal_request_and_keepalive_reuse():
    async def app(r, w, n):
        while await _read_head(r):
            w.write(OK)
            await w.drain()

    async def test(pool, count):
        assert await get(pool) == (200, b"ok")
        assert await get(pool) == (200, b"ok")
        assert count[0] == 1 and free_slots(pool) == pool.MAX       # one connection, reused; no slot leaked
    run_with_app(app, test)


def test_overrun_backend_does_not_poison_the_pool():
    """A backend that sends a valid response PLUS extra bytes (an overrun / pipelined second response, or a
    CL/TE desync) must NOT have its connection pooled: the leftover bytes would otherwise be served to the NEXT
    request as its response -- cross-request poisoning. The next request must get its own clean response from a
    fresh connection."""
    async def app(r, w, n):
        await _read_head(r)
        if n == 1:
            # valid response, then a leftover second full response left on the wire
            w.write(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nfirst")
            w.write(b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nPOISON")
        else:
            w.write(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nclean")
        await w.drain()

    async def test(pool, count):
        assert await get(pool) == (200, b"first")
        # the poisoned connection must have been dropped, so this opens a NEW connection and gets "clean"
        assert await get(pool) == (200, b"clean")
        assert count[0] == 2 and free_slots(pool) == pool.MAX       # overrun conn not pooled; no slot leaked
    run_with_app(app, test)


def test_app_not_listening_is_an_upstream_error():
    async def main():
        s = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
        port = s.sockets[0].getsockname()[1]
        s.close()
        await s.wait_closed()
        pool = G.Upstream("http://127.0.0.1:%d" % port)
        with pytest.raises(G.UpstreamError):
            await get(pool)
        assert free_slots(pool) == pool.MAX
    asyncio.run(main())


def test_app_closing_without_answering_is_an_upstream_error():
    async def app(r, w, n):
        await _read_head(r)                       # read the request, then hang up

    async def test(pool, count):
        with pytest.raises(G.UpstreamError, match="closed"):
            await get(pool)
        assert free_slots(pool) == pool.MAX
    run_with_app(app, test)


@pytest.mark.parametrize("answer", [b"SPDY/9 nonsense\r\n\r\n", b"HTTP/1.1 200 OK\r\nbad header line\r\n\r\n"])
def test_garbage_answer_is_an_upstream_error(answer):
    async def app(r, w, n):
        await _read_head(r)
        w.write(answer)
        await w.drain()

    async def test(pool, count):
        with pytest.raises(G.UpstreamError):
            await get(pool)
        assert free_slots(pool) == pool.MAX
    run_with_app(app, test)


def test_hanging_app_times_out(monkeypatch):
    monkeypatch.setattr(G, "GATEWAY_TIMEOUT", 0.3)

    async def app(r, w, n):
        await _read_head(r)
        await asyncio.sleep(5)

    async def test(pool, count):
        with pytest.raises(G.UpstreamError) as e:
            await get(pool)
        assert e.value.timeout and free_slots(pool) == pool.MAX
    run_with_app(app, test)


def test_interim_100_continue_is_skipped():
    async def app(r, w, n):
        await _read_head(r)
        w.write(b"HTTP/1.1 100 Continue\r\n\r\n" + OK)
        await w.drain()

    async def test(pool, count):
        assert await get(pool) == (200, b"ok")
    run_with_app(app, test)


def test_app_dying_mid_body_breaks_the_response():
    async def app(r, w, n):
        await _read_head(r)
        w.write(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\npartial")
        await w.drain()

    async def test(pool, count):
        resp = await pool.request(b"GET", b"/x", [], None)
        with pytest.raises(G.UpstreamBroke):
            async for _ in resp.aiter_raw():
                pass
        await resp.aclose()
        assert free_slots(pool) == pool.MAX and pool.idle == []    # a broken connection is never reused
    run_with_app(app, test)


def test_app_stalling_mid_body_breaks_the_response(monkeypatch):
    monkeypatch.setattr(G, "GATEWAY_TIMEOUT", 0.3)

    async def app(r, w, n):
        await _read_head(r)
        w.write(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\npartial")
        await w.drain()
        await asyncio.sleep(5)

    async def test(pool, count):
        resp = await pool.request(b"GET", b"/x", [], None)
        with pytest.raises(G.UpstreamBroke):
            async for _ in resp.aiter_raw():
                pass
        await resp.aclose()
        assert free_slots(pool) == pool.MAX
    run_with_app(app, test)


def test_stale_pooled_connection_is_retried_once_on_a_new_one():
    async def app(r, w, n):
        await _read_head(r)
        w.write(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")     # keep-alive answer...
        await w.drain()
        # ...then the app closes the idle connection (as app servers do after their keep-alive timeout)

    async def test(pool, count):
        assert await get(pool) == (200, b"ok")
        await asyncio.sleep(0.05)
        pool.idle[0][1].at_eof = lambda: False          # the close hasn't been noticed yet: a truly stale socket
        pool.idle[0][2].is_closing = lambda: False
        assert await get(pool) == (200, b"ok")
        assert count[0] == 2 and free_slots(pool) == pool.MAX
    run_with_app(app, test)


def test_request_with_body_is_never_replayed():
    """A POST can't be safely sent twice: if its (reused) connection turns out stale, fail instead of retrying."""
    seen = []

    async def app(r, w, n):
        head = await _read_head(r)
        seen.append(head.split(b" ")[0])
        if n == 1:
            w.write(OK)
            await w.drain()

    async def body():
        yield b"{}"

    async def test(pool, count):
        assert await get(pool) == (200, b"ok")
        await asyncio.sleep(0.05)
        pool.idle[0][1].at_eof = lambda: False
        pool.idle[0][2].is_closing = lambda: False
        pool.idle[0][3] = __import__("time").monotonic()  # "just used", so a body may go over it
        with pytest.raises(G.UpstreamError):
            await get(pool, body())
        assert seen.count(b"POST") <= 1 and free_slots(pool) == pool.MAX
    run_with_app(app, test)


def test_all_slots_busy_times_out_instead_of_queueing_forever(monkeypatch):
    monkeypatch.setattr(G, "GATEWAY_TIMEOUT", 0.2)

    async def app(r, w, n):
        await _read_head(r)

    async def test(pool, count):
        pool.sem = asyncio.Semaphore(0)                 # every slot taken
        with pytest.raises(G.UpstreamError) as e:
            await get(pool)
        assert e.value.timeout
    run_with_app(app, test)


def test_upstream_url_path_prefix_kept():
    seen = []

    async def app(r, w, n):
        seen.append((await _read_head(r)).split(b" ")[1])
        w.write(OK)
        await w.drain()

    async def main():
        async def serve(r, w):
            await app(r, w, 1)
            w.close()
        srv = await asyncio.start_server(serve, "127.0.0.1", 0)
        pool = G.Upstream("http://127.0.0.1:%d/base/" % srv.sockets[0].getsockname()[1])
        assert await get(pool) == (200, b"ok")
        srv.close()
    asyncio.run(main())
    assert seen == [b"/base/x"]
