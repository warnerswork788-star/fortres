"""Property-based fuzzing of the BACKEND -> Fortress direction (gateway mode): feed arbitrary / adversarial HTTP
responses from the upstream through the real Upstream keep-alive client and assert the invariants that the
backend-direction bugs (pool poisoning, CL/TE hang) violated:

  * request 1 (arbitrary backend response) either returns cleanly or raises UpstreamError/UpstreamBroke --
    never any other exception, and never HANGS (bounded by a hard asyncio timeout);
  * request 2 on the SAME pool (a clean, known backend response) is ALWAYS served its own clean bytes --
    never poisoned by whatever request 1's backend left on the wire.

This is the span that manual probing just found two real bugs in; fuzzing it broadly guards the fixes.
"""
import asyncio
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("FORTRESS_DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("ALLOWED_HOSTS", "127.0.0.1")
os.environ.setdefault("COOKIE_SECURE", "false")
os.environ.setdefault("GATEWAY_TIMEOUT", "2")        # keep the hang-guard fast
sys.path.insert(0, ROOT)

import fortress_app  # noqa: E402,F401
from fortress import gateway as G  # noqa: E402
from hypothesis import given, settings, strategies as st, HealthCheck  # noqa: E402

settings.register_profile("default", max_examples=1500, deadline=None,
                          suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture])
settings.register_profile("deep", max_examples=20000, deadline=None,
                          suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture])
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "default"))

CLEAN = b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nclean"


# A strategy that builds plausible-but-adversarial raw HTTP/1.1 responses: random status, header pile-ups,
# CL/TE combinations, chunked bodies with odd sizes, and -- the poisoning vector -- arbitrary trailing bytes.
def _resp():
    status = st.sampled_from([b"200 OK", b"204 No Content", b"301 Moved", b"500 Err", b"100 Continue", b"999 X"])
    hdr = st.sampled_from([b"content-length: 5", b"content-length: 0", b"content-length: 999",
                           b"transfer-encoding: chunked", b"content-length: 3\r\ntransfer-encoding: chunked",
                           b"content-type: text/plain", b"set-cookie: __Host-zt_clearance=forged",
                           b"x-evil: a", b"connection: keep-alive"])
    body = st.sampled_from([b"clean", b"", b"hi", b"0\r\n\r\n", b"2\r\nhi\r\n0\r\n\r\n", b"xxxxx",
                            b"5\r\nclean\r\n0\r\n\r\n", b"deadbeef"])
    trailing = st.sampled_from([b"", b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nPOISON", b"garbage",
                                b"\r\n\r\n", b"HTTP/1.1 500\r\n\r\n"])
    return st.builds(
        lambda s, hs, b, t: b"HTTP/1.1 " + s + b"\r\n" + b"\r\n".join(hs) + b"\r\n\r\n" + b + t,
        status, st.lists(hdr, max_size=4), body, trailing)


@settings()
@given(resp=st.one_of(_resp(), st.binary(max_size=300)))
def test_arbitrary_backend_response_never_poisons_or_hangs(resp):
    async def main():
        count = [0]

        async def serve(r, w):
            count[0] += 1
            n = count[0]
            try:
                # read the request head
                data = b""
                while b"\r\n\r\n" not in data:
                    c = await asyncio.wait_for(r.read(65536), 2)
                    if not c:
                        return
                    data += c
                w.write(resp if n == 1 else CLEAN)
                await w.drain()
            except (asyncio.TimeoutError, ConnectionError, OSError):
                pass
            finally:
                w.close()

        srv = await asyncio.start_server(serve, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        pool = G.Upstream("http://127.0.0.1:%d" % port)

        async def one():
            r = await pool.request(b"GET", b"/x", [], None)
            body = b"".join([c async for c in r.aiter_raw()])
            await r.aclose()
            return r.status_code, body

        try:
            # request 1: arbitrary backend response. Only UpstreamError/UpstreamBroke are allowed to escape;
            # anything else (or a hang beyond the timeout) is a bug.
            try:
                await asyncio.wait_for(one(), 5)
            except (G.UpstreamError, G.UpstreamBroke):
                pass
            # request 2: a clean backend response must come back clean, never poisoned by request 1's leftovers.
            try:
                s2, b2 = await asyncio.wait_for(one(), 5)
                assert b"POISON" not in b2 and b"garbage" not in b2, ("poisoned follow-up", resp, b2)
                if b2:
                    assert b2 == b"clean", ("wrong follow-up body", resp, b2)
            except (G.UpstreamError, G.UpstreamBroke):
                pass   # a dropped stale connection surfacing as an error is fine; a POISON leak is not
        finally:
            srv.close()

    asyncio.run(asyncio.wait_for(main(), 20))
