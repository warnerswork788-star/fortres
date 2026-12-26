"""Fronting API / gRPC-Web / SSE services: with an API key (which bypasses the browser challenge), a
server-streaming response must pass through Fortress gateway mode UNBUFFERED -- chunks arrive at the client as
the backend emits them, not all at the end -- and a gRPC-Web-style request/response passes through intact. This
guards the streaming proxy against a future change that accidentally buffers (which would break SSE, gRPC-Web
server-streaming, and long-poll)."""
import hashlib
import os
import socket
import subprocess
import sys
import time

import httpx
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEY = "fk_" + "s" * 40                                   # matches apikeys.KEY_RE
KEYHASH = hashlib.sha256(KEY.encode()).hexdigest()


def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def _wait(port, t=12):
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close(); return True
        except OSError:
            time.sleep(0.15)
    return False


# backend: /stream emits 5 chunks 150ms apart (server-streaming); /grpc echoes the body + content-type
BACKEND = (
    "import asyncio\n"
    "async def app(scope, receive, send):\n"
    "    if scope['type'] != 'http':\n        return\n"
    "    while (await receive()).get('more_body'):\n        pass\n"
    "    path = scope['path']\n"
    "    if path == '/stream/x':\n"
    "        await send({'type':'http.response.start','status':200,"
    "'headers':[(b'content-type',b'text/event-stream')]})\n"
    "        for i in range(5):\n"
    "            await send({'type':'http.response.body','body':('data: %d\\n\\n'%i).encode(),'more_body':True})\n"
    "            await asyncio.sleep(0.15)\n"
    "        await send({'type':'http.response.body','body':b'','more_body':False})\n"
    "    else:\n"
    "        await send({'type':'http.response.start','status':200,"
    "'headers':[(b'content-type',b'application/grpc-web+proto')]})\n"
    "        await send({'type':'http.response.body','body':b'GRPCWEBOK'})\n"
)


@pytest.fixture(scope="module")
def gw():
    pb, pg = _free_port(), _free_port()
    backend = subprocess.Popen([sys.executable, "-c",
        BACKEND + "import uvicorn;uvicorn.run(app,host='127.0.0.1',port=%d,log_level='critical')" % pb])
    env = dict(os.environ, SERVER_SECRET="root-secret-0123456789abcdefghijklmnop", COOKIE_SECURE="false",
               ALLOWED_HOSTS="127.0.0.1", UPSTREAM_URL="http://127.0.0.1:%d" % pb, GATEWAY_SECRET="g" * 32,
               STORE="memory", POW_BITS="8", LOG_LEVEL="ERROR",
               API_KEYS="svc=" + KEYHASH, API_KEY_PATHS="/stream/,/grpc/")
    g = subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1",
                          "--port", str(pg), "--no-server-header"], cwd=ROOT, env=env)
    procs = [backend, g]
    try:
        assert _wait(pb) and _wait(pg), "servers did not start"
        time.sleep(0.4)
        yield "http://127.0.0.1:%d" % pg
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(5)
            except Exception:
                p.kill()


def test_server_streaming_is_not_buffered(gw):
    """Chunks must arrive spread over time (the backend spaces them 150ms apart), proving no full buffering."""
    arrivals = []
    start = time.time()
    with httpx.Client(timeout=10) as c:
        with c.stream("GET", gw + "/stream/x", headers={"x-fortress-key": KEY, "host": "127.0.0.1"}) as r:
            assert r.status_code == 200, r.status_code
            for line in r.iter_lines():
                if line.startswith("data:"):
                    arrivals.append(time.time() - start)
    assert len(arrivals) == 5, arrivals
    # if the gate buffered the whole response, all arrivals would cluster at the end; instead they are spread out
    assert arrivals[-1] - arrivals[0] > 0.4, arrivals


def test_grpc_web_request_passes_through(gw):
    with httpx.Client(timeout=10) as c:
        r = c.post(gw + "/grpc/Service/Method", headers={"x-fortress-key": KEY, "host": "127.0.0.1",
                   "content-type": "application/grpc-web+proto"}, content=b"\x00\x00\x00\x00\x03abc")
        assert r.status_code == 200
        assert r.headers.get("content-type") == "application/grpc-web+proto"
        assert r.content == b"GRPCWEBOK"


def test_api_path_without_key_is_refused_without_a_challenge_page(gw):
    with httpx.Client(timeout=10) as c:
        r = c.get(gw + "/stream/x", headers={"host": "127.0.0.1", "accept": "application/json"})
        assert r.status_code in (401, 403)
        assert "<html" not in r.text.lower()                 # an API client gets a terse status, not a PoW page
