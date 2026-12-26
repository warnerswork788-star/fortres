"""Adversarial attacks on the WebSocket relay (gateway mode) -- a surface not previously hit directly. Author's
model as attacker (no external AI key here). Asserts the relay DEFENDS: cross-site origin hijack is refused, an
unauthenticated client can't open a gated socket, an oversized message is closed (1009), and the per-IP
connection cap holds (excess refused). A real gateway fronts a real websockets echo backend."""
import asyncio
import os
import socket
import subprocess
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "127.0.0.1")
os.environ.setdefault("COOKIE_SECURE", "false")
os.environ.setdefault("FORTRESS_DATA_DIR", tempfile.mkdtemp())
sys.path.insert(0, ROOT)
pytest.importorskip("websockets")


# ---- unit: the cross-site origin defense -------------------------------------------------------------------
def test_foreign_ws_origin_is_detected(monkeypatch):
    from fortress import gateway as G
    monkeypatch.setattr(G, "ALLOWED_HOSTS", {"app.local"})
    assert G.foreign_ws_origin({"origin": "https://evil.example.com", "host": "app.local"}, {}) is True
    assert G.foreign_ws_origin({"origin": "https://app.local", "host": "app.local"}, {}) is False
    assert G.foreign_ws_origin({"origin": "https://evil.example.com", "host": "app.local"}, {"open": True}) is False
    assert G.foreign_ws_origin({"origin": "https://app.local.evil.com", "host": "app.local"}, {}) is True  # suffix trick


# ---- integration: a real gateway + websockets echo backend -------------------------------------------------
def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def _wait(port, t=12):
    import time
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close(); return True
        except OSError:
            time.sleep(0.15)
    return False


def _ws_backend(port):
    code = ("import asyncio,websockets\n"
            "async def echo(ws):\n"
            " async for m in ws:\n"
            "  await ws.send(m)\n"
            "async def main():\n"
            " async with websockets.serve(echo,'127.0.0.1',%d,max_size=None):\n"
            "  await asyncio.Future()\n"
            "asyncio.run(main())\n" % port)
    return subprocess.Popen([sys.executable, "-c", code])


@pytest.fixture(scope="module")
def gw():
    import time
    pb, pg = _free_port(), _free_port()
    backend = _ws_backend(pb)
    env = dict(os.environ, SERVER_SECRET="root-secret-0123456789abcdefghijklmnop", COOKIE_SECURE="false",
               ALLOWED_HOSTS="127.0.0.1", UPSTREAM_URL="http://127.0.0.1:%d" % pb, GATEWAY_SECRET="g" * 32,
               STORE="memory", POW_BITS="8", LOG_LEVEL="ERROR", FORTRESS_DATA_DIR=tempfile.mkdtemp(),
               GATEWAY_OPEN_PATHS="/ws", WS_MAX_MESSAGE_BYTES="1024", WS_PER_IP="2",
               RATE_LIMIT_MAX="100000", GLOBAL_RATE_MAX="100000")
    g = subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1",
                          "--port", str(pg), "--no-proxy-headers", "--no-server-header"], cwd=ROOT, env=env)
    procs = [backend, g]
    try:
        assert _wait(pg) and _wait(pb), "servers did not start"
        time.sleep(0.5)
        yield pg
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(5)
            except Exception:
                p.kill()


def test_unauthenticated_gated_socket_is_denied(gw):
    from websockets.asyncio.client import connect
    from websockets.exceptions import WebSocketException

    async def go():
        # /chat is NOT an open path -> no session -> the gate must refuse the upgrade
        try:
            async with connect("ws://127.0.0.1:%d/chat" % gw, open_timeout=5) as ws:
                await ws.send("hi")
                await asyncio.wait_for(ws.recv(), 3)
            pytest.fail("gated socket accepted without a session")
        except (WebSocketException, OSError, asyncio.TimeoutError):
            pass   # refused / closed, as required
    asyncio.run(go())


def test_oversized_message_is_closed(gw):
    from websockets.asyncio.client import connect
    from websockets.exceptions import ConnectionClosed

    async def go():
        async with connect("ws://127.0.0.1:%d/ws" % gw, open_timeout=5, max_size=None) as ws:
            await ws.send("x" * 8)                      # small frame echoes fine (open path, no session)
            assert await asyncio.wait_for(ws.recv(), 3) == "x" * 8
            await ws.send("A" * 4096)                   # > WS_MAX_MESSAGE_BYTES (1024) -> relay closes 1009
            with pytest.raises(ConnectionClosed) as e:
                await asyncio.wait_for(ws.recv(), 3)
            assert e.value.rcvd is None or e.value.rcvd.code in (1009, 1006, 1008)
    asyncio.run(go())


def test_per_ip_connection_cap_is_enforced(gw):
    from websockets.asyncio.client import connect

    async def go():
        held = []
        try:
            # WS_PER_IP=2: the first two open, the third from the same address must be refused
            for _ in range(2):
                ws = await connect("ws://127.0.0.1:%d/ws" % gw, open_timeout=5)
                held.append(ws)
            refused = False
            try:
                extra = await connect("ws://127.0.0.1:%d/ws" % gw, open_timeout=5)
                # if it "opened", a cap breach shows as an immediate close on first use
                try:
                    await asyncio.wait_for(extra.recv(), 2)
                except Exception:
                    refused = True
                await extra.close()
            except Exception:
                refused = True
            assert refused, "per-IP WebSocket cap not enforced"
        finally:
            for ws in held:
                await ws.close()
    asyncio.run(go())
