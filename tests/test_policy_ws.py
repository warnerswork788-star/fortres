"""Regression: the authorization policy engine is enforced on WebSocket upgrades, not only on HTTP. To isolate
policy from the session check, two paths are made OPEN (no session needed); a policy rule is attached to only one
of them. The open path with no rule connects; the open path whose rule requires a group an anonymous client
lacks is refused -- proving the WS handler runs the policy decision, not just the session gate."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
pytest.importorskip("websockets")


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


def _ws_backend(port):
    code = ("import asyncio,websockets\n"
            "async def echo(ws):\n"
            " async for m in ws:\n"
            "  await ws.send(m)\n"
            "async def main():\n"
            " async with websockets.serve(echo,'127.0.0.1',%d):\n"
            "  await asyncio.Future()\n"
            "asyncio.run(main())\n" % port)
    return subprocess.Popen([sys.executable, "-c", code])


@pytest.fixture(scope="module")
def gw():
    pb, pg = _free_port(), _free_port()
    pol = os.path.join(tempfile.mkdtemp(), "policy.json")
    with open(pol, "w") as f:
        json.dump({"rules": [{"path": "/locked", "require": {"groups": ["admins"]}}]}, f)
    backend = _ws_backend(pb)
    env = dict(os.environ, SERVER_SECRET="root-secret-0123456789abcdefghijklmnop", COOKIE_SECURE="false",
               ALLOWED_HOSTS="127.0.0.1", UPSTREAM_URL="http://127.0.0.1:%d" % pb, GATEWAY_SECRET="g" * 32,
               STORE="memory", POW_BITS="8", LOG_LEVEL="ERROR",
               GATEWAY_OPEN_PATHS="/open,/locked", POLICY_FILE=pol, POLICY_DEFAULT="allow")
    g = subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1",
                          "--port", str(pg), "--no-server-header"], cwd=ROOT, env=env)
    procs = [backend, g]
    try:
        assert _wait(pb) and _wait(pg), "servers did not start"
        time.sleep(0.4)
        yield "ws://127.0.0.1:%d" % pg
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(5)
            except Exception:
                p.kill()


def test_open_path_without_rule_connects(gw):
    import asyncio
    from websockets.asyncio.client import connect

    async def go():
        async with connect(gw + "/open", open_timeout=5) as ws:
            await ws.send("hi")
            assert await asyncio.wait_for(ws.recv(), 3) == "hi"
    asyncio.run(go())


def test_open_path_with_group_rule_is_refused_for_anonymous(gw):
    from websockets.asyncio.client import connect
    from websockets.exceptions import WebSocketException
    import asyncio

    async def go():
        # same open path treatment, but /locked carries a policy rule requiring a group this anonymous client
        # does not have -> the WS handler's policy check must refuse the upgrade.
        try:
            async with connect(gw + "/locked", open_timeout=5) as ws:
                await ws.send("hi")
                await asyncio.wait_for(ws.recv(), 3)
            pytest.fail("policy-protected WebSocket was accepted for an anonymous client")
        except (WebSocketException, OSError, asyncio.TimeoutError):
            pass
    asyncio.run(go())
