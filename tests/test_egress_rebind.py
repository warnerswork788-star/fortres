"""DNS-rebinding / TOCTOU hardening: egress.pinned_ip() resolves and validates the upstream host AT CONNECT TIME
and returns the IP to dial, so a name that rebinds to a link-local/metadata address after it was configured is
refused when the connection is actually made. Plus an end-to-end check that the gateway refuses to proxy to a
metadata upstream."""
import asyncio
import os
import socket
import subprocess
import sys
import time

import httpx
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import egress as E   # noqa: E402


def _fake_resolver(ips):
    import ipaddress

    async def _r(host, port):
        return [ipaddress.ip_address(i) for i in ips]
    return _r


@pytest.fixture(autouse=True)
def _clear():
    E._pin_cache.clear()
    yield
    E._pin_cache.clear()


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def test_literal_public_ip_is_returned():
    assert _run(E.pinned_ip("45.33.32.156", 443)) == "45.33.32.156"


def test_literal_metadata_is_blocked():
    with pytest.raises(E.EgressBlocked):
        _run(E.pinned_ip("169.254.169.254", 80))


def test_literal_mapped_v6_metadata_is_blocked():
    with pytest.raises(E.EgressBlocked):
        _run(E.pinned_ip("::ffff:169.254.169.254", 80))


def test_metadata_hostname_is_blocked():
    with pytest.raises(E.EgressBlocked):
        _run(E.pinned_ip("metadata.google.internal", 80))


def test_hostname_resolving_public_is_pinned(monkeypatch):
    monkeypatch.setattr(E, "_resolve_async", _fake_resolver(["45.33.32.9"]))
    assert _run(E.pinned_ip("backend.example", 80)) == "45.33.32.9"


def test_rebind_to_metadata_is_blocked(monkeypatch):
    # the attack: a name that (now) resolves to the metadata address must be refused at connect time
    monkeypatch.setattr(E, "_resolve_async", _fake_resolver(["169.254.169.254"]))
    with pytest.raises(E.EgressBlocked):
        _run(E.pinned_ip("evil.example", 80))


def test_mixed_answer_is_blocked(monkeypatch):
    # a resolver that returns one good and one blocked address must be refused (no cherry-picking the good one)
    monkeypatch.setattr(E, "_resolve_async", _fake_resolver(["45.33.32.9", "169.254.169.254"]))
    with pytest.raises(E.EgressBlocked):
        _run(E.pinned_ip("rebind.example", 80))


def test_unresolvable_is_blocked(monkeypatch):
    monkeypatch.setattr(E, "_resolve_async", _fake_resolver([]))
    with pytest.raises(E.EgressBlocked):
        _run(E.pinned_ip("nope.example", 80))


# ---- end-to-end: the gateway refuses to proxy to a metadata upstream (connect-time block) ----------------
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


def test_gateway_refuses_metadata_upstream():
    pg = _free_port()
    env = dict(os.environ, SERVER_SECRET="root-secret-0123456789abcdefghijklmnop", COOKIE_SECURE="false",
               ALLOWED_HOSTS="127.0.0.1", UPSTREAM_URL="http://169.254.169.254:80", GATEWAY_SECRET="g" * 32,
               STORE="memory", POW_BITS="8", LOG_LEVEL="ERROR", GATEWAY_OPEN_PATHS="/open")
    g = subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1",
                          "--port", str(pg), "--no-server-header"], cwd=ROOT, env=env)
    try:
        assert _wait(pg), "gateway did not start"
        with httpx.Client() as c:
            r = c.get("http://127.0.0.1:%d/open" % pg, headers={"host": "127.0.0.1"})
            # open path reaches the proxy, which refuses to DIAL the metadata upstream -> a 5xx, never a 200
            assert r.status_code >= 502, r.status_code
    finally:
        g.terminate()
        try:
            g.wait(5)
        except Exception:
            g.kill()


def test_resolution_is_time_bounded(monkeypatch):
    # a slow/hanging resolver must not stall the connect: the lookup times out -> no IPs -> blocked
    import asyncio as _a

    async def go():
        loop = _a.get_running_loop()

        async def _slow(*a, **k):
            await _a.sleep(1)
            return []
        monkeypatch.setattr(loop, "getaddrinfo", _slow)
        monkeypatch.setattr(E, "_RESOLVE_TIMEOUT", 0.05)
        return await E._resolve_async("slow.example", 0)
    assert _a.new_event_loop().run_until_complete(go()) == []


def test_pin_cache_is_bounded(monkeypatch):
    monkeypatch.setattr(E, "_PIN_CACHE_MAX", 5)
    E._pin_cache.clear()
    for i in range(1, 30):
        _run(E.pinned_ip("45.33.%d.%d" % (i, i), 80))        # distinct public literal IPs
    assert len(E._pin_cache) <= 5, len(E._pin_cache)
