"""Readiness vs liveness: /healthz is always OK (liveness), /readyz reports store reachability (readiness) so a
load balancer / Kubernetes stops routing to an instance whose security store is down without killing it."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_security import F, client  # noqa: E402

from fortress import routes as R  # noqa: E402


def _fresh():
    R._ready_cache[0] = 0.0        # expire the 1s readiness cache so the next call re-checks the store


def test_healthz_is_unconditional_liveness():
    r = client().get("/healthz")
    assert r.status_code == 200 and r.json() == {"ok": True}


def test_readyz_ok_when_store_reachable():
    _fresh()
    r = client().get("/readyz")
    assert r.status_code == 200 and r.json() == {"ready": True}


def test_readyz_503_when_store_down(monkeypatch):
    _fresh()

    async def down(*a, **k):
        raise F.StoreDown("down")
    monkeypatch.setattr(R.store, "exists", down)
    r = client().get("/readyz")
    assert r.status_code == 503 and r.json()["ready"] is False


def test_readyz_503_when_store_times_out(monkeypatch):
    _fresh()
    import asyncio

    async def hang(*a, **k):
        await asyncio.sleep(3600)
    monkeypatch.setattr(R.store, "exists", hang)
    monkeypatch.setattr(R, "STORE_TIMEOUT", 0.05)
    r = client().get("/readyz")
    assert r.status_code == 503 and r.json()["ready"] is False


def test_readyz_result_is_cached(monkeypatch):
    _fresh()
    calls = [0]

    async def count(*a, **k):
        calls[0] += 1
    monkeypatch.setattr(R.store, "exists", count)
    client().get("/readyz")
    client().get("/readyz")
    client().get("/readyz")
    assert calls[0] == 1        # three probes, one store call (1s cache)
