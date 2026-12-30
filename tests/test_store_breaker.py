"""Store circuit breaker: after STORE_CB_FAILS consecutive failures a worker short-circuits store calls for a
cooldown (fast StoreDown, no STORE_TIMEOUT wait, no hammering the dead backend), then a probe after the cooldown
closes it on first success. This is the degrade-safe path that stops a Redis blip becoming a thundering herd."""
import asyncio
import os
import sys
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import stores   # noqa: E402


class _Flaky:
    """A store backend whose calls fail (or hang) on demand, to drive the breaker."""
    def __init__(self):
        self.mode = "ok"            # ok | fail | hang
        self.calls = 0

    async def exists(self, key):
        self.calls += 1
        if self.mode == "fail":
            raise RuntimeError("backend down")
        if self.mode == "hang":
            await asyncio.sleep(60)
        return True


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def _fresh(monkeypatch, fails=3, cooldown=0.3):
    monkeypatch.setattr(stores, "STORE_CB_FAILS", fails)
    monkeypatch.setattr(stores, "STORE_CB_COOLDOWN", cooldown)
    inner = _Flaky()
    return stores.Guarded(inner), inner


def test_trips_open_after_threshold_then_short_circuits(monkeypatch):
    g, inner = _fresh(monkeypatch, fails=3, cooldown=5)
    inner.mode = "fail"

    async def go():
        for _ in range(3):                          # three real failures trip the breaker
            with pytest.raises(stores.StoreDown):
                await g.exists("k")
        assert g.breaker_state() == "open"
        before = inner.calls
        # now OPEN: further calls short-circuit WITHOUT reaching the backend
        for _ in range(10):
            with pytest.raises(stores.StoreDown):
                await g.exists("k")
        assert inner.calls == before                # backend was not hit while open
    _run(go())


def test_short_circuit_is_fast_not_timeout(monkeypatch):
    # a hanging backend trips the breaker via STORE_TIMEOUT; once open, calls return immediately (no 2s wait)
    monkeypatch.setattr(stores, "STORE_TIMEOUT", 0.2)
    g, inner = _fresh(monkeypatch, fails=2, cooldown=5)
    inner.mode = "hang"

    async def go():
        for _ in range(2):
            with pytest.raises(stores.StoreDown):
                await g.exists("k")
        assert g.breaker_state() == "open"
        t0 = time.monotonic()
        with pytest.raises(stores.StoreDown):
            await g.exists("k")
        assert (time.monotonic() - t0) < 0.1        # short-circuited, did not wait the 0.2s timeout
    _run(go())


def test_recovers_after_cooldown_probe(monkeypatch):
    g, inner = _fresh(monkeypatch, fails=2, cooldown=0.3)
    inner.mode = "fail"

    async def go():
        for _ in range(2):
            with pytest.raises(stores.StoreDown):
                await g.exists("k")
        assert g.breaker_state() == "open"
        await asyncio.sleep(0.35)                   # cooldown elapses -> half-open
        assert g.breaker_state() == "half-open"
        inner.mode = "ok"                           # backend recovers; the probe succeeds and closes the breaker
        assert await g.exists("k") is True
        assert g.breaker_state() == "closed"
    _run(go())


def test_disabled_breaker_never_opens(monkeypatch):
    g, inner = _fresh(monkeypatch, fails=0, cooldown=5)   # 0 disables
    inner.mode = "fail"

    async def go():
        for _ in range(20):
            with pytest.raises(stores.StoreDown):
                await g.exists("k")
        assert g.breaker_state() == "closed"
        assert inner.calls == 20                    # every call reached the backend (no short-circuit)
    _run(go())


def test_half_open_is_single_flight(monkeypatch):
    """v32: at half-open exactly ONE call probes the backend; every concurrent call short-circuits until the probe
    resolves. (v31 let every concurrent request through, so each cooldown ended in a burst of full timeouts.)"""
    monkeypatch.setattr(stores, "STORE_TIMEOUT", 0.2)
    g, inner = _fresh(monkeypatch, fails=2, cooldown=0.3)
    inner.mode = "hang"

    async def one():
        t = time.monotonic()
        try:
            await g.exists("k")
        except stores.StoreDown:
            pass
        return time.monotonic() - t

    async def go():
        for _ in range(2):
            await one()
        await asyncio.sleep(0.35)                       # cooldown over -> half-open
        assert g.breaker_state() == "half-open"
        inner.calls = 0
        durations = await asyncio.gather(*[one() for _ in range(200)])
        assert inner.calls == 1                         # exactly one probe reached the dead backend
        assert sum(d > 0.15 for d in durations) == 1    # only the probe waited the timeout; the rest were instant
        assert g.breaker_state() == "open"              # the failed probe re-opened the breaker
    _run(go())


def test_successful_probe_under_load_closes_breaker(monkeypatch):
    g, inner = _fresh(monkeypatch, fails=2, cooldown=0.2)
    inner.mode = "fail"

    async def go():
        for _ in range(2):
            with pytest.raises(stores.StoreDown):
                await g.exists("k")
        await asyncio.sleep(0.25)
        inner.mode = "ok"                               # backend recovered
        res = await asyncio.gather(*[g.exists("k") for _ in range(50)], return_exceptions=True)
        assert sum(r is True for r in res) >= 1         # the probe (at least) got through
        assert g.breaker_state() == "closed"
        assert await g.exists("k") is True              # and normal traffic flows again
    _run(go())
