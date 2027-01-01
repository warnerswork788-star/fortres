"""Cross-backend store PARITY. The gate's safety (rate limits, bans, replay guards, DPoP/OIDC single-use,
tenant epochs) depends on Memory/SQLite/Redis behaving IDENTICALLY for the primitives the gate calls. This runs
ONE spec against every backend available in the process (Memory and SQLite always; Redis when REDIS_URL is
reachable), so the three can't silently drift -- especially `claim`/`add` single-use and `multi` atomicity, which
are the ones a desync would turn into an auth bypass. It also checks the same spec THROUGH the Guarded breaker,
and that a failing backend raises StoreDown identically regardless of which backend is wrapped.
"""
import asyncio
import os
import sys
import tempfile
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import stores   # noqa: E402


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def _redis_ok(url):
    try:
        import redis   # noqa: F401
    except ImportError:
        return False
    try:
        import redis as _r
        c = _r.from_url(url)
        c.ping()
        c.close()
        return True
    except Exception:   # noqa: BLE001 - any connection error = backend unavailable, skip
        return False


_TMP = []


def _make(kind):
    """Build a fresh backend, or skip the parametrization if it isn't available here."""
    if kind == "memory":
        return stores.MemoryStore()
    if kind == "sqlite":
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        _TMP.append(path)
        return stores.SqliteStore(path)
    if kind == "redis":
        url = os.getenv("REDIS_URL")
        if not url or not _redis_ok(url):
            pytest.skip("Redis not reachable (set REDIS_URL to include it in parity)")
        return stores.RedisStore(url)
    raise AssertionError(kind)


BACKENDS = ["memory", "sqlite", "redis"]


def _ns():
    return "parity:%d:%d:" % (os.getpid(), time.time_ns())


@pytest.mark.parametrize("kind", BACKENDS)
def test_core_primitive_parity(kind):
    s = _make(kind)
    p = _ns()

    async def spec():
        # get on an absent key is 0, never None/KeyError
        assert await s.get(p + "absent") == 0
        assert await s.exists(p + "absent") is False

        # set(key, ttl) -> value 1, present
        await s.set(p + "a", 30)
        assert await s.get(p + "a") == 1
        assert await s.exists(p + "a") is True

        # incr accumulates and honours `amount`; a first incr starts from the amount
        assert await s.incr(p + "c", 30) == 1
        assert await s.incr(p + "c", 30) == 2
        assert await s.incr(p + "c", 30, 5) == 7
        assert await s.get(p + "c") == 7

        # add() is single-use (replay guard): first True, second False until deleted
        assert await s.add(p + "r", 30) is True
        assert await s.add(p + "r", 30) is False
        await s.delete(p + "r")
        assert await s.add(p + "r", 30) is True

        # claim() is set-if-absent WITH a value: the first caller's value sticks for everyone
        assert await s.claim(p + "k", 111, 30) == 111
        assert await s.claim(p + "k", 222, 30) == 111
        assert await s.claim(p + "k", 333, 30) == 111

        # take() is an atomic single-use CONSUME: present -> True and gone; a repeat -> False; absent -> False
        await s.set(p + "t", 30)
        assert await s.take(p + "t") is True
        assert await s.take(p + "t") is False
        assert await s.exists(p + "t") is False
        assert await s.take(p + "absent") is False

        # multi(): ("x",key)->bool exists, ("g",key)->int value, ("i",key,ttl,amount)->int incr, in order
        out = await s.multi([("x", p + "a"), ("x", p + "absent"), ("g", p + "c"), ("i", p + "m", 30, 3)])
        assert out[0] is True and out[1] is False and out[2] == 7 and out[3] == 3
        assert await s.get(p + "m") == 3        # the multi incr actually persisted

        # scan returns live keys under the prefix with a positive ttl
        found = {k for k, _ttl in await s.scan(p)}
        assert (p + "a") in found and (p + "k") in found
    try:
        _run(spec())
    finally:
        _run(_cleanup(s, p))


@pytest.mark.parametrize("kind", BACKENDS)
def test_ttl_expiry_parity(kind):
    s = _make(kind)
    p = _ns()

    async def spec():
        await s.set(p + "e", 1)
        assert await s.exists(p + "e") is True
        assert await s.add(p + "re", 1) is True
        await asyncio.sleep(1.3)
        # after the ttl, the key is gone, the counter reads 0, and the replay mark frees up again
        assert await s.exists(p + "e") is False
        assert await s.get(p + "e") == 0
        assert await s.add(p + "re", 30) is True
        assert await s.take(p + "e") is False       # take on an expired key counts as already gone
    try:
        _run(spec())
    finally:
        _run(_cleanup(s, p))


@pytest.mark.parametrize("kind", BACKENDS)
def test_take_atomic_single_use_under_concurrency(kind):
    """take() must be an ATOMIC consume on every backend: N concurrent takes of one live key yield EXACTLY ONE
    winner. This is the invariant the WebAuthn challenge single-use now relies on -- exists()+delete() did NOT
    hold it (all N could pass exists() before any delete() ran), which let a replayed assertion be accepted
    more than once under a race."""
    s = _make(kind)
    p = _ns()

    async def spec():
        await s.set(p + "once", 30)
        res = await asyncio.gather(*[s.take(p + "once") for _ in range(16)])
        assert sum(1 for r in res if r) == 1, res
        assert await s.exists(p + "once") is False
    try:
        _run(spec())
    finally:
        _run(_cleanup(s, p))


@pytest.mark.parametrize("kind", BACKENDS)
def test_parity_through_guarded_breaker(kind):
    """The same single-use semantics must hold when the backend is behind Guarded (the production wrapper)."""
    g = stores.Guarded(_make(kind))
    p = _ns()

    async def spec():
        assert await g.add(p + "x", 30) is True
        assert await g.add(p + "x", 30) is False            # single-use survives the wrapper
        assert await g.claim(p + "c", 7, 30) == 7
        assert await g.claim(p + "c", 9, 30) == 7
        assert await g.incr(p + "i", 30) == 1 and await g.incr(p + "i", 30) == 2
        await g.set(p + "t", 30)
        assert await g.take(p + "t") is True and await g.take(p + "t") is False   # atomic consume via the wrapper
    try:
        _run(spec())
    finally:
        _run(_cleanup(g, p))


def test_guarded_raises_storedown_identically():
    """A backend whose calls fail must surface as StoreDown through Guarded, the same for any backend."""
    class _Dead:
        async def add(self, *a):
            raise RuntimeError("backend down")
    g = stores.Guarded(_Dead())
    with pytest.raises(stores.StoreDown):
        _run(g.add("k", 30))


async def _cleanup(s, prefix):
    try:
        for k, _ in await s.scan(prefix, limit=10000):
            await s.delete(k)
    except Exception:   # noqa: BLE001 - best-effort teardown
        pass


def teardown_module(_m):
    for path in _TMP:
        try:
            os.unlink(path)
        except OSError:
            pass
