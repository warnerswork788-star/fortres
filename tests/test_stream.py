"""Per-stream abuse controls for SSE / gRPC (fortress/stream.py): classify, concurrency cap, and the guard's
idle-timeout / byte-cap / duration enforcement."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import stream as S   # noqa: E402


def _run(coro):
    import asyncio
    return asyncio.new_event_loop().run_until_complete(coro)


async def _collect(aiter):
    return [c async for c in aiter]


async def _emit(chunks, delay=0.0):
    import asyncio
    for c in chunks:
        if delay:
            await asyncio.sleep(delay)
        yield c


# ---- classify ---------------------------------------------------------------------------------------------
def test_classify():
    assert S.classify([(b"content-type", b"text/event-stream")]) == "sse"
    assert S.classify([(b"Content-Type", b"text/event-stream; charset=utf-8")]) == "sse"
    assert S.classify([(b"content-type", b"application/grpc")]) == "grpc"
    assert S.classify([(b"content-type", b"application/grpc-web+proto")]) == "grpc"
    assert S.classify([(b"content-type", b"application/json")]) is None
    assert S.classify([(b"x", b"y")]) is None


# ---- concurrency cap --------------------------------------------------------------------------------------
def test_concurrency_cap(monkeypatch):
    monkeypatch.setattr(S, "STREAM_CONCURRENCY_MAX", 2)
    S._active.clear()
    assert S.acquire("sid1") and S.acquire("sid1")      # two slots
    assert S.acquire("sid1") is False                   # third refused
    assert S.acquire("sid2") is True                    # a different identity is independent
    S.release("sid1")
    assert S.acquire("sid1") is True                    # a freed slot is reusable
    assert S.active_total() == 3


def test_concurrency_off_is_unlimited(monkeypatch):
    monkeypatch.setattr(S, "STREAM_CONCURRENCY_MAX", 0)
    S._active.clear()
    assert all(S.acquire("x") for _ in range(1000))
    assert S.active_total() == 0                         # off => not even counted
    assert S.concurrency_enabled() is False


# ---- guard: idle / bytes / duration / passthrough ---------------------------------------------------------
def test_guard_passthrough_when_within_limits(monkeypatch):
    monkeypatch.setattr(S, "STREAM_IDLE_TIMEOUT", 0)
    monkeypatch.setattr(S, "STREAM_MAX_BYTES", 0)
    monkeypatch.setattr(S, "STREAM_MAX_DURATION", 0)
    out = _run(_collect(S.guard(_emit([b"a", b"b", b"c"]), "sse")))
    assert out == [b"a", b"b", b"c"]


def test_guard_idle_timeout_closes(monkeypatch):
    monkeypatch.setattr(S, "STREAM_IDLE_TIMEOUT", 0.1)   # float ok for wait_for
    monkeypatch.setattr(S, "STREAM_MAX_BYTES", 0)
    monkeypatch.setattr(S, "STREAM_MAX_DURATION", 0)
    # first chunk only arrives after 0.3s > 0.1s idle -> guard closes with nothing relayed
    out = _run(_collect(S.guard(_emit([b"late"], delay=0.3), "grpc")))
    assert out == []


def test_guard_byte_cap_stops(monkeypatch):
    monkeypatch.setattr(S, "STREAM_IDLE_TIMEOUT", 0)
    monkeypatch.setattr(S, "STREAM_MAX_BYTES", 250)
    monkeypatch.setattr(S, "STREAM_MAX_DURATION", 0)
    out = _run(_collect(S.guard(_emit([b"x" * 100, b"x" * 100, b"x" * 100]), "sse")))
    assert out == [b"x" * 100, b"x" * 100]               # 3rd would cross 250 -> dropped, stream ends


def test_guard_duration_cap_stops(monkeypatch):
    monkeypatch.setattr(S, "STREAM_IDLE_TIMEOUT", 0)
    monkeypatch.setattr(S, "STREAM_MAX_BYTES", 0)
    monkeypatch.setattr(S, "STREAM_MAX_DURATION", 1)
    clock = [0.0]
    monkeypatch.setattr(S.time, "monotonic", lambda: clock[0])

    async def _ticking():
        for c in (b"1", b"2", b"3"):
            yield c
            clock[0] += 5          # after the first chunk, the clock is 5s > the 1s ceiling
    out = _run(_collect(S.guard(_ticking(), "sse")))
    assert out == [b"1"]           # first relayed at elapsed 0; next sees 5s > 1s -> close


def test_tenant_cap_bounds_fanout_across_identities(monkeypatch):
    """A per-TENANT cap stops one tenant's many identities from monopolising the worker's stream slots, even when
    the per-identity cap is off."""
    monkeypatch.setattr(S, "STREAM_CONCURRENCY_MAX", 0)       # per-identity off
    monkeypatch.setattr(S, "STREAM_TENANT_MAX", 2)
    S._active.clear(); S._by_tenant.clear()
    assert S.acquire("sidA1", "tenant-A") is True            # tenant-A, identity 1
    assert S.acquire("sidA2", "tenant-A") is True            # tenant-A, identity 2 (different identity)
    assert S.acquire("sidA3", "tenant-A") is False           # tenant-A at its aggregate cap -> refused
    assert S.acquire("sidB1", "tenant-B") is True            # a different tenant is independent
    S.release("sidA1", "tenant-A")
    assert S.acquire("sidA3", "tenant-A") is True            # a freed tenant slot is reusable


def test_tenant_and_identity_caps_both_apply(monkeypatch):
    """With both caps on, the tighter one wins."""
    monkeypatch.setattr(S, "STREAM_CONCURRENCY_MAX", 1)
    monkeypatch.setattr(S, "STREAM_TENANT_MAX", 5)
    S._active.clear(); S._by_tenant.clear()
    assert S.acquire("sid1", "tenant-A") is True
    assert S.acquire("sid1", "tenant-A") is False            # per-identity cap (1) bites first
    assert S.acquire("sid2", "tenant-A") is True             # a second identity under the tenant cap is fine


def test_tenant_cap_off_is_ignored(monkeypatch):
    monkeypatch.setattr(S, "STREAM_CONCURRENCY_MAX", 0)
    monkeypatch.setattr(S, "STREAM_TENANT_MAX", 0)
    S._active.clear(); S._by_tenant.clear()
    assert all(S.acquire("x", "tenant-A") for _ in range(1000))
