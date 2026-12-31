"""Per-stream abuse controls for long-lived responses (Server-Sent Events and gRPC / gRPC-Web).

A normal request is quick: read it, forward it, done. A *stream* stays open -- an SSE `text/event-stream` or a
gRPC `application/grpc*` response -- holding an upstream connection and a relay task for as long as it lasts.
That is exactly what an abuser exploits: open many streams and never close them (connection/memory exhaustion),
or wedge one open forever on a backend that stalls. WebSockets already have these guards (WS_IDLE_TIMEOUT etc.);
this brings the same discipline to SSE/gRPC, which otherwise inherit only the generic request timeout.

Controls (per stream), mirroring the WebSocket knobs:
  * **idle timeout** -- no bytes from the backend for STREAM_IDLE_TIMEOUT s -> close (frees the connection). ON.
  * **max duration** -- a hard wall-clock ceiling per stream (STREAM_MAX_DURATION, 0 = unlimited).
  * **byte cap** -- most bytes relayed in one stream (STREAM_MAX_BYTES, 0 = unlimited).
  * **concurrency cap** -- most simultaneous SSE/gRPC streams per identity on this worker (STREAM_CONCURRENCY_MAX,
    0 = unlimited); a client opening thousands of streams is refused before the body starts.

The concurrency counter is per-worker and in-process on purpose: a stream's relay task lives in one worker, so
that is where the resource is spent and where the cap protects. All limits apply ONLY to SSE/gRPC responses, so
ordinary (even slow, chunked) downloads are never cut off.
"""
import asyncio
import logging
import time

from .config import (STREAM_IDLE_TIMEOUT, STREAM_MAX_DURATION, STREAM_MAX_BYTES, STREAM_CONCURRENCY_MAX,
                     STREAM_TENANT_MAX)

log = logging.getLogger("fortress.stream")

_active = {}        # identity -> count of live SSE/gRPC streams on this worker
_by_tenant = {}     # tenant id -> count of live streams on this worker (fair-share across its identities)


def classify(headers):
    """Return 'sse', 'grpc', or None for a response's headers (list of (bytes, bytes))."""
    for k, v in headers:
        if k.decode("latin1").lower() == "content-type":
            ct = v.decode("latin1").lower()
            if "text/event-stream" in ct:
                return "sse"
            if ct.startswith("application/grpc"):
                return "grpc"
            return None
    return None


def concurrency_enabled():
    return STREAM_CONCURRENCY_MAX > 0 or STREAM_TENANT_MAX > 0


def acquire(identity, tenant=None):
    """Reserve a concurrency slot for `identity` (and, when STREAM_TENANT_MAX is set, for its `tenant`). False if
    EITHER cap is already reached, so one tenant's fan-out across many identities cannot monopolise the worker's
    stream slots and starve other tenants / control-plane routes. No await between check and reserve (one event
    loop per worker), so the two counters move together atomically."""
    if STREAM_CONCURRENCY_MAX > 0 and _active.get(identity, 0) >= STREAM_CONCURRENCY_MAX:
        return False
    if STREAM_TENANT_MAX > 0 and tenant is not None and _by_tenant.get(tenant, 0) >= STREAM_TENANT_MAX:
        return False
    if STREAM_CONCURRENCY_MAX > 0:
        _active[identity] = _active.get(identity, 0) + 1
    if STREAM_TENANT_MAX > 0 and tenant is not None:
        _by_tenant[tenant] = _by_tenant.get(tenant, 0) + 1
    return True


def release(identity, tenant=None):
    if STREAM_CONCURRENCY_MAX > 0:
        n = _active.get(identity, 0) - 1
        if n > 0:
            _active[identity] = n
        else:
            _active.pop(identity, None)
    if STREAM_TENANT_MAX > 0 and tenant is not None:
        n = _by_tenant.get(tenant, 0) - 1
        if n > 0:
            _by_tenant[tenant] = n
        else:
            _by_tenant.pop(tenant, None)


def active_total():
    return sum(_active.values())


async def guard(aiter, kind):
    """Wrap a response byte-iterator with idle-timeout, max-duration and byte-cap enforcement. Yields chunks
    until the backend ends the stream or a limit trips; on a limit it logs and stops (the client sees a clean
    end-of-body), never hanging the relay task."""
    started = time.monotonic()
    total = 0
    it = aiter.__aiter__()
    try:
        while True:
            try:
                if STREAM_IDLE_TIMEOUT > 0:
                    chunk = await asyncio.wait_for(it.__anext__(), STREAM_IDLE_TIMEOUT)
                else:
                    chunk = await it.__anext__()
            except StopAsyncIteration:
                return
            except asyncio.TimeoutError:
                log.info("stream closed: idle > %ss (kind=%s)", STREAM_IDLE_TIMEOUT, kind)
                return
            total += len(chunk)
            if STREAM_MAX_BYTES > 0 and total > STREAM_MAX_BYTES:
                log.info("stream closed: byte cap %d exceeded (kind=%s)", STREAM_MAX_BYTES, kind)
                return
            if STREAM_MAX_DURATION > 0 and (time.monotonic() - started) > STREAM_MAX_DURATION:
                log.info("stream closed: duration > %ss (kind=%s)", STREAM_MAX_DURATION, kind)
                return
            yield chunk
    finally:
        aclose = getattr(it, "aclose", None)   # release the upstream read promptly on any early exit
        if aclose is not None:
            await aclose()
