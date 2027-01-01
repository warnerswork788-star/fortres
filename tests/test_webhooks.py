"""Decision webhooks (fortress/webhooks.py): best-effort, off the request path, HMAC-signed, SSRF-screened.
Covers signing, event filtering, sync-context safety, and an end-to-end signed delivery to a local server."""
import asyncio
import hashlib
import hmac
import json
import os
import sys

os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
os.environ.setdefault("TEST_STORE", "memory")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fortress import webhooks as W   # noqa: E402


def test_sign_is_keyed_hmac():
    W.WEBHOOK_SIGNING_KEY = "whk"
    sig = W._sign(b"hello")
    assert sig == "sha256=" + hmac.new(b"whk", b"hello", hashlib.sha256).hexdigest()


def test_event_filter():
    W.WEBHOOK_EVENTS = frozenset({"block", "policy"})
    assert W._wanted("block") and not W._wanted("login")
    W.WEBHOOK_EVENTS = frozenset()
    assert W._wanted("anything")                      # empty set == all events


def test_emit_in_sync_context_is_noop():
    W.WEBHOOK_URL = "http://example.invalid/hook"     # enabled, but no running loop -> must not raise
    W.WEBHOOK_EVENTS = frozenset()
    W.emit("block", 20, "blocked", {"type": "block"})   # no exception = pass


def test_emit_filters_disallowed_kind_in_loop():
    async def go():
        W._queue = None
        W._worker = None
        W.WEBHOOK_URL = "http://127.0.0.1:1/none"
        W.WEBHOOK_EVENTS = frozenset({"block"})
        W.emit("login", 20, "x", {"type": "login"})    # not wanted -> not queued (queue not even created)
        return W._queue is None or W._queue.empty()
    assert asyncio.new_event_loop().run_until_complete(go()) is True


async def _capture():
    store = []

    async def cb(r, w):
        head = await r.readuntil(b"\r\n\r\n")
        hdrs = {}
        for ln in head.split(b"\r\n")[1:]:
            if b":" in ln:
                k, v = ln.split(b":", 1)
                hdrs[k.strip().lower()] = v.strip()
        clen = int(hdrs.get(b"content-length", b"0") or 0)
        body = await r.readexactly(clen) if clen else b""
        store.append((hdrs, body))
        w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        await w.drain()
        w.close()
    srv = await asyncio.start_server(cb, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1], store


def test_end_to_end_signed_delivery():
    async def go():
        srv, port, store = await _capture()
        W._queue = None
        W._worker = None
        W.WEBHOOK_URL = "http://127.0.0.1:%d/hook" % port
        W.WEBHOOK_EVENTS = frozenset()
        W.WEBHOOK_SIGNING_KEY = "deliver-key"
        W.emit("block", 20, "blocked 1.2.3.4", {"type": "block", "ip": "1.2.3.4"})
        for _ in range(60):
            if store:
                break
            await asyncio.sleep(0.05)
        if W._worker:
            W._worker.cancel()
        srv.close()
        await srv.wait_closed()
        return store
    store = asyncio.new_event_loop().run_until_complete(go())
    assert len(store) == 1, "webhook was not delivered"
    hdrs, body = store[0]
    payload = json.loads(body)
    assert payload["type"] == "block" and payload["message"] == "blocked 1.2.3.4"
    assert payload["event"]["ip"] == "1.2.3.4"
    want = "sha256=" + hmac.new(b"deliver-key", body, hashlib.sha256).hexdigest()
    assert hdrs.get(b"x-fortress-signature", b"").decode() == want   # receiver can verify authenticity
