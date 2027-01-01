"""Fortress: signed decision webhooks -- the programmable data-plane hook.

A gateway that only blocks or allows is a closed box. This pushes a compact, already-REDACTED JSON event for
notable gate decisions (a block, a policy or agent denial, a shadow would-block, an authz decision, ...) to an
operator-configured HTTP endpoint, so any external system -- alerting, a SOAR/automation runbook, an anti-fraud
service, a custom dashboard -- can react in real time and build on Fortress without touching its code.

Guarantees:
  * **Off the request path.** Events go on a bounded in-memory queue (oldest dropped on overflow) and a background
    worker delivers them. Nothing here can block, slow, or error a request -- delivery is strictly best-effort.
  * **Authenticated.** Each POST carries `X-Fortress-Signature: sha256=<hmac>` over the exact body
    (WEBHOOK_SIGNING_KEY, else SERVER_SECRET), so the receiver can verify the event really came from Fortress.
  * **SSRF-safe.** The destination is screened by the egress guard, so it can never be aimed at a metadata /
    link-local address.

Off unless WEBHOOK_URL is set. WEBHOOK_EVENTS optionally restricts which event types are sent (default: all).
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import time

from . import ssrfguard
from .config import SECRET, WEBHOOK_EVENTS, WEBHOOK_SIGNING_KEY, WEBHOOK_URL, log

_QUEUE_MAX = 1000
_TIMEOUT = 5.0
_queue = None        # asyncio.Queue, created lazily on the running loop
_worker = None
dropped = 0          # events shed because the queue was full (best-effort load shedding)


def enabled():
    return bool(WEBHOOK_URL)


def _key():
    if WEBHOOK_SIGNING_KEY:
        return WEBHOOK_SIGNING_KEY.encode()
    return SECRET if isinstance(SECRET, bytes) else (SECRET or "").encode()


def _sign(body):
    k = _key()
    return ("sha256=" + hmac.new(k, body, hashlib.sha256).hexdigest()) if k else ""


def _wanted(kind):
    return not WEBHOOK_EVENTS or kind in WEBHOOK_EVENTS


def emit(kind, level, msg, fields):
    """Queue a decision event for delivery. Called from security_event: non-blocking and must never raise.
    `fields` is already redacted by the caller. No running loop (sync context) => nothing to deliver on."""
    global dropped
    if not enabled() or not _wanted(kind):
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    _ensure_worker(loop)
    try:
        _queue.put_nowait({"type": kind, "ts": int(time.time()), "message": msg, "event": fields})
    except asyncio.QueueFull:
        dropped += 1


def _ensure_worker(loop):
    global _queue, _worker
    if _queue is None:
        _queue = asyncio.Queue(maxsize=_QUEUE_MAX)
    if _worker is None or _worker.done():
        _worker = loop.create_task(_run())


async def _run():
    """Drain the queue and POST each event. Screens the destination once up front; one client for all deliveries."""
    import httpx
    ok, why = ssrfguard.check(WEBHOOK_URL)
    if not ok:
        log.error("webhooks disabled: destination refused by the egress guard (%s)", why)
        return
    async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
        while True:
            event = await _queue.get()
            try:
                body = json.dumps(event, separators=(",", ":")).encode()
                headers = {"Content-Type": "application/json", "User-Agent": "Fortress-Webhook"}
                sig = _sign(body)
                if sig:
                    headers["X-Fortress-Signature"] = sig
                await client.post(WEBHOOK_URL, content=body, headers=headers)
            except Exception as e:   # noqa: BLE001 - delivery is best-effort; never surface to the gate
                log.debug("webhook delivery failed (%s)", type(e).__name__)
            finally:
                _queue.task_done()
