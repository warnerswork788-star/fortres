"""Fortress: protocol. Part of the fortress package; see fortress_app.py for the documentation."""
from __future__ import annotations
import collections
import time
from .config import (CONN_PER_IP_MAX, HEADER_TIMEOUT, log)
from .helpers import (_trusted, normalize_ip)
from .middleware import (_protocol)

try:
    from uvicorn.protocols.http.h11_impl import H11Protocol as _H11Protocol
except ImportError:          # running under another server: the class is simply unavailable
    _H11Protocol = None

# GuardedH11Protocol hooks into uvicorn internals; refuse to pretend it works if they changed.
_GUARD_HOOKS = ("connection_made", "handle_events", "on_response_complete", "connection_lost",
                "handle_websocket_upgrade")
if _H11Protocol is not None and not all(callable(getattr(_H11Protocol, n, None)) for n in _GUARD_HOOKS):
    log.error("This uvicorn version is incompatible with GuardedH11Protocol: slowloris protection is OFF. "
              "Install the versions pinned in requirements.txt.")
    _H11Protocol = None

if _H11Protocol is not None:
    class GuardedH11Protocol(_H11Protocol):
        _per_ip = collections.Counter()
        _waiting = collections.OrderedDict()     # connections with no complete request head yet, oldest first
        _evicted = 0
        _evict_log_at = 0.0

        def _pressure_limit(self):
            limit = self.limit_concurrency
            return max(1, int(limit * 0.8)) if limit else None

        def _evict_waiters(self):
            cap = self._pressure_limit()
            if cap is None:
                return
            n = 0
            # A closed connection leaves self.connections only later (connection_lost), so count the ones
            # closed here: evict just the excess, not every waiting connection.
            while len(self.connections) - n > cap and self._waiting and n < 16:
                victim, _ = self._waiting.popitem(last=False)
                if victim is self:
                    self._waiting[self] = time.monotonic()
                    if len(self._waiting) == 1:
                        break
                    continue
                victim.transport.close()
                n += 1
            if n:
                cls = GuardedH11Protocol
                cls._evicted += n
                now = time.monotonic()
                if now - cls._evict_log_at > 10:
                    cls._evict_log_at = now
                    log.warning("connection pressure: evicted %d idle/slow connections so far", cls._evicted)

        def connection_made(self, transport):
            super().connection_made(transport)
            if not all(hasattr(self, a) for a in ("cycle", "connections", "limit_concurrency", "loop", "client")):
                if not getattr(GuardedH11Protocol, "_broken_logged", False):
                    GuardedH11Protocol._broken_logged = True
                    log.error("uvicorn internals changed: slowloris protection is OFF. Use requirements.txt pins.")
                self._guard = False
                return                       # plain uvicorn behaviour; the warning below also fires
            self._guard = True
            _protocol["guarded"] = True
            peer = self.client[0] if self.client else None
            # Count per normalised address: an IPv6 /64 is one client, as for bans and rate limits.
            self._ip = normalize_ip(peer) if peer else None
            self._counted = bool(self._ip) and not _trusted(peer)
            if self._counted:
                self._per_ip[self._ip] += 1
                if self._per_ip[self._ip] > CONN_PER_IP_MAX:
                    transport.close()
                    return
            self._arm_header_timer()
            self._evict_waiters()

        def _arm_header_timer(self):
            self._cycle_at_arm = self.cycle
            self._hdr = self.loop.call_later(HEADER_TIMEOUT, self._header_timeout)
            self._waiting.pop(self, None)
            self._waiting[self] = time.monotonic()

        def _header_timeout(self):
            if self.cycle is self._cycle_at_arm:      # no new request head arrived in time
                self._waiting.pop(self, None)
                self.transport.close()

        def handle_events(self):
            super().handle_events()
            if getattr(self, "_hdr", None) and self.cycle is not self._cycle_at_arm:
                self._hdr.cancel()
                self._waiting.pop(self, None)         # a request is in progress: never evicted

        def on_response_complete(self):
            # Arm BEFORE super(): super() may immediately start an already-pipelined request, and
            # handle_events() must then see a new cycle and cancel this timer.
            if getattr(self, "_guard", False):
                if getattr(self, "_hdr", None):
                    self._hdr.cancel()
                self._arm_header_timer()              # the NEXT keep-alive request is timed too
            super().on_response_complete()

        def _release(self):
            self._waiting.pop(self, None)
            if getattr(self, "_hdr", None):
                self._hdr.cancel()
            if getattr(self, "_counted", False):
                self._per_ip[self._ip] -= 1
                if self._per_ip[self._ip] <= 0:
                    del self._per_ip[self._ip]
                self._counted = False

        def handle_websocket_upgrade(self, event):
            # The socket now belongs to the WebSocket protocol: this object never sees connection_lost, so release
            # its header timer (it would kill the WebSocket) and its per-IP slot (it would leak) right here.
            # Open WebSockets are capped per session and per IP by the gateway instead (WS_PER_SESSION / WS_PER_IP).
            if getattr(self, "_guard", False):
                self._release()
            super().handle_websocket_upgrade(event)

        def connection_lost(self, exc):
            self._waiting.pop(self, None)
            if getattr(self, "_hdr", None):
                self._hdr.cancel()
            if getattr(self, "_counted", False):
                self._per_ip[self._ip] -= 1
                if self._per_ip[self._ip] <= 0:
                    del self._per_ip[self._ip]
                self._counted = False
            super().connection_lost(exc)
