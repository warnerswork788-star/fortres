"""Fortress: stores -- the public store surface. Re-exports the base class and backends and holds the Guarded
circuit-breaker/tenant-namespacing proxy plus the process singletons (store, notes). Backend implementations
live in stores_base.py and stores_backends.py; every public name stays importable as `fortress.stores.X`, and
the runtime globals tests/callers monkeypatch (STORE_CB_FAILS, STORE_TIMEOUT, store, ...) stay in THIS module."""
from __future__ import annotations
import asyncio
import os
import sys
import time
from .config import (APP_DB, STORE_CB_COOLDOWN, STORE_CB_FAILS, STORE_KIND, STORE_PATH, STORE_TIMEOUT, log)
from .stores_base import PROTECTED_PREFIXES, StoreBase, StoreDown
from .stores_backends import MemoryStore, NotesDB, RedisStore, SqliteStore, _Sqlite, _secure_file

__all__ = ["StoreDown", "StoreBase", "PROTECTED_PREFIXES", "MemoryStore", "RedisStore", "SqliteStore",
           "NotesDB", "_Sqlite", "_secure_file", "Guarded", "make_store", "store", "notes",
           "STORE_CB_FAILS", "STORE_CB_COOLDOWN", "STORE_TIMEOUT"]


class Guarded:
    """Wrap a store so every backend error becomes StoreDown -- and, in multi-tenant mode, so every key is
    namespaced to the tenant bound on the current request. The namespacing lives at this single choke point, so
    every call site (bans, limits, sessions, challenges, ACLs, ...) is isolated with no change of its own; when
    no tenant is bound (single-tenant, the default) the prefix is "" and keys are untouched."""
    _KEYED = frozenset(("incr", "get", "set", "exists", "add", "claim", "take", "delete", "scan"))

    def __init__(self, inner):
        self.i = inner
        self._cb_fails = 0            # consecutive store failures (per worker process)
        self._cb_open_until = 0.0     # monotonic time until which the breaker short-circuits
        self._cb_probing = False      # half-open: a single probe is in flight (all other calls short-circuit)

    def breaker_state(self):
        """Circuit-breaker state for selfcheck/metrics: open (short-circuiting), half-open (cooldown elapsed, next
        call probes), probing (that single probe is in flight), or closed (healthy). Disabled (STORE_CB_FAILS=0)
        always reports closed."""
        if not STORE_CB_FAILS:
            return "closed"
        if time.monotonic() < self._cb_open_until:
            return "open"
        if self._cb_fails >= STORE_CB_FAILS:
            return "probing" if self._cb_probing else "half-open"
        return "closed"

    def __getattr__(self, name):
        fn = getattr(self.i, name)
        keyed = name in self._KEYED
        multi = name == "multi"

        async def call(*a, **k):
            if (keyed or multi) and a:
                from . import tenancy
                p = tenancy.prefix()
                if p:
                    if multi:
                        a = ([(op[0], p + op[1]) + tuple(op[2:]) for op in a[0]],) + a[1:]
                    else:
                        a = (p + a[0],) + a[1:]
            # Circuit breaker: once the store has failed STORE_CB_FAILS times in a row, short-circuit for a
            # cooldown instead of making every request pay STORE_TIMEOUT against a dead backend (and hammering
            # it). The fast StoreDown is handled exactly like any other store outage (FAIL_OPEN decides), so a
            # Redis blip degrades gracefully per-worker without a thundering herd. A probe after the cooldown
            # (half-open) closes the breaker on the first success.
            probe = False
            if STORE_CB_FAILS:
                if time.monotonic() < self._cb_open_until:
                    raise StoreDown("circuit breaker open")
                if self._cb_fails >= STORE_CB_FAILS:
                    # Half-open is SINGLE-FLIGHT: one call probes the backend, every concurrent call short-circuits
                    # until it resolves -- otherwise each cooldown would end in a burst of full timeouts. The
                    # check-and-set below has no await in between, so it is atomic on the event loop.
                    if self._cb_probing:
                        raise StoreDown("circuit breaker half-open (probe in flight)")
                    self._cb_probing = probe = True
            try:        # a hung store must not hold requests (and connections) open: fail closed, fast
                r = await asyncio.wait_for(fn(*a, **k), STORE_TIMEOUT)
                self._cb_fails = 0        # success closes the breaker
                return r
            except Exception as e:
                self._cb_fails += 1
                if STORE_CB_FAILS and self._cb_fails >= STORE_CB_FAILS:
                    self._cb_open_until = time.monotonic() + STORE_CB_COOLDOWN
                raise StoreDown(str(e)) from e
            finally:
                if probe:
                    self._cb_probing = False
        return call


def make_store():
    # Default is SQLite, not memory: it is shared by every worker on the host and survives restarts, so
    # running several workers can never silently multiply rate limits or split bans between processes.
    kind = STORE_KIND or ("redis" if os.getenv("REDIS_URL") else "sqlite")
    if kind == "redis":
        return RedisStore(os.environ["REDIS_URL"])
    if kind == "sqlite":
        return SqliteStore(STORE_PATH)
    if kind != "memory":
        sys.exit("STORE must be memory, sqlite or redis.")
    log.warning("STORE=memory: bans/limits are per-process and lost on restart. Use only with ONE worker.")
    return MemoryStore()


store = Guarded(make_store())
notes = NotesDB(APP_DB)
