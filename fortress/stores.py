"""Fortress: stores. Part of the fortress package; see fortress_app.py for the documentation."""
from __future__ import annotations
import asyncio
import heapq
import os
import re
import sqlite3
import sys
import threading
import time
from .config import (APP_DB, NOTES_PER_OWNER, NOTES_TOTAL, STORE_CB_COOLDOWN, STORE_CB_FAILS, STORE_KIND,
                     STORE_PATH, STORE_TIMEOUT, log)

class StoreDown(Exception):
    """Raised for any backend failure, so 'fail open' can never cover logic bugs."""

class StoreBase:
    async def multi(self, ops):
        """ops: ("x", key) exists->bool | ("g", key) value->int | ("i", key, ttl, amount) incr->int.
        Fast stores override this to answer everything in ONE transaction / round trip."""
        out = []
        for op in ops:
            if op[0] == "x":
                out.append(await self.exists(op[1]))
            elif op[0] == "g":
                out.append(await self.get(op[1]))
            else:
                out.append(await self.incr(op[1], op[2], op[3]))
        return out


PROTECTED_PREFIXES = ("ban:", "used:", "st:", "rev:", "acl:",       # bans, replay marks, strikes, revocations
                      "totp:", "dpop:", "oidc:n:", "wa:sc:")       # MFA/DPoP/OIDC replay marks, key bindings,
# WebAuthn sign counts: evicted last. (v31 left these out, and as the shortest-lived keys they went FIRST, so a
# flood of fresh counters could reopen a TOTP/DPoP/OIDC replay window or reset a sign count.)


class MemoryStore(StoreBase):
    """Bounded in-process TTL store. Single worker only; use SqliteStore/RedisStore otherwise.
    No lock is needed and none is used: every method is a synchronous read-modify-write on self.d with NO await
    between the read and the write (see add()/incr()/_evict()), and Fortress runs one asyncio event loop per
    worker, so coroutines and the background refresh tasks never interleave mid-operation. (Cross-worker sharing
    is exactly what SqliteStore/RedisStore are for.)"""
    MAX = 200000
    LOW = 180000          # purge down to here, so a purge happens at most once per 20k new keys

    def __init__(self):
        self.d = {}

    def _room(self):
        if len(self.d) <= self.MAX:
            return
        now = time.time()
        self.d = {k: v for k, v in self.d.items() if v[1] > now}
        if len(self.d) > self.LOW:
            # Evict only what is needed: plain counters closest to expiry go first; bans, replay marks and
            # strikes go last. (v8 wiped ALL counters, letting a flood of fresh keys reset everyone's limits.)
            self.d = dict(heapq.nlargest(self.LOW, self.d.items(),
                                         key=lambda kv: (kv[0].startswith(PROTECTED_PREFIXES), kv[1][1])))

    async def incr(self, key, ttl, amount=1):
        now = time.time()
        self._room()
        cur = self.d.get(key)
        if not cur or cur[1] <= now:
            cur = (0, now + ttl)
        self.d[key] = (cur[0] + amount, cur[1])
        return cur[0] + amount

    async def get(self, key):
        v = self.d.get(key)
        return v[0] if v and v[1] > time.time() else 0

    async def set(self, key, ttl):
        self._room()
        self.d[key] = (1, time.time() + ttl)

    async def exists(self, key):
        v = self.d.get(key)
        return bool(v and v[1] > time.time())

    async def claim(self, key, value, ttl):
        """Set-if-absent WITH a value; returns the value the key now holds (ours if we won). No await inside."""
        v = self.d.get(key)
        if v and v[1] > time.time():
            return v[0]
        self._room()
        self.d[key] = (value, time.time() + ttl)
        return value

    async def add(self, key, ttl):
        """Set if absent; True if newly set (replay protection). No await between check and set."""
        v = self.d.get(key)
        if v and v[1] > time.time():
            return False
        self._room()
        self.d[key] = (1, time.time() + ttl)
        return True

    async def delete(self, key):
        self.d.pop(key, None)

    async def scan(self, prefix, limit=1000):
        """Live keys starting with prefix, with seconds left: [(key, ttl)] (admin listings only)."""
        now = time.time()
        return [(k, int(v[1] - now)) for k, v in self.d.items() if k.startswith(prefix) and v[1] > now][:limit]


class RedisStore(StoreBase):
    def __init__(self, url):
        import redis.asyncio as redis  # optional dependency
        self._new = lambda: redis.from_url(url, decode_responses=True, socket_timeout=STORE_TIMEOUT,
                                           socket_connect_timeout=STORE_TIMEOUT)
        self._clients = {}

    @property
    def r(self):
        """One client per event loop: a connection belongs to the loop that opened it, and one used from another
        loop fails ("Event loop is closed"), which would make Fortress refuse everything with the store "down"."""
        loop = asyncio.get_running_loop()
        c = self._clients.get(loop)
        if c is None:
            for old in [k for k in self._clients if k.is_closed()]:
                del self._clients[old]
            c = self._clients[loop] = self._new()
        return c

    async def incr(self, key, ttl, amount=1):
        return (await self.multi([("i", key, ttl, amount)]))[0]

    async def multi(self, ops):
        """Everything one request needs in ONE atomic round trip (MULTI/EXEC). Counters are created with their
        expiry (SET NX EX) before INCRBY, so a counter can never exist without a TTL; any Redis version."""
        async with self.r.pipeline(transaction=True) as p:
            for op in ops:
                if op[0] == "x":
                    p.exists(op[1])
                elif op[0] == "g":
                    p.get(op[1])
                else:
                    p.set(op[1], 0, ex=op[2], nx=True)
                    p.incrby(op[1], op[3])
            res = await p.execute()
        out, i = [], 0
        for op in ops:
            if op[0] == "x":
                out.append(bool(res[i]))
                i += 1
            elif op[0] == "g":
                out.append(int(res[i]) if res[i] else 0)
                i += 1
            else:
                out.append(int(res[i + 1]))
                i += 2
        return out

    async def get(self, key):
        v = await self.r.get(key)
        return int(v) if v else 0

    async def set(self, key, ttl):
        await self.r.set(key, 1, ex=ttl)

    async def exists(self, key):
        return bool(await self.r.exists(key))

    async def add(self, key, ttl):
        return bool(await self.r.set(key, 1, ex=ttl, nx=True))

    async def claim(self, key, value, ttl):
        async with self.r.pipeline(transaction=True) as p:      # SET NX + GET, atomically
            p.set(key, value, ex=ttl, nx=True)
            p.get(key)
            res = await p.execute()
        return int(res[1]) if res[1] else 0

    async def delete(self, key):
        await self.r.delete(key)

    async def scan(self, prefix, limit=1000):
        keys = []
        async for k in self.r.scan_iter(match=re.sub(r"([*?\[\]\\])", r"\\\1", prefix) + "*", count=500):
            keys.append(k)
            if len(keys) >= limit:
                break
        if not keys:
            return []
        async with self.r.pipeline(transaction=False) as p:
            for k in keys:
                p.ttl(k)
            ttls = await p.execute()
        return [(k, t) for k, t in zip(keys, ttls, strict=True) if t and t > 0]


def _secure_file(path):
    """Create/open `path` owner-only (0600), refusing symlinks. SQLite gives its -wal/-shm files
    the same mode as the main database file, so this protects those too."""
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as e:
        sys.exit("Cannot open %s safely (%s)." % (path, e))
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)      # also fixes a pre-existing file with wider permissions
    finally:
        os.close(fd)


_BUSY = object()


class _Sqlite:
    """Tiny stdlib SQLite helper: one connection, a lock, BEGIN IMMEDIATE for cross-process safety."""
    def __init__(self, path, schema):
        _secure_file(path)
        self.lock = threading.Lock()
        self.c = sqlite3.connect(path, timeout=10, isolation_level=None, check_same_thread=False)
        self.c.execute("PRAGMA busy_timeout=10000")
        # Several workers start at once on a fresh file: switching to WAL needs a moment of exclusive access
        # that the busy handler does not always cover, so retry instead of letting a worker crash at boot.
        for attempt in range(50):
            try:
                self.c.execute("PRAGMA journal_mode=WAL")
                self.c.execute("PRAGMA synchronous=NORMAL")
                self.c.executescript(schema)
                break
            except sqlite3.OperationalError as e:
                if "locked" not in str(e) and "busy" not in str(e) or attempt == 49:
                    raise
                time.sleep(0.05 + 0.01 * attempt)
        # Second connection that never waits for a lock: used directly on the event loop when the database is
        # free (an SQLite transaction here takes well under a millisecond). If another worker or thread holds it,
        # the query goes to a thread with the patient connection instead, so the loop is never blocked waiting.
        self.fast = sqlite3.connect(path, timeout=0, isolation_level=None, check_same_thread=False)
        self.fast.execute("PRAGMA busy_timeout=0")
        self.fast.execute("PRAGMA synchronous=NORMAL")
        self.maintenance = None

    def _fast(self, fn, write):
        """Run on the loop thread if nothing else holds the database; _BUSY = locked, use the thread path."""
        if not self.lock.acquire(blocking=False):
            return _BUSY
        try:
            if not write:
                return fn(self.fast)
            try:
                self.fast.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError as e:
                if "locked" in str(e) or "busy" in str(e):
                    return _BUSY
                raise
            try:
                r = fn(self.fast)
                self.fast.execute("COMMIT")
                return r
            except BaseException:
                self.fast.execute("ROLLBACK")
                raise
        except sqlite3.OperationalError as e:
            if "locked" in str(e) or "busy" in str(e):
                return _BUSY
            raise
        finally:
            self.lock.release()

    def _tx(self, fn):
        with self.lock:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                r = fn(self.c)
                self.c.execute("COMMIT")
                return r
            except BaseException:
                self.c.execute("ROLLBACK")
                raise

    def _rd(self, fn):
        with self.lock:
            return fn(self.c)

    async def _run(self, fn, write=True):
        r = self._fast(fn, write)
        loop = asyncio.get_running_loop()
        if r is _BUSY:
            r = await loop.run_in_executor(None, self._tx if write else self._rd, fn)
        if self.maintenance and not getattr(self, "_maint_running", False):   # periodic cleanup, off the loop
            job, self.maintenance, self._maint_running = self.maintenance, None, True

            def done(_f):
                self._maint_running = False
            loop.run_in_executor(None, self._tx, job).add_done_callback(done)
        return r


class SqliteStore(_Sqlite, StoreBase):
    """Shared state for several workers on ONE host (stdlib only). Multi-host: use Redis."""
    MAX = 500000

    def __init__(self, path):
        _Sqlite.__init__(self, path, "CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY, val INTEGER NOT NULL, exp REAL NOT NULL);"
                                     "CREATE INDEX IF NOT EXISTS kv_exp ON kv(exp);")
        self.n = 0

    def _purge(self, c, now):
        self.n += 1
        if self.n % 500 == 0:
            self.maintenance = lambda c2: self._cleanup(c2, now)

    def _cleanup(self, c, now):
        """Every 500 counter updates, in a worker thread: drop expired rows and enforce the size cap."""
        c.execute("DELETE FROM kv WHERE exp<=?", (now,))
        extra = c.execute("SELECT COUNT(*) FROM kv").fetchone()[0] - self.MAX
        if extra > 0:   # hard cap with 10% headroom: plain counters nearest expiry go first, bans/strikes last
            c.execute("DELETE FROM kv WHERE key IN (SELECT key FROM kv ORDER BY "
                      "(key LIKE 'ban:%' OR key LIKE 'used:%' OR key LIKE 'st:%' OR key LIKE 'rev:%' "
                      "OR key LIKE 'acl:%'), exp LIMIT ?)",
                      (extra + self.MAX // 10,))

    # One statement per counter (SQLite 3.35+): an expired row restarts at `amount` with a new expiry.
    _UPSERT = ("INSERT INTO kv VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET "
               "val=CASE WHEN kv.exp<=? THEN excluded.val ELSE kv.val+excluded.val END, "
               "exp=CASE WHEN kv.exp<=? THEN excluded.exp ELSE kv.exp END RETURNING val")
    _RETURNING = sqlite3.sqlite_version_info >= (3, 35, 0)

    def _incr(self, c, key, ttl, amount, now):
        if self._RETURNING:
            val = c.execute(self._UPSERT, (key, amount, now + ttl, now, now)).fetchone()[0]
        else:
            c.execute("DELETE FROM kv WHERE key=? AND exp<=?", (key, now))
            c.execute("INSERT INTO kv VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET val=val+excluded.val",
                      (key, amount, now + ttl))
            val = c.execute("SELECT val FROM kv WHERE key=?", (key,)).fetchone()[0]
        self._purge(c, now)     # after reading: the purge may evict this very row
        return val

    async def incr(self, key, ttl, amount=1):
        now = time.time()
        return await self._run(lambda c: self._incr(c, key, ttl, amount, now))

    async def get(self, key):
        now = time.time()

        def f(c):
            r = c.execute("SELECT val FROM kv WHERE key=? AND exp>?", (key, now)).fetchone()
            return r[0] if r else 0
        return await self._run(f, write=False)

    async def multi(self, ops):
        now = time.time()

        def f(c):          # every check for one request in a single transaction
            out = []
            for op in ops:
                if op[0] == "x":
                    out.append(c.execute("SELECT 1 FROM kv WHERE key=? AND exp>?", (op[1], now)).fetchone() is not None)
                elif op[0] == "g":
                    r = c.execute("SELECT val FROM kv WHERE key=? AND exp>?", (op[1], now)).fetchone()
                    out.append(r[0] if r else 0)
                else:
                    out.append(self._incr(c, op[1], op[2], op[3], now))
            return out
        return await self._run(f)

    async def set(self, key, ttl):
        await self._run(lambda c: c.execute("INSERT OR REPLACE INTO kv VALUES(?,1,?)", (key, time.time() + ttl)))

    async def exists(self, key):
        now = time.time()
        return await self._run(lambda c: c.execute("SELECT 1 FROM kv WHERE key=? AND exp>?", (key, now)).fetchone() is not None, write=False)

    async def add(self, key, ttl):
        now = time.time()

        def f(c):
            c.execute("DELETE FROM kv WHERE key=? AND exp<=?", (key, now))
            return c.execute("INSERT OR IGNORE INTO kv VALUES(?,1,?)", (key, now + ttl)).rowcount == 1
        return await self._run(f)

    async def claim(self, key, value, ttl):
        now = time.time()

        def f(c):
            c.execute("DELETE FROM kv WHERE key=? AND exp<=?", (key, now))
            c.execute("INSERT OR IGNORE INTO kv VALUES(?,?,?)", (key, value, now + ttl))
            return c.execute("SELECT val FROM kv WHERE key=?", (key,)).fetchone()[0]
        return await self._run(f)

    async def delete(self, key):
        await self._run(lambda c: c.execute("DELETE FROM kv WHERE key=?", (key,)))

    async def scan(self, prefix, limit=1000):
        now = time.time()
        hi = prefix[:-1] + chr(ord(prefix[-1]) + 1)          # key range [prefix, next prefix): uses the index
        return await self._run(lambda c: [(k, int(e - now)) for k, e in c.execute(
            "SELECT key, exp FROM kv WHERE key>=? AND key<? AND exp>? LIMIT ?", (prefix, hi, now, limit))], write=False)


class NotesDB(_Sqlite):
    """Example of a safe data layer: parameterized SQL only, per-owner scoping, quotas."""
    def __init__(self, path):
        super().__init__(path, "CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY AUTOINCREMENT, "
                               "owner TEXT NOT NULL, text TEXT NOT NULL, created INTEGER NOT NULL);"
                               "CREATE INDEX IF NOT EXISTS notes_owner ON notes(owner, id);"
                               # Per-owner counts + a running total, so quota checks and eviction are index
                               # lookups instead of full-table COUNT/GROUP BY on every insert (CPU DoS).
                               "CREATE TABLE IF NOT EXISTS owners(owner TEXT PRIMARY KEY, n INTEGER NOT NULL, "
                               "first INTEGER NOT NULL);"
                               "CREATE INDEX IF NOT EXISTS owners_rank ON owners(n, first);"
                               "CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v INTEGER NOT NULL);")
        self._tx(self._rebuild)     # self-healing: recompute counters from the notes table once at startup

    @staticmethod
    def _rebuild(c):
        c.execute("DELETE FROM owners")
        c.execute("INSERT INTO owners SELECT owner, COUNT(*), MIN(id) FROM notes GROUP BY owner")
        c.execute("INSERT OR REPLACE INTO meta VALUES('total', (SELECT COUNT(*) FROM notes))")

    async def add(self, owner, text):
        def f(c):     # runs inside BEGIN IMMEDIATE: check + evict + insert are atomic
            # Own quota FIRST: a caller who cannot insert must never cause anyone else's note to be deleted.
            r = c.execute("SELECT n FROM owners WHERE owner=?", (owner,)).fetchone()
            if r and r[0] >= NOTES_PER_OWNER:
                return "limit"
            total = c.execute("SELECT v FROM meta WHERE k='total'").fetchone()[0]
            # Full table: never lock everyone out. The owner holding the MOST notes pays one oldest note.
            # Ties go to the NEWEST owner, so freshly minted throwaway sessions pay before established users.
            # (A few extra evictions per insert also drain the table if NOTES_TOTAL was lowered.)
            for _ in range(5):
                if total < NOTES_TOTAL:
                    break
                heavy = c.execute("SELECT owner FROM owners ORDER BY n DESC, first DESC LIMIT 1").fetchone()
                if not heavy:
                    break
                c.execute("DELETE FROM notes WHERE id=(SELECT MIN(id) FROM notes WHERE owner=?)", (heavy[0],))
                c.execute("UPDATE owners SET n=n-1 WHERE owner=?", (heavy[0],))
                c.execute("DELETE FROM owners WHERE owner=? AND n<=0", (heavy[0],))
                total -= 1
            if total >= NOTES_TOTAL:
                return "full"
            nid = c.execute("INSERT INTO notes(owner,text,created) VALUES(?,?,?)",
                            (owner, text, int(time.time()))).lastrowid
            c.execute("INSERT INTO owners VALUES(?,1,?) ON CONFLICT(owner) DO UPDATE SET n=n+1", (owner, nid))
            c.execute("UPDATE meta SET v=? WHERE k='total'", (total + 1,))
            return "ok"
        return await self._run(f)

    async def recent(self, owner):
        return await self._run(lambda c: [{"id": r[0], "text": r[1], "created": r[2]} for r in c.execute(
            "SELECT id,text,created FROM notes WHERE owner=? ORDER BY id DESC LIMIT 20", (owner,))], write=False)


class Guarded:
    """Wrap a store so every backend error becomes StoreDown -- and, in multi-tenant mode, so every key is
    namespaced to the tenant bound on the current request. The namespacing lives at this single choke point, so
    every call site (bans, limits, sessions, challenges, ACLs, ...) is isolated with no change of its own; when
    no tenant is bound (single-tenant, the default) the prefix is "" and keys are untouched."""
    _KEYED = frozenset(("incr", "get", "set", "exists", "add", "claim", "delete", "scan"))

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
