"""Fortress: tamper-evident audit log. Part of the fortress package; see fortress_app.py.

When AUDIT_LOG is set, every security event (the same events security_event() logs) is also appended to a
keyed hash-chained file. Each line is a JSON record:

    {"seq": N, "ts": <unix>, "instance": "<id>", "event": {...}, "prev": "<hex>", "mac": "<hex>"}

where  mac = HMAC-SHA256(key, prev || canonical_json(seq, ts, instance, event))  and  prev  is the previous
line's mac (64 zeros for the first line). The key is derived from SERVER_SECRET, so the chain is verifiable
only by someone who holds the server secret: an attacker who gains write access to the file cannot append a
record with a valid mac, and cannot edit, reorder or drop an existing line without the next mac failing to
recompute. Run `python -m tools.verify_audit <file>` to check a file.

The chain is per process (each uvicorn worker keeps its own in-memory tail), so the configured path is suffixed
with a short per-process instance id to keep each worker's chain linear and uncorrupted.
"""
from __future__ import annotations
import hashlib
import hmac
import json
import os
import secrets
import threading
import time

from .config import AUDIT_LOG, SECRETS, log

_ZERO = "0" * 64
# Dedicated chain keys, one derived from each key on the signing keyring (so the audit key is never the raw
# signing key). Records are SIGNED with the primary (_KEYS[0]); verification TRIES EVERY key, so an audit log
# keeps verifying across a SERVER_SECRET rotation -- a retired key still in SERVER_SECRET_OLD can still verify
# the segment it wrote. (Once a key is dropped entirely, its segment is no longer verifiable, by design.)
_KEYS = [hmac.new(k, b"fortress-audit-chain-v1", hashlib.sha256).digest() for k in SECRETS]


def _canon(seq, ts, instance, event):
    """A stable, injective serialisation of the signed part of a record (sorted keys, tight separators)."""
    return json.dumps({"seq": seq, "ts": ts, "instance": instance, "event": event},
                      sort_keys=True, separators=(",", ":"), default=str).encode("utf-8", "surrogatepass")


def _mac_with(key, prev, seq, ts, instance, event):
    return hmac.new(key, prev.encode("ascii") + _canon(seq, ts, instance, event), hashlib.sha256).hexdigest()


def mac(prev, seq, ts, instance, event):
    """Sign a record with the primary audit key (the newest)."""
    return _mac_with(_KEYS[0], prev, seq, ts, instance, event)


def mac_verify(expected, prev, seq, ts, instance, event):
    """True if `expected` matches this record's MAC under ANY key on the keyring (keyring-aware verification,
    so a rotation does not invalidate already-written audit entries). Constant-time per compare."""
    ok = False
    for key in _KEYS:
        if hmac.compare_digest(str(expected), _mac_with(key, prev, seq, ts, instance, event)):
            ok = True
    return ok


class Audit:
    """Appends hash-chained records to AUDIT_LOG.<instance>. Best-effort: a write failure is logged once and
    never propagates into a request. Appends are serialised by a lock (events can come from many tasks)."""

    def __init__(self, path):
        self.instance = secrets.token_hex(4)
        self.path = ("%s.%s" % (path, self.instance)) if path else ""
        self.seq = 0
        self.prev = _ZERO
        self.lock = threading.Lock()
        self.broken = False

    @property
    def enabled(self):
        return bool(self.path)

    def record(self, event):
        if not self.path or self.broken:
            return
        with self.lock:
            seq, ts = self.seq, int(time.time())
            m = mac(self.prev, seq, ts, self.instance, event)
            line = json.dumps({"seq": seq, "ts": ts, "instance": self.instance, "event": event,
                               "prev": self.prev, "mac": m}, default=str) + "\n"
            try:
                # O_APPEND so concurrent processes never overwrite; new files are owner-only.
                fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    os.write(fd, line.encode("utf-8", "surrogatepass"))
                finally:
                    os.close(fd)
            except OSError as e:
                self.broken = True      # stop retrying every event; one clear message
                log.error("audit log disabled: cannot write %s (%s)", self.path, e)
                return
            self.seq, self.prev = seq + 1, m


AUDIT = Audit(AUDIT_LOG)


def verify_file(path):
    """Recompute the chain of an audit file. Returns (ok, count, problem). `problem` is None when the chain is
    intact, else a human-readable description of the first break (so truncation, edit or reorder is pinpointed)."""
    prev, n = _ZERO, 0
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for lineno, raw in enumerate(fh, 1):
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    rec = json.loads(raw)
                except ValueError:
                    return False, n, "line %d is not valid JSON" % lineno
                need = {"seq", "ts", "instance", "event", "prev", "mac"}
                if not need <= rec.keys():
                    return False, n, "line %d is missing fields" % lineno
                if rec["prev"] != prev:
                    return False, n, "line %d prev-hash does not match the previous record (a line was changed, " \
                                     "removed or reordered)" % lineno
                if rec["seq"] != n:
                    return False, n, "line %d has seq %r, expected %d" % (lineno, rec["seq"], n)
                if not mac_verify(rec["mac"], rec["prev"], rec["seq"], rec["ts"], rec["instance"], rec["event"]):
                    return False, n, "line %d mac does not verify (record was tampered with, or its signing " \
                                     "key is no longer in SERVER_SECRET / SERVER_SECRET_OLD)" % lineno
                prev, n = rec["mac"], n + 1
    except OSError as e:
        return False, n, "cannot read %s (%s)" % (path, e)
    return True, n, None
