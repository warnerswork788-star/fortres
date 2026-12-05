"""Fortress: API keys. Part of the fortress package; see fortress_app.py for the documentation.

Apps, scripts and other servers can't solve the browser check. Give each one a key: it sends
`X-Fortress-Key: <key>` with every request and skips the check, but gets its own limits and bans.

  API_KEYS         name=hash pairs, comma-separated. Create them with `python tools/fortress_admin.py new-key NAME`:
                   it prints the key (give it to the client, once) and the name=hash entry (put that here). Fortress
                   stores only hashes, so a leaked config doesn't leak keys.
  API_KEY_PATHS    path prefixes keys may use, e.g. /api/,/v2/ (default: any path). A stolen key then can't be used
                   to scrape your pages.
  API_KEY_RATE_MAX requests per minute per key (default 600).

A wrong key is an offence (guessing keys gets the address banned). A key that misbehaves (trap pages, attack
patterns, too fast) collects strikes like a session and is banned by itself; `unban` with who=k:NAME lifts it.
Your app learns which client it is from X-Fortress-Verified: key:NAME. The key itself never reaches your app.
"""
from __future__ import annotations
import hashlib
import hmac
import os
import re
import secrets
import sys
from .config import _int

NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
HEADER = "x-fortress-key"
KEY_RE = re.compile(r"fk_[A-Za-z0-9_-]{32,64}")


def key_hash(key):
    return hashlib.sha256(key.encode("ascii", "replace")).hexdigest()


def new_key():
    return "fk_" + secrets.token_urlsafe(32)


def _parse(raw):
    out = {}
    for item in (x.strip() for x in raw.split(",") if x.strip()):
        name, sep, h = item.partition("=")
        name, h = name.strip(), h.strip().lower()
        if not sep or not NAME_RE.fullmatch(name) or not re.fullmatch(r"[0-9a-f]{64}", h):
            sys.exit("API_KEYS entries must be NAME=HASH as printed by `python tools/fortress_admin.py new-key NAME` "
                     "(got %r)." % item[:40])
        if name in out.values():
            sys.exit("API_KEYS: the name %r is used twice." % name)
        out[h] = name
    return out


KEYS = _parse(os.getenv("API_KEYS", ""))
PATHS = tuple(x.strip() for x in os.getenv("API_KEY_PATHS", "").split(",") if x.strip())
for _p in PATHS:
    if not re.fullmatch(r"/[A-Za-z0-9_~./-]*", _p) or "//" in _p or "/." in _p:
        sys.exit("API_KEY_PATHS entries must be plain path prefixes like /api/ (got %r)." % _p)
RATE_MAX = _int("API_KEY_RATE_MAX", 600, 1)


def client_name(key):
    """The client's name for a valid key, else None. Every known hash is compared in constant time."""
    if not KEYS or not isinstance(key, str) or not KEY_RE.fullmatch(key):
        return None
    h = key_hash(key)
    found = None
    for known, name in KEYS.items():
        if hmac.compare_digest(known, h):
            found = name
    return found


_PLAIN = re.compile(rb"/[A-Za-z0-9_~./-]*")


def path_allowed(path, raw):
    """Any path when API_KEY_PATHS is empty; else a plain path (no encoding or dot segments, so your app routes
    exactly what was checked) under one of the prefixes."""
    if not PATHS:
        return True
    if not isinstance(raw, bytes) or not _PLAIN.fullmatch(raw) or b"//" in raw \
            or re.search(rb"(^|/)\.{1,2}(/|$)", raw):
        return False
    return any(path == p.rstrip("/") or path.startswith(p.rstrip("/") + "/") for p in PATHS)
