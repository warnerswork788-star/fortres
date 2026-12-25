"""Fortress: multi-tenancy core (Gate 1). Part of the fortress package; see fortress_app.py for the docs.

OFF by default. With MULTI_TENANT unset: no tenants are loaded, `current` stays None, `prefix()` returns "" and
`secrets()` returns None, so the single-tenant path, every stored key and every signature are byte-for-byte
unchanged -- and none of the existing test suite moves.

ON (MULTI_TENANT=1 + TENANTS_FILE): TENANTS_FILE is a JSON array, each entry:
    {"id": "acme",
     "hostnames": ["acme.example.com", "www.acme.example.com"],
     "upstream_url": "http://acme-app:3000",      # optional; the per-tenant backend (gateway mode)
     "secret": "<32+ chars>",                      # this tenant's PRIMARY signing key
     "secret_old": ["<32+ chars>", ...],           # optional retired keys, still accepted on verify
     "policy": { ... }}                            # optional per-tenant overrides (consumed by later wiring)

At request entry the middleware resolves a Tenant from the validated Host and binds it with `use(tenant)` for the
life of the request. Two independent isolation layers then apply automatically, with no change to any call site:
  * STORE  -- every key is namespaced `t:<id>:...` (see stores.Guarded), so bans/limits/sessions/challenges of
              one tenant are invisible and untouchable to another;
  * CRYPTO -- every cookie / session / challenge MAC is keyed to the tenant's own keyring (see helpers._h*), so a
              token minted for one tenant is cryptographically invalid for any other, even if a key somehow
              collided in the store. Isolation in depth: breaking one layer still leaves the other.
"""
from __future__ import annotations

import contextvars
import json
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .config import ALLOWED_HOSTS, MULTI_TENANT, TENANTS_FILE, _looks_weak, log


@dataclass(frozen=True)
class Tenant:
    id: str
    hostnames: frozenset
    upstream_url: str = ""
    # verification keyring (primary first, then retired), as bytes -- mirrors config.SECRETS
    secrets: tuple = field(default_factory=tuple)
    policy: dict = field(default_factory=dict)

    @property
    def prefix(self) -> str:
        return "t:" + self.id + ":"


_ID_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")


def _secrets_of(entry, where):
    out, seen = [], set()
    for s in [entry.get("secret", "")] + list(entry.get("secret_old", []) or []):
        if not isinstance(s, str) or len(s) < 32:
            raise ValueError("%s: each secret must be a string of 32+ chars" % where)
        if _looks_weak(s):
            log.warning("tenant %s has a weak signing secret; a guessable key lets its cookies be forged.", where)
        b = s.encode("utf-8", "surrogatepass")
        if b not in seen:
            seen.add(b)
            out.append(b)
    if not out:
        raise ValueError("%s: a 'secret' (32+ chars) is required" % where)
    return tuple(out)


def _parse(raw):
    """Parse + validate the tenants document into {id: Tenant} and {hostname: Tenant}. Raises ValueError on any
    malformed, duplicate or ambiguous entry -- a misconfigured tenant table must stop startup, never silently
    route or merge two tenants."""
    data = json.loads(raw)
    if not isinstance(data, list) or not data:
        raise ValueError("TENANTS_FILE must be a non-empty JSON array of tenant objects")
    by_id, by_host = {}, {}
    for i, entry in enumerate(data):
        if not isinstance(entry, dict):
            raise ValueError("tenant #%d is not an object" % i)
        tid = entry.get("id", "")
        if not isinstance(tid, str) or not tid or not set(tid) <= _ID_OK or len(tid) > 64:
            raise ValueError("tenant #%d: 'id' must be 1-64 chars of [A-Za-z0-9_-]" % i)
        if tid in by_id:
            raise ValueError("duplicate tenant id %r" % tid)
        hosts = entry.get("hostnames", [])
        if not isinstance(hosts, list) or not hosts:
            raise ValueError("tenant %s: 'hostnames' must be a non-empty list" % tid)
        norm = set()
        for h in hosts:
            if not isinstance(h, str) or not h.strip():
                raise ValueError("tenant %s: bad hostname" % tid)
            hn = h.strip().lower().rstrip(".")
            if hn in by_host:
                raise ValueError("hostname %r is claimed by two tenants (%s, %s)" % (hn, by_host[hn].id, tid))
            norm.add(hn)
        up = (entry.get("upstream_url") or "").strip()
        if up:
            u = urlsplit(up)
            if u.scheme not in ("http", "https") or not u.hostname or u.query or u.fragment \
                    or u.username or u.password or "\\" in up:
                raise ValueError("tenant %s: upstream_url must look like http://app:3000" % tid)
        policy = entry.get("policy", {}) or {}
        if not isinstance(policy, dict):
            raise ValueError("tenant %s: 'policy' must be an object" % tid)
        t = Tenant(id=tid, hostnames=frozenset(norm), upstream_url=up,
                   secrets=_secrets_of(entry, "tenant %s" % tid), policy=policy)
        by_id[tid] = t
        for hn in norm:
            by_host[hn] = t
    return by_id, by_host


class Registry:
    def __init__(self, by_id, by_host):
        self._by_id = by_id
        self._by_host = by_host

    def resolve(self, host):
        """Return the Tenant that owns this (already Host-validated) hostname, or None. Host is matched exactly,
        lower-cased, trailing dot and :port stripped -- the same normalisation the Host allowlist uses."""
        if not host:
            return None
        h = host.strip().lower().rstrip(".")
        if ":" in h and not h.startswith("["):
            h = h.rsplit(":", 1)[0]
        return self._by_host.get(h)

    def get(self, tid):
        return self._by_id.get(tid)

    @property
    def tenants(self):
        return tuple(self._by_id.values())


def _load():
    if not MULTI_TENANT:
        return Registry({}, {})
    with open(TENANTS_FILE, encoding="utf-8") as f:
        by_id, by_host = _parse(f.read())
    # Every tenant hostname is a valid Host for the gate. Update ALLOWED_HOSTS in place so the gate's existing
    # Host check (middleware.gate) accepts exactly these names -- and, if the operator left Host validation off
    # ('*' -> empty set), multi-tenant now turns it on, since routing REQUIRES an exact, known Host.
    ALLOWED_HOSTS.update(by_host.keys())
    log.info("multi-tenant: loaded %d tenant(s), %d hostname(s)", len(by_id), len(by_host))
    return Registry(by_id, by_host)


registry = _load()

# The tenant bound to the current request (None = single-tenant / unbound). ContextVar so it is correct under
# asyncio concurrency: each request/task sees only its own value, never another in-flight request's.
_current: contextvars.ContextVar = contextvars.ContextVar("fortress_tenant", default=None)


def current():
    return _current.get()


def use(tenant):
    """Bind `tenant` (a Tenant or None) for the current context; returns the ContextVar token to reset with."""
    return _current.set(tenant)


def reset(token):
    _current.reset(token)


def prefix():
    """Store-key namespace for the active tenant, or "" when unbound (single-tenant: keys unchanged)."""
    t = _current.get()
    return t.prefix if t is not None else ""


def secrets():
    """The active tenant's signing keyring (primary first), or None when unbound (use the process keyring).
    Returned as a list to match config.SECRETS' shape at the call sites."""
    t = _current.get()
    return list(t.secrets) if t is not None else None
