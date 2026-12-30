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

import contextlib
import contextvars
import hashlib
import hmac
import json
import os
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .config import ALLOWED_HOSTS, CONFIG_SIGNING_KEY, MULTI_TENANT, TENANTS_FILE, _looks_weak, log


def _bundle_sig(epoch, tenants):
    """HMAC over the epoch + canonical tenants JSON (sort_keys), keyed by CONFIG_SIGNING_KEY. Hex."""
    body = b"fortress-config-v1\n%d\n%s" % (epoch, json.dumps(tenants, sort_keys=True,
                                                             separators=(",", ":")).encode("utf-8", "surrogatepass"))
    return hmac.new(CONFIG_SIGNING_KEY.encode("utf-8", "surrogatepass"), body, hashlib.sha256).hexdigest()


def _epoch_file():
    return TENANTS_FILE + ".epoch"


def _epoch_highwater():
    """The highest config epoch this instance has applied (persisted next to TENANTS_FILE). -1 if none yet."""
    try:
        with open(_epoch_file(), encoding="utf-8") as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return -1


def _set_epoch_highwater(epoch):
    tmp = _epoch_file() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(str(int(epoch)))
    os.replace(tmp, _epoch_file())


def _bundle_tenants(raw):
    """Return the list of tenant entries from the TENANTS_FILE text. With CONFIG_SIGNING_KEY set, the file must be
    a signed bundle {epoch, tenants, sig}: the signature is verified and the epoch must be >= the last applied
    (rollback refused). Without the key, a plain array (or an unsigned {tenants:[...]} wrapper) is accepted."""
    doc = json.loads(raw)
    if not CONFIG_SIGNING_KEY:
        if isinstance(doc, dict) and isinstance(doc.get("tenants"), list):
            return doc["tenants"]
        return doc
    if not (isinstance(doc, dict) and isinstance(doc.get("epoch"), int) and not isinstance(doc.get("epoch"), bool)
            and isinstance(doc.get("tenants"), list) and isinstance(doc.get("sig"), str)):
        raise ValueError("TENANTS_FILE must be a signed bundle {epoch, tenants, sig} (CONFIG_SIGNING_KEY is set)")
    if not hmac.compare_digest(doc["sig"], _bundle_sig(doc["epoch"], doc["tenants"])):
        raise ValueError("config bundle signature is invalid")
    hw = _epoch_highwater()
    if doc["epoch"] < hw:
        raise ValueError("config bundle epoch %d is older than the last applied %d (rollback refused)"
                         % (doc["epoch"], hw))
    _set_epoch_highwater(doc["epoch"])
    return doc["tenants"]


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

    def to_dict(self, include_secrets=False):
        """JSON view. Secrets are NEVER included unless asked (persistence only) -- the control-plane readout must
        not leak signing keys."""
        d = {"id": self.id, "hostnames": sorted(self.hostnames), "upstream_url": self.upstream_url,
             "policy": self.policy}
        if include_secrets:
            ss = [s.decode("utf-8", "surrogatepass") for s in self.secrets]
            d["secret"] = ss[0]
            if ss[1:]:
                d["secret_old"] = ss[1:]
        return d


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


def _build_tenant(entry, where):
    """Validate ONE tenant entry and return a Tenant. Uniqueness of id and hostnames is the caller's job (so this
    is reused by both the startup parse and the runtime control plane). Raises ValueError on any malformed field.
    """
    if not isinstance(entry, dict):
        raise ValueError("%s is not an object" % where)
    tid = entry.get("id", "")
    if not isinstance(tid, str) or not tid or not set(tid) <= _ID_OK or len(tid) > 64:
        raise ValueError("%s: 'id' must be 1-64 chars of [A-Za-z0-9_-]" % where)
    hosts = entry.get("hostnames", [])
    if not isinstance(hosts, list) or not hosts:
        raise ValueError("tenant %s: 'hostnames' must be a non-empty list" % tid)
    norm = set()
    for h in hosts:
        if not isinstance(h, str) or not h.strip():
            raise ValueError("tenant %s: bad hostname" % tid)
        norm.add(h.strip().lower().rstrip("."))
    up = (entry.get("upstream_url") or "").strip()
    if up:
        u = urlsplit(up)
        if u.scheme not in ("http", "https") or not u.hostname or u.query or u.fragment \
                or u.username or u.password or "\\" in up:
            raise ValueError("tenant %s: upstream_url must look like http://app:3000" % tid)
        from . import egress
        ok, why = egress.check(up)
        if not ok:
            raise ValueError("tenant %s: upstream_url refused (%s)" % (tid, why))
    policy = entry.get("policy", {}) or {}
    if not isinstance(policy, dict):
        raise ValueError("tenant %s: 'policy' must be an object" % tid)
    return Tenant(id=tid, hostnames=frozenset(norm), upstream_url=up,
                  secrets=_secrets_of(entry, "tenant %s" % tid), policy=policy)


def _parse(raw):
    """Parse + validate the tenants document into {id: Tenant} and {hostname: Tenant}. Raises ValueError on any
    malformed, duplicate or ambiguous entry -- a misconfigured tenant table must stop startup, never silently
    route or merge two tenants."""
    data = _bundle_tenants(raw)             # verifies signature + epoch fence when CONFIG_SIGNING_KEY is set
    if not isinstance(data, list) or not data:
        raise ValueError("TENANTS_FILE must be a non-empty JSON array of tenant objects")
    by_id, by_host = {}, {}
    for i, entry in enumerate(data):
        t = _build_tenant(entry, "tenant #%d" % i)
        if t.id in by_id:
            raise ValueError("duplicate tenant id %r" % t.id)
        for hn in t.hostnames:
            if hn in by_host:
                raise ValueError("hostname %r is claimed by two tenants (%s, %s)" % (hn, by_host[hn].id, t.id))
        by_id[t.id] = t
        for hn in t.hostnames:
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

    def upsert(self, entry):
        """Add or replace a tenant at runtime (control plane). Validates `entry`, then swaps in new id/host maps
        so the gate routes to it immediately. Raises ValueError and changes NOTHING if the entry is invalid or a
        hostname already belongs to a DIFFERENT tenant. No await between validation and swap, so a concurrent
        resolve() on the event loop always sees a consistent table."""
        t = _build_tenant(entry, "tenant %r" % entry.get("id", ""))
        for hn in t.hostnames:
            owner = self._by_host.get(hn)
            if owner is not None and owner.id != t.id:
                raise ValueError("hostname %r is already used by tenant %s" % (hn, owner.id))
        new_id = dict(self._by_id)
        new_id[t.id] = t
        new_host = {h: tt for h, tt in self._by_host.items() if tt.id != t.id}   # drop this id's old hostnames
        for hn in t.hostnames:
            new_host[hn] = t
        self._by_id, self._by_host = new_id, new_host
        ALLOWED_HOSTS.update(t.hostnames)
        return t

    def remove(self, tid):
        """Remove a tenant at runtime; returns the removed Tenant or None. Its hostnames stop resolving and leave
        the Host allowlist."""
        t = self._by_id.get(tid)
        if t is None:
            return None
        self._by_id = {k: v for k, v in self._by_id.items() if k != tid}
        self._by_host = {h: tt for h, tt in self._by_host.items() if tt.id != tid}
        for hn in t.hostnames:
            ALLOWED_HOSTS.discard(hn)
        return t

    def save(self, path):
        """Persist the current tenants (WITH secrets) to `path` atomically, so a restart reloads this same table.
        Written via a temp file + rename so a crash mid-write can't leave a half-written tenants file."""
        data = [t.to_dict(include_secrets=True) for t in self._by_id.values()]
        if CONFIG_SIGNING_KEY:
            # keep admin-API onboarding working under signing: write a freshly signed bundle at the next epoch so
            # other instances that reload the file see a strictly newer, verifiable config.
            epoch = _epoch_highwater() + 1
            payload = {"epoch": epoch, "tenants": data, "sig": _bundle_sig(epoch, data)}
            _set_epoch_highwater(epoch)
        else:
            payload = data
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        os.replace(tmp, path)

    def config_version(self):
        """A short, stable fingerprint of the WHOLE tenant table (ids, hostnames, upstreams, policy and a digest
        of the secrets). Two instances that agree on this string are serving identical tenant config -- the signal
        a fleet uses to confirm every gateway converged after a config push. Only the digest is ever exposed."""
        import hashlib
        canon = json.dumps([t.to_dict(include_secrets=True) for t in sorted(self._by_id.values(), key=lambda x: x.id)],
                           sort_keys=True)
        return hashlib.sha256(canon.encode("utf-8", "surrogatepass")).hexdigest()[:16]

    def replace_with(self, other):
        """Swap the whole table for another registry's (used by reload()). Single rebind: a concurrent resolve()
        on the event loop sees either the old or the new table, never a half-applied one."""
        self._by_id, self._by_host = other._by_id, other._by_host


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


def reload():
    """Re-read TENANTS_FILE and atomically swap the live table in. Lets an external fleet config push (GitOps,
    a Kubernetes ConfigMap, a shared volume) take effect WITHOUT a restart. Hostnames that left the file stop
    resolving and leave the Host allowlist; new ones join it. Returns the new config_version. Raises (changing
    nothing) if the file is missing or invalid, so a bad push can't blank the table."""
    if not MULTI_TENANT:
        return registry.config_version()
    fresh = _load()                                   # reads + validates the file; raises on a bad file
    old_hosts = set(registry._by_host)
    registry.replace_with(fresh)
    new_hosts = set(registry._by_host)
    for h in old_hosts - new_hosts:
        ALLOWED_HOSTS.discard(h)
    ALLOWED_HOSTS.update(new_hosts)
    log.info("multi-tenant: reloaded %d tenant(s); config_version=%s", len(registry.tenants),
             registry.config_version())
    return registry.config_version()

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


@contextlib.contextmanager
def bound(tenant):
    """Run a block with `tenant` bound (None = unbound), restoring the caller's binding afterwards."""
    tok = _current.set(tenant)
    try:
        yield
    finally:
        _current.reset(tok)


def unbound():
    """Run a block in the ONE global namespace (no tenant prefix, the process signing key). For operator-level state
    that must reach every tenant -- admin/SCIM/IdP revocations and the admin block/allow lists. v31 wrote these
    unbound (admin and SCIM run before any tenant is bound) but read them tenant-bound, so in multi-tenant mode they
    silently applied to no tenant at all."""
    return bound(None)


def every_namespace():
    """Each namespace an operator action must reach: the global one, then every tenant's (multi-tenant only)."""
    return [None] + list(registry.tenants) if MULTI_TENANT else [None]


def prefix():
    """Store-key namespace for the active tenant, or "" when unbound (single-tenant: keys unchanged)."""
    t = _current.get()
    return t.prefix if t is not None else ""


def secrets():
    """The active tenant's signing keyring (primary first), or None when unbound (use the process keyring).
    Returned as a list to match config.SECRETS' shape at the call sites."""
    t = _current.get()
    return list(t.secrets) if t is not None else None
