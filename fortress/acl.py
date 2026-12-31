"""Fortress: acl. Part of the fortress package; see fortress_app.py for the documentation."""
from __future__ import annotations
import asyncio
import ipaddress
import os
import sys
import time
from .stores import (StoreDown, store)
from . import secrets_source
from . import fastpath
from . import tenancy

ADMIN_TOKEN = secrets_source.resolve("ADMIN_TOKEN")
if ADMIN_TOKEN and len(ADMIN_TOKEN) < 32:
    sys.exit("ADMIN_TOKEN must be at least 32 characters (it can unban and allowlist).")

# SCIM 2.0 deprovisioning receiver (bearer token from the IdP). OFF unless set; source-restricted by ADMIN_NETWORKS.
SCIM_TOKEN = secrets_source.resolve("SCIM_TOKEN")
if SCIM_TOKEN and len(SCIM_TOKEN) < 32:
    sys.exit("SCIM_TOKEN must be at least 32 characters (it drives session revocation).")


_V4_MAPPED = ipaddress.ip_network("::ffff:0:0/96")       # IPv4-mapped IPv6 space (::ffff:a.b.c.d)


def _normalize(net):
    """An IPv4-mapped IPv6 network as its plain IPv4 form, so a list entry written either way matches the same
    visitors. Incoming addresses are normalized to IPv4 (as_network), so entries must be too, or a mapped-form
    entry would silently match nothing (the kind of quiet no-op v22 fixed for the whole-list case)."""
    if net.version == 6 and net.subnet_of(_V4_MAPPED):
        v4 = ipaddress.ip_address(int(net.network_address) & 0xFFFFFFFF)
        return ipaddress.ip_network("%s/%d" % (v4, net.prefixlen - 96), strict=False)
    return net


def _nets(name, default):
    raw = os.getenv(name, default).strip()
    if raw == "*":
        return [ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0")]
    try:
        return [_normalize(ipaddress.ip_network(x.strip(), strict=False)) for x in raw.split(",") if x.strip()]
    except ValueError as e:
        sys.exit("%s: %s" % (name, e))


# Where admin requests may come from (the visitor address Fortress sees). Default: private networks only.
ADMIN_NETWORKS = _nets("ADMIN_NETWORKS", "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7")
BLOCK_IPS = _nets("BLOCK_IPS", "")       # always refused
ALLOW_IPS = _nets("ALLOW_IPS", "")       # your own machines (uptime monitors...): no check, bans or rate limits
ACL_REFRESH = 5                          # seconds: list changes reach every instance within this time


def _too_broad(net, kind):
    """Allowlisting a huge range turns Fortress off for it; blocking everything locks everyone out."""
    return net.prefixlen < ((8 if net.version == 4 else 32) if kind == "allow" else 1)


for _n in ALLOW_IPS:
    if _too_broad(_n, "allow"):
        sys.exit("ALLOW_IPS entry %s is too broad (at most /8 for IPv4, /32 for IPv6)." % _n)


def as_network(value):
    """An address ("2001:db8::5", "::ffff:1.2.3.4") or address group ("2001:db8::/64") as a network; None if neither."""
    try:
        return _normalize(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return None


class ACL:
    """Allow/block lists: static ones from the environment plus the admin API's (kept in the shared store and
    re-read every ACL_REFRESH seconds, so all instances agree). A store outage keeps the last good lists."""
    nets = {"block": [], "allow": []}
    # O(log n) query structures, lazily (re)built from `nets` whenever the lists change -- see _ensure_prepared.
    block_prepared = None
    allow_prepared = None
    _prep_src = (None, None)
    loaded = 0.0
    loading = None

    @classmethod
    def _ensure_prepared(cls):
        """Rebuild the prepared block/allow structures iff any input list changed (identity compare, O(1)).
        Tracks ALL four inputs -- the static BLOCK_IPS/ALLOW_IPS and the dynamic cls.nets lists -- so a refresh,
        an admin change, or a test that swaps a module global is always reflected and the fast-path structure can
        never go stale relative to the lists it answers for. In production only cls.nets changes (every refresh
        builds new list objects); the build is therefore amortised to once per list change, not per request."""
        bl, al = cls.nets["block"], cls.nets["allow"]
        src = (bl, al, BLOCK_IPS, ALLOW_IPS)
        if cls.block_prepared is None or len(cls._prep_src) != len(src) \
                or any(a is not b for a, b in zip(cls._prep_src, src, strict=False)):
            cls.block_prepared = fastpath.Prepared(BLOCK_IPS + bl)
            cls.allow_prepared = fastpath.Prepared(ALLOW_IPS + al)
            cls._prep_src = src

    @classmethod
    async def refresh(cls):
        out = {"block": [], "allow": []}
        # The lists are one process-wide cache written by the admin API (unbound), so read them unbound too: v31
        # scanned under whichever tenant's request triggered the refresh, so in multi-tenant mode an admin block
        # reached no tenant at all.
        with tenancy.unbound():
            rows = await store.scan("acl:", 10000)
        for key, _ttl in rows:
            _, kind, net = key.split(":", 2)
            try:
                out[kind].append(_normalize(ipaddress.ip_network(net)))
            except (KeyError, ValueError):
                continue
        cls.nets = out          # _ensure_prepared() rebuilds the fast-path structures on the next match()

    @classmethod
    async def _refresh_once(cls):
        try:
            await cls.refresh()
        except StoreDown:
            pass            # a store outage keeps the last good lists
        finally:
            cls.loaded, cls.loading = time.time(), None

    @classmethod
    async def match(cls, ip):
        """'block', 'allow' or None. Blocks win over allows."""
        now = time.time()
        if now - cls.loaded > ACL_REFRESH and cls.loading is None:
            cls.loading = asyncio.ensure_future(cls._refresh_once())
            # Shield the shared refresh: if this request is cancelled (client disconnect) the refresh must keep
            # running for everyone, and it (not this caller) resets `loaded`/`loading` when it finishes -- so a
            # cancelled caller can't leave the lists marked fresh without a reload, which would let an attacker
            # hold off a just-added block entry by disconnecting every ACL_REFRESH seconds. Concurrent callers
            # (loading already set) don't wait; they use the current lists until the refresh lands.
            try:
                await asyncio.shield(cls.loading)
            except StoreDown:
                pass
        a = as_network(ip)
        if a is None:
            return None
        cls._ensure_prepared()
        # An address group (an IPv6 /64, as bans use) is blocked if any blocked entry touches it, and allowed
        # only if an allowed entry covers all of it: unsure always means not allowed.
        if cls.block_prepared.overlaps(a):          # O(log n) over the (possibly large) block list
            return "block"
        if cls.allow_prepared.contains(a):          # allowed only if an entry covers ALL of an address group
            return "allow"
        return None
