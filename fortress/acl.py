"""Fortress: acl. Part of the fortress package; see fortress_app.py for the documentation."""
from __future__ import annotations
import asyncio
import ipaddress
import os
import sys
import time
from .stores import (StoreDown, store)

ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "")
if ADMIN_TOKEN and len(ADMIN_TOKEN) < 32:
    sys.exit("ADMIN_TOKEN must be at least 32 characters (it can unban and allowlist).")


def _nets(name, default):
    raw = os.getenv(name, default).strip()
    if raw == "*":
        return [ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0")]
    try:
        return [ipaddress.ip_network(x.strip(), strict=False) for x in raw.split(",") if x.strip()]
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


class ACL:
    """Allow/block lists: static ones from the environment plus the admin API's (kept in the shared store and
    re-read every ACL_REFRESH seconds, so all instances agree). A store outage keeps the last good lists."""
    nets = {"block": [], "allow": []}
    loaded = 0.0
    loading = None

    @classmethod
    async def refresh(cls):
        out = {"block": [], "allow": []}
        for key, _ttl in await store.scan("acl:", 10000):
            _, kind, net = key.split(":", 2)
            try:
                out[kind].append(ipaddress.ip_network(net))
            except (KeyError, ValueError):
                continue
        cls.nets = out

    @classmethod
    async def match(cls, ip):
        """'block', 'allow' or None. Blocks win over allows."""
        now = time.time()
        if now - cls.loaded > ACL_REFRESH and cls.loading is None:
            cls.loading = asyncio.ensure_future(cls.refresh())
            try:
                await cls.loading
            except StoreDown:
                pass
            finally:
                cls.loaded, cls.loading = now, None
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if any(a in n for n in BLOCK_IPS) or any(a in n for n in cls.nets["block"]):
            return "block"
        if any(a in n for n in ALLOW_IPS) or any(a in n for n in cls.nets["allow"]):
            return "allow"
        return None
