"""Fortress: networks. Part of the fortress package; see fortress_app.py for the documentation.

Attackers who rent many addresses stay under every per-address limit. Addresses that sit next to each other
usually belong to the same network (a hosting company's block, one customer's range), so Fortress also counts by
network: a /24 for IPv4, a /48 for IPv6.

  NET_RATE_MAX        requests per RATE_LIMIT_WINDOW from visitors without a session, per network (refused with 429
                      over it, never a strike: the network may be shared with people who did nothing wrong)
  NET_SESSION_MAX     verification attempts per minute per network
  NET_BAN_AFTER       after this many addresses of one network are banned within BAN_TTL, the whole network is
                      banned for BAN_TTL too. People there who already hold a session keep it, and anyone else can
                      still get in by solving the harder "appeal" check, like a banned address. 0 turns it off.

Optional, with a network-owner database (ASN_DB: the ip2asn-combined.tsv file from iptoasn.com, or any file in its
tab-separated format "first address, last address, AS number, country, owner"):

  BLOCK_ASNS          AS numbers refused outright (e.g. a hosting company your visitors never come from)
  HOSTING_ASNS        AS numbers whose visitors must solve a harder check (HOSTING_BITS more bits: 2 = 4x the work).
                      Hosting and cloud companies are where most bots run; people rarely browse from them.
"""
from __future__ import annotations
import bisect
import gzip
import ipaddress
import os
import sys
from .config import RATE_LIMIT_MAX, _int, log

NET_RATE_MAX = _int("NET_RATE_MAX", RATE_LIMIT_MAX * 10, 1)
NET_SESSION_MAX = _int("NET_SESSION_MAX", 200, 1)
NET_BAN_AFTER = _int("NET_BAN_AFTER", 5, 0)
HOSTING_BITS = _int("HOSTING_BITS", 2, 0, 4)


def _asns(name):
    out = set()
    for x in os.getenv(name, "").replace("AS", "").replace("as", "").split(","):
        x = x.strip()
        if not x:
            continue
        if not x.isdigit() or not 0 < int(x) < 2 ** 32:
            sys.exit("%s must be AS numbers like 64496,AS64497 (got %r)." % (name, x))
        out.add(int(x))
    return frozenset(out)


BLOCK_ASNS = _asns("BLOCK_ASNS")
HOSTING_ASNS = _asns("HOSTING_ASNS")
ASN_DB = os.getenv("ASN_DB", "").strip()
if (BLOCK_ASNS or HOSTING_ASNS) and not ASN_DB:
    sys.exit("BLOCK_ASNS and HOSTING_ASNS need ASN_DB (a network-owner database such as iptoasn.com's "
             "ip2asn-combined.tsv).")


def network_of(addr):
    """The network a visitor's address belongs to, as a key: '1.2.3.0/24' or '2001:db8:1::/48'. None if unusable.
    Accepts an exact address or the /64 that bans use for IPv6."""
    try:
        if "/" in str(addr):
            net = ipaddress.ip_network(addr, strict=False)
            a = net.network_address
        else:
            a = ipaddress.ip_address(addr)
    except ValueError:
        return None
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return str(ipaddress.ip_network("%s/%d" % (a, 24 if a.version == 4 else 48), strict=False))


class Owners:
    """Address ranges -> AS number, from ASN_DB. Two sorted lists per IP version; a lookup is one bisect."""
    starts = {4: [], 6: []}
    ends = {4: [], 6: []}
    asn = {4: [], 6: []}

    @classmethod
    def load(cls, path):
        rows = {4: [], 6: []}
        opener = gzip.open if path.endswith(".gz") else open
        try:
            with opener(path, "rt", encoding="utf-8", errors="replace") as f:
                for line in f:
                    parts = line.rstrip("\n").split("\t")
                    if len(parts) < 3 or not parts[2].isdigit() or parts[2] == "0":
                        continue                    # "0" marks addresses that nobody announces
                    try:
                        lo, hi = ipaddress.ip_address(parts[0]), ipaddress.ip_address(parts[1])
                    except ValueError:
                        continue
                    if lo.version != hi.version or int(hi) < int(lo):
                        continue
                    rows[lo.version].append((int(lo), int(hi), int(parts[2])))
        except OSError as e:
            sys.exit("Cannot read ASN_DB %s: %s" % (path, e))
        for v in (4, 6):
            rows[v].sort()
            cls.starts[v] = [r[0] for r in rows[v]]
            cls.ends[v] = [r[1] for r in rows[v]]
            cls.asn[v] = [r[2] for r in rows[v]]
        n = len(rows[4]) + len(rows[6])
        if not n:
            sys.exit("ASN_DB %s has no usable ranges (expected iptoasn.com's tab-separated format)." % path)
        log.info("network-owner database: %d ranges", n)

    @classmethod
    def of(cls, addr):
        """AS number for an exact address (or the first address of a /64), None if unknown."""
        try:
            a = ipaddress.ip_network(addr, strict=False).network_address if "/" in str(addr) \
                else ipaddress.ip_address(addr)
        except ValueError:
            return None
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        n, v = int(a), a.version
        i = bisect.bisect_right(cls.starts[v], n) - 1
        if i >= 0 and n <= cls.ends[v][i]:
            return cls.asn[v][i]
        return None


if ASN_DB:
    Owners.load(ASN_DB)


def owner_verdict(addr):
    """'block' for BLOCK_ASNS, 'hosting' for HOSTING_ASNS, else None."""
    if not (BLOCK_ASNS or HOSTING_ASNS):
        return None
    asn = Owners.of(addr)
    if asn in BLOCK_ASNS:
        return "block"
    if asn in HOSTING_ASNS:
        return "hosting"
    return None
