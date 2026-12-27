"""Fortress: block lists of known-bad addresses, kept up to date. Part of the fortress package; see fortress_app.py.

BLOCKLIST_URLS names lists to load: "spamhaus-drop" (hijacked networks and ones run by criminals), "tor-exits"
(Tor exit nodes: optional, it also blocks people who use Tor for privacy) or your own https:// URLs. A list may be
one address or range per line (JSON lines and comments are fine), OR a STIX 2.x bundle / TAXII envelope (a JSON
object with an "objects" array) -- so a feed URL from a threat-intel platform or a TAXII collection's objects
endpoint works directly. From STIX, only IP indicators ([ipv4-addr:value=...] / [ipv6-addr:value=...], value may
be a CIDR) and ipv4-addr/ipv6-addr observables are taken; domain/URL/hash indicators are ignored (IP block-list).
Every BLOCKLIST_REFRESH seconds each list is downloaded again
in the background; a list that can't be downloaded or looks wrong keeps its last good copy, which is also saved in
the data folder so a restart without network still blocks. Entries that would block private networks, your own
proxies or allowlisted machines, or a huge share of the internet, are ignored: a bad or tampered list can't lock
everyone out. Your own ALLOW_IPS and admin allowlist always win.
"""
from __future__ import annotations
import asyncio
import ipaddress
import json
import os
import re
import sys
import time
from .config import DATA_DIR, TRUSTED, log
from .acl import ALLOW_IPS, as_network
from .observability import gauge

KNOWN = {
    "spamhaus-drop": ["https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json"],
    "tor-exits": ["https://check.torproject.org/torbulkexitlist"],
}
MAX_BYTES = 20 * 1024 * 1024          # per list download
MAX_ENTRIES = 500_000                 # all lists together
_TOKEN = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?|[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:.]+(?:/\d{1,3})?")


def _urls(raw):
    out = []
    for item in (x.strip() for x in raw.split(",") if x.strip()):
        for url in KNOWN.get(item.lower(), [item]):
            host = re.match(r"https?://([^/:]+)", url)
            if not host or not (url.startswith("https://") or host.group(1) in ("127.0.0.1", "localhost")):
                sys.exit("BLOCKLIST_URLS: %r must be spamhaus-drop, tor-exits or an https:// URL." % item)
            out.append(url)
    return out


URLS = _urls(os.getenv("BLOCKLIST_URLS", ""))
try:
    REFRESH = max(900, int(os.getenv("BLOCKLIST_REFRESH", "21600")))
except ValueError:
    sys.exit("Invalid integer for BLOCKLIST_REFRESH")
CACHE = os.path.join(DATA_DIR, "blocklists.json")


def _unsafe(net):
    """Never block: huge ranges, private/loopback/reserved space, your own proxies and allowlisted machines."""
    if net.prefixlen < (8 if net.version == 4 else 16):
        return True
    if net.is_private or net.is_loopback or net.is_link_local or net.is_multicast or net.is_reserved \
            or net.is_unspecified:
        return True
    return any(net.version == t.version and net.overlaps(t) for t in list(TRUSTED) + list(ALLOW_IPS))


# STIX 2.x: pull IP values only from indicator patterns like [ipv4-addr:value = '1.2.3.4'] (value may be a CIDR).
_STIX_PAT = re.compile(r"ipv[46]-addr:value\s*=\s*'([^']+)'")


def _nets_from(tokens):
    out = []
    for tok in tokens:
        try:
            net = ipaddress.ip_network(tok, strict=False)
        except ValueError:
            continue
        if not _unsafe(net):
            out.append(net)
    return out


def _parse_stix(doc):
    """IP/CIDR indicators from a STIX 2.x bundle / TAXII envelope ({"objects": [...]}). Only IP indicators and
    ipv4-addr/ipv6-addr observable objects are taken; domain/URL/hash indicators are ignored (this is an IP
    block-list). Returns None if `doc` is not a recognisable STIX/TAXII object, so the caller can fall back."""
    if not isinstance(doc, dict) or not isinstance(doc.get("objects"), list):
        return None
    toks = []
    for o in doc["objects"]:
        if not isinstance(o, dict):
            continue
        if o.get("type") == "indicator" and isinstance(o.get("pattern"), str):
            toks += _STIX_PAT.findall(o["pattern"])
        elif o.get("type") in ("ipv4-addr", "ipv6-addr") and isinstance(o.get("value"), str):
            toks.append(o["value"])
    return _nets_from(toks)


def parse(text):
    """Addresses and ranges from a list: a STIX 2.x bundle / TAXII envelope (IP indicators only), or one address
    per line with any comments (; or #) and JSON wrapping ignored."""
    try:
        stix = _parse_stix(json.loads(text))
    except (ValueError, TypeError):
        stix = None
    if stix is not None:
        return stix
    nets = []
    for line in text.splitlines():
        line = re.split(r"[;#]", line, maxsplit=1)[0]
        nets += _nets_from(_TOKEN.findall(line))
    return nets


class Matcher:
    """Fast lookup for many ranges: per IP version and prefix length, a set of network numbers."""

    def __init__(self, nets):
        self.tables = {4: {}, 6: {}}
        for n in nets:
            bits = 32 if n.version == 4 else 128
            self.tables[n.version].setdefault(n.prefixlen, set()).add(int(n.network_address) >> (bits - n.prefixlen))
        self.size = sum(len(s) for t in self.tables.values() for s in t.values())

    def overlaps(self, net):
        """True if any listed entry lies inside or around net (an address group such as an IPv6 /64)."""
        bits = 32 if net.version == 4 else 128
        a = int(net.network_address)
        for plen, s in self.tables[net.version].items():
            if plen <= net.prefixlen:
                if (a >> (bits - plen)) in s:
                    return True
            elif any((e << (bits - plen)) >> (bits - net.prefixlen) == a >> (bits - net.prefixlen) for e in s):
                return True
        return False

    def __contains__(self, addr):
        if addr.version == 6 and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        bits = 32 if addr.version == 4 else 128
        a = int(addr)
        return any((a >> (bits - plen)) in s for plen, s in self.tables[addr.version].items())


class Feeds:
    lists = {}                   # url -> [str networks] (last good copy)
    matcher = Matcher([])
    next_refresh = 0.0
    task = None

    @classmethod
    def rebuild(cls):
        nets = []
        for entries in cls.lists.values():
            for e in entries:
                try:
                    nets.append(ipaddress.ip_network(e))
                except ValueError:
                    continue
        cls.matcher = Matcher(nets[:MAX_ENTRIES])

    @classmethod
    def load_cache(cls):
        try:
            with open(CACHE, encoding="utf-8") as f:
                data = json.load(f)
            cls.lists = {u: [str(n) for n in parse("\n".join(v))] for u, v in data.items()
                         if u in URLS and isinstance(v, list)}
        except (OSError, ValueError, TypeError):
            cls.lists = {}
        cls.rebuild()

    @classmethod
    def save_cache(cls):
        tmp = CACHE + ".tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(cls.lists, f)
            os.replace(tmp, CACHE)
        except OSError as e:
            log.warning("block lists not saved (%s)", type(e).__name__)

    @classmethod
    async def fetch(cls, client, url):
        async with client.stream("GET", url) as r:
            if r.status_code != 200:
                raise ValueError("HTTP %d" % r.status_code)
            body = b""
            async for chunk in r.aiter_bytes():
                body += chunk
                if len(body) > MAX_BYTES:
                    raise ValueError("larger than %d bytes" % MAX_BYTES)
        return parse(body.decode("utf-8", "replace"))

    @classmethod
    async def refresh(cls):
        import httpx
        changed = False
        # trust_env=False: ignore ambient HTTP(S)_PROXY/NO_PROXY so a stray environment variable can't silently
        # redirect security-data fetches (matches Alerts). BLOCKLIST_URLS are operator-configured and the content
        # must parse as an IP list (size-capped, with a "looks wrong" guard), so a hostile redirect to an internal
        # address yields no usable data; still, keep redirects few.
        async with httpx.AsyncClient(timeout=30, follow_redirects=True, max_redirects=3, trust_env=False) as client:
            for url in URLS:
                try:
                    nets = await cls.fetch(client, url)
                except Exception as e:            # network, HTTP or format trouble: keep the last good copy
                    log.warning("block list %s not updated (%s); keeping %d entries", url, str(e)[:80],
                                len(cls.lists.get(url, [])))
                    continue
                old = len(cls.lists.get(url, []))
                if not nets or (old > 100 and len(nets) < old // 4):
                    log.warning("block list %s looks wrong (%d entries, had %d); keeping the last good copy",
                                url, len(nets), old)
                    continue
                cls.lists[url] = [str(n) for n in nets]
                changed = True
                log.info("block list %s: %d entries", url, len(nets))
        if changed:
            cls.rebuild()
            cls.save_cache()

    @classmethod
    def _schedule(cls):
        now = time.time()
        if URLS and now >= cls.next_refresh and (cls.task is None or cls.task.done()):
            cls.next_refresh = now + REFRESH
            cls.task = asyncio.ensure_future(cls.refresh())

    @classmethod
    def blocked(cls, ip):
        """True when ip is on a loaded list. Starts a background refresh when one is due; never waits for it."""
        if not URLS:
            return False
        cls._schedule()
        net = as_network(ip)
        if net is None:
            return False
        if net.num_addresses == 1:
            return net.network_address in cls.matcher
        return cls.matcher.overlaps(net)        # an address group: blocked if any listed entry touches it


if URLS:
    Feeds.load_cache()
    log.info("block lists: %s (%d entries from the last saved copy)", ", ".join(URLS), Feeds.matcher.size)
gauge("fortress_blocklist_entries", "Addresses and ranges on the loaded block lists.", lambda: Feeds.matcher.size)
