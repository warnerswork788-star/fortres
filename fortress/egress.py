"""Egress guard: control which destinations Fortress itself may connect to.

Fortress makes a handful of outbound connections (the per-tenant backends set via the control-plane admin API,
plus operator-fixed ones like the OIDC IdP, SIEM and Vault). The semi-trusted input is a **tenant upstream_url**:
an admin -- or anyone who steals the admin token -- could otherwise point a tenant's backend at the cloud
**metadata** endpoint (169.254.169.254 / metadata.google.internal) or another internal service, i.e. SSRF.

This guard:
- **always refuses** link-local / cloud-metadata destinations (169.254.0.0/16, fe80::/10, metadata.google.internal),
  because nothing legitimate should proxy there;
- enforces an optional **allowlist** (`EGRESS_ALLOW`, hostnames and/or CIDRs) -- when set, a destination must match;
- leaves ordinary private backends (localhost, RFC1918) **allowed by default**, because that is where real
  backends live -- blocking them would break normal deployments. Tighten with `EGRESS_ALLOW` when you want to.

Hostnames are resolved and **every** resolved IP is checked (a name that resolves to a metadata/blocked address
is refused). This is best-effort SSRF hardening at configuration time; it is not a substitute for network egress
rules on the host, which remain the authoritative control.

The screening logic itself lives in the dependency-free :mod:`fortress.ssrfguard` library (so any program can
reuse it); this module binds it to Fortress's ``EGRESS_ALLOW`` configuration and adds connect-time DNS-rebinding
pinning for the gateway.
"""
import asyncio
import ipaddress
import time
from urllib.parse import urlsplit

from . import ssrfguard
from .config import EGRESS_ALLOW
from .ssrfguard import EgressBlocked  # noqa: F401 - re-exported: callers catch egress.EgressBlocked

# The always-blocked set and the IP-screening primitives live in ssrfguard; alias them here so this module and its
# tests keep the same names, and so the gateway and the standalone library can never screen differently.
_METADATA_HOSTS = ssrfguard.METADATA_HOSTS
_BLOCK_NETS = ssrfguard.BLOCK_NETS
_NAT64 = ssrfguard.NAT64
_candidates = ssrfguard.candidates
_blocked_ip = ssrfguard.blocked_ip
_resolve = ssrfguard.resolve

_ALLOW_HOSTS, _ALLOW_NETS = ssrfguard.parse_allow(EGRESS_ALLOW)


def check(url):
    """Return (ok, reason) for an outbound destination URL. ok=False means Fortress must not connect there. The
    always-blocked metadata/link-local set is enforced first; EGRESS_ALLOW (if set) is then required."""
    host = (urlsplit(url).hostname or "").lower().rstrip(".")      # trailing dot ("metadata.google.internal.") too
    return ssrfguard.decide(host, _resolve(host) if host else [], _ALLOW_HOSTS, _ALLOW_NETS, "EGRESS_ALLOW")


def enabled():
    return bool(_ALLOW_HOSTS or _ALLOW_NETS)


# --- connect-time pinning (DNS-rebinding / TOCTOU guard) -------------------------------------------------------
# check() above runs at CONFIG time (tenant upsert). But DNS can rebind between that check and the moment Fortress
# actually opens the upstream connection: a name that resolved to a public IP when configured can resolve to
# 169.254.169.254 at connect time. pinned_ip() closes that gap -- it is called at the moment of connect, resolves
# the host, refuses if it now maps to a link-local/metadata address, and returns ONE validated IP so the caller
# connects to exactly the address that was just checked (the gateway passes server_hostname so TLS/SNI and the
# Host header still use the original name). A short cache bounds the DNS cost; pinning to a validated IP for a few
# seconds is itself safe against rebinding. The always-blocked set is enforced here; the optional EGRESS_ALLOW
# allowlist stays a config-time control so it can't accidentally break a legitimately-configured default backend.
_PIN_TTL = 30.0
_pin_cache = {}        # host -> (expiry, ip)


_RESOLVE_TIMEOUT = 5.0
_PIN_CACHE_MAX = 4096


async def _resolve_async(host, port):
    """All IPs `host` resolves to (async, non-blocking). Overridable in tests. [] on failure or timeout -- a slow
    or malicious resolver must not stall the connect coroutine, so the lookup itself is time-bounded."""
    try:
        infos = await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(host, port or None), _RESOLVE_TIMEOUT)
    except (OSError, UnicodeError, asyncio.TimeoutError):
        return []
    out = []
    for ai in infos:
        try:
            out.append(ipaddress.ip_address(ai[4][0]))
        except ValueError:
            pass
    return out


async def pinned_ip(host, port=0):
    """Resolve `host` and return a single validated IP to connect to, refusing link-local/metadata (rebinding
    guard). Raises EgressBlocked if the host is a metadata name, resolves to a blocked address, or won't resolve."""
    host = (host or "").strip().strip("[]").lower().rstrip(".")
    if not host:
        raise EgressBlocked("no host")
    if host in _METADATA_HOSTS:
        raise EgressBlocked("cloud metadata host")
    now = time.time()
    hit = _pin_cache.get(host)
    if hit and hit[0] > now:
        return hit[1]
    try:
        ips = [ipaddress.ip_address(host)]          # already a literal IP: no DNS
    except ValueError:
        ips = await _resolve_async(host, port)
    if not ips:
        raise EgressBlocked("could not resolve")
    if any(_blocked_ip(ip) for ip in ips):          # ANY blocked answer -> refuse (defeats mixed-answer rebinding)
        raise EgressBlocked("link-local / metadata address")
    chosen = str(ips[0])
    if len(_pin_cache) >= _PIN_CACHE_MAX:            # bound memory: drop expired, then clear if still full
        for k in [k for k, (exp, _) in _pin_cache.items() if exp <= now]:
            del _pin_cache[k]
        if len(_pin_cache) >= _PIN_CACHE_MAX:
            _pin_cache.clear()
    _pin_cache[host] = (now + _PIN_TTL, chosen)
    return chosen
