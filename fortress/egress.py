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
"""
import ipaddress
import socket
from urllib.parse import urlsplit

from .config import EGRESS_ALLOW

# Always refused, regardless of the allowlist.
_METADATA_HOSTS = {"metadata.google.internal", "metadata"}
_BLOCK_NETS = [
    ipaddress.ip_network("169.254.0.0/16"),     # IPv4 link-local incl. 169.254.169.254 (AWS/GCP/Azure metadata)
    ipaddress.ip_network("fe80::/10"),          # IPv6 link-local
    ipaddress.ip_network("fd00:ec2::/32"),      # AWS IMDS over IPv6
]


def _parse_allow():
    hosts, nets = set(), []
    for item in EGRESS_ALLOW:
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            hosts.add(item.lower())
    return hosts, nets


_ALLOW_HOSTS, _ALLOW_NETS = _parse_allow()


def _resolve(host):
    """All IPs a host resolves to (the host itself if it is already a literal IP). Empty on failure."""
    try:
        return [ipaddress.ip_address(host)]
    except ValueError:
        pass
    try:
        return [ipaddress.ip_address(ai[4][0]) for ai in socket.getaddrinfo(host, None)]
    except (socket.gaierror, OSError, ValueError, UnicodeError):
        return []


_NAT64 = ipaddress.ip_network("64:ff9b::/96")      # well-known NAT64 prefix: last 32 bits are the real IPv4


def _candidates(ip):
    """The address plus any IPv4 it embeds -- so an IPv4-mapped (::ffff:169.254.169.254), 6to4, or NAT64
    (64:ff9b::169.254.169.254) address can't smuggle a blocked v4 destination past the v6 checks."""
    out = [ip]
    v4 = getattr(ip, "ipv4_mapped", None) or getattr(ip, "sixtofour", None)
    if v4 is not None:
        out.append(v4)
    elif ip.version == 6 and ip in _NAT64:
        out.append(ipaddress.ip_address(int(ip) & 0xFFFFFFFF))
    return out


def _blocked_ip(ip):
    return any(c in n for c in _candidates(ip) for n in _BLOCK_NETS)


def check(url):
    """Return (ok, reason) for an outbound destination URL. ok=False means Fortress must not connect there."""
    host = (urlsplit(url).hostname or "").lower().rstrip(".")      # trailing dot ("metadata.google.internal.") too
    if not host:
        return False, "no host"
    if host in _METADATA_HOSTS:
        return False, "cloud metadata endpoint refused"
    ips = _resolve(host)
    if any(_blocked_ip(ip) for ip in ips):
        return False, "link-local / metadata address refused"
    if _ALLOW_HOSTS or _ALLOW_NETS:
        if host in _ALLOW_HOSTS:
            return True, "allowlisted host"
        if ips and all(any(ip in n for n in _ALLOW_NETS) for ip in ips):
            return True, "allowlisted network"
        return False, "not in EGRESS_ALLOW"
    return True, "ok"


def enabled():
    return bool(_ALLOW_HOSTS or _ALLOW_NETS)
