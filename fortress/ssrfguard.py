"""SSRF / DNS-rebinding egress guard -- a standalone, dependency-free library.

This is the screening logic Fortress uses to decide which outbound destinations are safe to connect to, factored
out so **any** Python program can reuse it without pulling in the gateway or its configuration:

    from fortress.ssrfguard import check
    ok, why = check(user_supplied_url)                      # refuse cloud-metadata / link-local, etc.
    ok, why = check(url, allow=["api.acme.com", "10.0.0.0/8"])   # and require an allowlist match

It **always refuses** cloud-metadata and link-local destinations (169.254.0.0/16 incl. 169.254.169.254,
fe80::/10, AWS IMDS-over-IPv6 fd00:ec2::/32, and the `metadata`/`metadata.google.internal` names), resolving the
host and checking **every** resolved IP, and seeing through IPv4-mapped / 6to4 / NAT64 spellings that try to
smuggle a blocked v4 address past the v6 checks. With an `allow` list it additionally requires the destination to
match; with none it permits ordinary public/private hosts (a deliberate choice -- tighten with `allow`).

It is best-effort hardening at request/config time, not a substitute for host network-egress rules. The module
imports only the standard library, so it is safe to vendor or import on its own.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit


class EgressBlocked(Exception):
    """Raised (by the connect-time guard) when a host resolves to a forbidden link-local / metadata address."""


METADATA_HOSTS = {"metadata.google.internal", "metadata"}      # always refused, regardless of the allowlist
BLOCK_NETS = [
    ipaddress.ip_network("169.254.0.0/16"),     # IPv4 link-local incl. 169.254.169.254 (AWS/GCP/Azure metadata)
    ipaddress.ip_network("fe80::/10"),          # IPv6 link-local
    ipaddress.ip_network("fd00:ec2::/32"),      # AWS IMDS over IPv6
]
NAT64 = ipaddress.ip_network("64:ff9b::/96")    # well-known NAT64 prefix: last 32 bits are the embedded IPv4


def candidates(ip):
    """`ip` plus any IPv4 it embeds -- so an IPv4-mapped (::ffff:169.254.169.254), 6to4, or NAT64
    (64:ff9b::169.254.169.254) address can't smuggle a blocked v4 destination past the v6 checks."""
    out = [ip]
    v4 = getattr(ip, "ipv4_mapped", None) or getattr(ip, "sixtofour", None)
    if v4 is not None:
        out.append(v4)
    elif ip.version == 6 and ip in NAT64:
        out.append(ipaddress.ip_address(int(ip) & 0xFFFFFFFF))
    return out


def blocked_ip(ip):
    """True if `ip` (or any address it embeds) is a link-local / cloud-metadata address that is never allowed."""
    return any(c in n for c in candidates(ip) for n in BLOCK_NETS)


def resolve(host):
    """Every IP `host` resolves to (the host itself if it is already a literal IP). Empty on failure."""
    try:
        return [ipaddress.ip_address(host)]
    except ValueError:
        pass
    try:
        return [ipaddress.ip_address(ai[4][0]) for ai in socket.getaddrinfo(host, None)]
    except (socket.gaierror, OSError, ValueError, UnicodeError):
        return []


def parse_allow(items):
    """Split an allowlist of strings into (literal hostnames, CIDR networks)."""
    hosts, nets = set(), []
    for item in items or ():
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            hosts.add(str(item).lower())
    return hosts, nets


def decide(host, ips, allow_hosts, allow_nets, allow_label="allowlist"):
    """The core verdict, given an already-resolved host. Returns (ok, reason). Shared by check() and by
    Fortress's egress.check() so the gateway and the library can never screen differently."""
    if not host:
        return False, "no host"
    if host in METADATA_HOSTS:
        return False, "cloud metadata endpoint refused"
    if any(blocked_ip(ip) for ip in ips):
        return False, "link-local / metadata address refused"
    if allow_hosts or allow_nets:
        if host in allow_hosts:
            return True, "allowlisted host"
        if ips and all(any(ip in n for n in allow_nets) for ip in ips):
            return True, "allowlisted network"
        return False, "not in " + allow_label
    return True, "ok"


def check(url, allow=()):
    """Return (ok, reason) for an outbound destination URL. ok=False means do not connect there. `allow` is an
    optional iterable of hostnames and/or CIDRs; when given, the destination must match one of them (and still
    must not be a metadata / link-local address)."""
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    allow_hosts, allow_nets = parse_allow(allow)
    return decide(host, resolve(host) if host else [], allow_hosts, allow_nets)
