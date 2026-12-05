#!/usr/bin/env python3
"""Copy Fortress's bans and block lists into the machine's firewall (nftables), so a banned attacker is also shut
out of everything else on the machine: SSH, databases, mail, other sites.

    export FORTRESS_URL=https://example.com FORTRESS_ADMIN_TOKEN=...
    python tools/fortress_firewall.py --never 10.0.0.0/8              # print the nftables rules (changes nothing)
    sudo -E python tools/fortress_firewall.py --never 10.0.0.0/8 --apply --every 60    # keep the firewall in sync

Only useful where attackers connect to this machine directly. Behind a CDN or load balancer every web visitor
arrives from the CDN's addresses: list them (and your own networks) with --never, which is never blocked whatever
Fortress says. Private, loopback and other non-public ranges are never blocked either.

It manages one table of its own (inet fortress) and replaces it in a single step each time, so it never touches
your other rules and never leaves the firewall half-updated. To remove everything: nft delete table inet fortress
Standard library only.
"""
import argparse
import ipaddress
import os
import shutil
# Runs the system's nft with a fixed argument list.
import subprocess  # nosec B404
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fortress_admin import call  # noqa: E402

TABLE = "fortress"


def _net(text):
    try:
        return ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None


def entries(status, never):
    """(network, seconds or None for permanent) for every ban and blocked range Fortress reports that is safe to put
    in a firewall: public, not in `never`, not huge, and not inside another entry."""
    found = []
    for b in status.get("bans", []):
        who = str(b.get("who", ""))
        if who.startswith(("s:", "k:")):        # sessions and API clients aren't addresses
            continue
        net = _net(who[4:] if who.startswith("net:") else who)
        left = b.get("seconds_left")
        if net is not None and isinstance(left, int) and left > 0:
            found.append((net, left))
    for b in status.get("blocked", []):
        net, left = _net(str(b.get("cidr", ""))), b.get("seconds_left")
        if net is not None and (left is None or (isinstance(left, int) and left > 0)):
            found.append((net, left))
    for c in status.get("static_blocked", []):
        net = _net(str(c))
        if net is not None:
            found.append((net, None))
    keep = []
    for net, left in sorted(found, key=lambda e: (e[0].version, e[0].prefixlen)):
        if not net.network_address.is_global or not net.broadcast_address.is_global:
            continue                            # private, loopback, reserved: your own machines
        if net.prefixlen < (8 if net.version == 4 else 16):
            continue                            # a huge share of the internet: never from a firewall sync
        if any(net.overlaps(n) for n in never if n.version == net.version):
            continue
        # nftables refuses overlapping ranges in one set; a range inside a kept one is already blocked. When the
        # outer one expires first, the next sync adds the inner one.
        if any(net.subnet_of(k) for k, _ in keep if k.version == net.version):
            continue
        keep.append((net, left))
    return keep


def script(found):
    """One nftables transaction: recreate table inet fortress with the current entries."""
    def elems(version):
        out = ["%s%s" % (n.network_address if n.num_addresses == 1 else n, " timeout %ds" % left if left else "")
               for n, left in found if n.version == version]
        return " elements = { %s }" % ", ".join(out) if out else ""
    lines = [
        "add table inet %s" % TABLE,
        "delete table inet %s" % TABLE,
        "table inet %s {" % TABLE,
        "  set ban4 { type ipv4_addr; flags interval, timeout;%s }" % elems(4),
        "  set ban6 { type ipv6_addr; flags interval, timeout;%s }" % elems(6),
    ]
    for chain, hook in (("input", "input"), ("forward", "forward")):    # this machine, and containers it hosts
        lines += ["  chain %s { type filter hook %s priority -10; policy accept;" % (chain, hook),
                  "    ip saddr @ban4 drop",
                  "    ip6 saddr @ban6 drop",
                  "  }"]
    lines.append("}")
    return "\n".join(lines) + "\n"


def sync(a, never):
    status = call(a.url, a.token, "/security" if a.plain else "/.fortress", "status")
    found = entries(status, never)
    text = script(found)
    if not a.apply:
        sys.stdout.write(text)
        return 0
    nft = shutil.which("nft")
    if not nft:
        sys.exit("nft (nftables) is not installed.")
    p = subprocess.run([nft, "-f", "-"], input=text, text=True, capture_output=True)  # nosec B603
    if p.returncode:
        print("nft refused the rules: %s" % p.stderr.strip(), file=sys.stderr)
        return 1
    print("firewall: %d addresses/ranges blocked" % len(found), file=sys.stderr)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", default=os.getenv("FORTRESS_URL"), help="site URL (or FORTRESS_URL)")
    ap.add_argument("--token", default=os.getenv("FORTRESS_ADMIN_TOKEN"), help="admin token (or FORTRESS_ADMIN_TOKEN)")
    ap.add_argument("--plain", action="store_true", help="Fortress runs without gateway/plug-in mode (/security)")
    ap.add_argument("--never", default="", help="comma-separated ranges never to block: your CDN, proxies, offices")
    ap.add_argument("--apply", action="store_true", help="load the rules into nftables (needs root)")
    ap.add_argument("--every", type=int, default=0, help="repeat every N seconds (minimum 10)")
    a = ap.parse_args(argv)
    if not a.url or not a.token:
        ap.error("set --url/--token or FORTRESS_URL/FORTRESS_ADMIN_TOKEN")
    never = []
    for c in (x for x in a.never.split(",") if x.strip()):
        n = _net(c)
        if n is None:
            ap.error("--never: %r is not an address or range" % c)
        never.append(n)
    if not a.every:
        return sync(a, never)
    if a.every < 10:
        ap.error("--every must be at least 10 seconds")
    while True:
        try:
            sync(a, never)
        except (SystemExit, OSError) as e:   # Fortress unreachable: keep the last rules, try again later
            print("sync failed: %s" % e, file=sys.stderr)
        time.sleep(a.every)


if __name__ == "__main__":
    sys.exit(main())
