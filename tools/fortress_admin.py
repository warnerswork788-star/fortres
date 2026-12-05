#!/usr/bin/env python3
"""Manage a running Fortress: list bans, unban, block or allowlist addresses.

    export FORTRESS_URL=https://example.com      # your site (or Fortress's internal address)
    export FORTRESS_ADMIN_TOKEN=...              # the ADMIN_TOKEN Fortress runs with
    python tools/fortress_admin.py status
    python tools/fortress_admin.py unban 203.0.113.7
    python tools/fortress_admin.py block 198.51.100.0/24 [--ttl 3600]
    python tools/fortress_admin.py allow 192.0.2.10           # e.g. your uptime monitor
    python tools/fortress_admin.py remove block 198.51.100.0/24
    python tools/fortress_admin.py new-key billing-sync      # an API key for an app or script (offline)

Requests must come from ADMIN_NETWORKS (private networks by default). Standard library only.
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request


def call(base, token, sec, action, data=None):
    url = base.rstrip("/") + sec + "/admin/" + action
    if not url.startswith("https://") and not url.startswith(("http://127.0.0.1", "http://localhost", "http://[::1]")):
        sys.exit("Refusing to send the admin token over plain http to a remote host: use https://.")
    req = urllib.request.Request(url, method="POST" if data is not None else "GET",
                                 data=json.dumps(data).encode() if data is not None else None,
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/json",
                                          "Sec-Fetch-Site": "same-origin"})
    try:
        # the URL scheme is checked above (https, or http to this machine only)
        with urllib.request.urlopen(req, timeout=15) as r:  # nosec B310
            return json.load(r)
    except urllib.error.HTTPError as e:
        try:
            detail = json.load(e).get("detail")
        except ValueError:
            detail = ""
        sys.exit("Fortress answered %s %s" % (e.code, detail or "(is the token right, and are you calling from "
                                                           "ADMIN_NETWORKS?)"))


def new_key(name):
    import hashlib
    import re
    import secrets
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", name):
        sys.exit("Key names are 1-32 lowercase letters, digits, - and _ (starting with a letter or digit).")
    key = "fk_" + secrets.token_urlsafe(32)
    print("Key for %s (give it to the client once; Fortress keeps only its hash):\n  %s\n" % (name, key))
    print("Add this to API_KEYS (comma-separated with any others):\n  %s=%s"
          % (name, hashlib.sha256(key.encode()).hexdigest()))
    print("\nThe client sends it with every request:  X-Fortress-Key: %s" % key)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", default=os.getenv("FORTRESS_URL"), help="site URL (or FORTRESS_URL)")
    ap.add_argument("--token", default=os.getenv("FORTRESS_ADMIN_TOKEN"), help="admin token (or FORTRESS_ADMIN_TOKEN)")
    ap.add_argument("--plain", action="store_true", help="Fortress runs without gateway/plug-in mode (/security)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    p = sub.add_parser("unban")
    p.add_argument("who", help="IP address, net:<range>, k:<API key name>, or s:<session id> from a log line")
    p = sub.add_parser("new-key", help="create an API key (works offline; nothing is sent)")
    p.add_argument("name", help="the client's name: lowercase letters, digits, - and _")
    for name in ("block", "allow"):
        p = sub.add_parser(name)
        p.add_argument("cidr")
        p.add_argument("--ttl", type=int, default=0, help="seconds (default: until removed)")
    p = sub.add_parser("remove")
    p.add_argument("list", choices=["block", "allow"])
    p.add_argument("cidr")
    a = ap.parse_args(argv)
    if a.cmd == "new-key":
        return new_key(a.name)
    if not a.url or not a.token:
        ap.error("set --url/--token or FORTRESS_URL/FORTRESS_ADMIN_TOKEN")
    sec = "/security" if a.plain else "/.fortress"
    if a.cmd == "status":
        out = call(a.url, a.token, sec, "status")
    elif a.cmd == "unban":
        out = call(a.url, a.token, sec, "unban", {"who": a.who})
    elif a.cmd in ("block", "allow"):
        out = call(a.url, a.token, sec, a.cmd, {"cidr": a.cidr, "ttl": a.ttl})
    else:
        out = call(a.url, a.token, sec, "remove", {"list": a.list, "cidr": a.cidr})
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
