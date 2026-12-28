#!/usr/bin/env python3
"""Sign a tenants bundle for Fortress's signed, epoch-fenced config (CONFIG_SIGNING_KEY).

Takes a plain tenants JSON (a list, or a {"tenants":[...]} object) and emits a signed bundle
{"epoch": N, "tenants": [...], "sig": "..."} that Fortress will accept only if its epoch is >= the last one it
applied. Bump the epoch on every change so a stale bundle can't be replayed to roll policy back.

    CONFIG_SIGNING_KEY=... python -m tools.sign_config tenants.json --epoch 7 > tenants.signed.json

The key is read from the CONFIG_SIGNING_KEY environment variable and never printed.
"""
import argparse
import hashlib
import hmac
import json
import os
import sys


def sign(key, epoch, tenants):
    body = b"fortress-config-v1\n%d\n%s" % (epoch, json.dumps(tenants, sort_keys=True,
                                                             separators=(",", ":")).encode("utf-8", "surrogatepass"))
    return hmac.new(key.encode("utf-8", "surrogatepass"), body, hashlib.sha256).hexdigest()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Sign a Fortress tenants bundle (epoch-fenced).")
    ap.add_argument("file", help="tenants JSON (a list, or {\"tenants\": [...]})")
    ap.add_argument("--epoch", type=int, required=True, help="monotonic epoch; must not decrease between pushes")
    args = ap.parse_args(argv)
    key = os.environ.get("CONFIG_SIGNING_KEY", "")
    if len(key) < 32:
        sys.exit("CONFIG_SIGNING_KEY must be set (32+ chars) in the environment.")
    doc = json.load(open(args.file, encoding="utf-8"))
    tenants = doc["tenants"] if isinstance(doc, dict) and "tenants" in doc else doc
    if not isinstance(tenants, list):
        sys.exit("input must be a JSON list of tenants (or an object with a 'tenants' list).")
    bundle = {"epoch": args.epoch, "tenants": tenants, "sig": sign(key, args.epoch, tenants)}
    json.dump(bundle, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
