"""Usage -> billing bridge for multi-tenant Fortress.

Polls Fortress's per-tenant usage (the admin `usage` endpoint added with the control plane) and reports it to a
billing system -- Stripe metered billing by default. It runs OUTSIDE the gate: it only *reads* the admin usage
endpoint over HTTPS, so it can never affect request handling or tenant isolation. No secret is hardcoded -- the
Fortress admin token and the Stripe key are read from the environment.

Design notes
------------
* Reports with Stripe action="set": each run SETS the period's cumulative count for a tenant's subscription item,
  so re-running (cron overlap, a retry, a crash) can never double-bill -- it just re-sets the same total.
* A tenant with no mapping is skipped and reported, never guessed -- you bill only tenants you deliberately map.
* The reporter is injectable, so tests exercise the whole flow with a fake and no network, and `--dry-run` shows
  exactly what would be billed without calling Stripe.

Usage
-----
    FORTRESS_ADMIN_TOKEN=...  STRIPE_API_KEY=sk_live_...  \
    python -m billing.usage_sync --url https://gateway.example.com \
        --map billing/tenant_map.json --period month           # report to Stripe

    FORTRESS_ADMIN_TOKEN=... python -m billing.usage_sync --url https://gateway.example.com \
        --map billing/tenant_map.json --period month --dry-run  # show, don't bill

tenant_map.json maps Fortress tenant id -> Stripe subscription item id:
    {"tenant-a": "si_ABC123", "tenant-b": "si_DEF456"}
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time

log = logging.getLogger("fortress.billing")

ADMIN_PREFIX = "/.fortress/admin/"      # gateway-mode admin path; override with --admin-prefix for other configs
STRIPE_API = "https://api.stripe.com/v1"


def fetch_usage(base_url, admin_token, period="month", admin_prefix=ADMIN_PREFIX, client=None):
    """Return {tenant_id: request_count} from Fortress's admin usage endpoint. Raises on a non-200 answer so a
    broken poll fails loudly instead of billing zeros."""
    import httpx
    url = base_url.rstrip("/") + admin_prefix + "usage"
    owns = client is None
    client = client or httpx.Client(timeout=15)
    try:
        r = client.get(url, params={"period": period}, headers={"authorization": "Bearer " + admin_token})
        if r.status_code != 200:
            raise RuntimeError("usage poll failed: HTTP %d %s" % (r.status_code, r.text[:200]))
        data = r.json().get("usage", {})
        if not isinstance(data, dict):
            raise RuntimeError("unexpected usage payload")
        return {str(k): int(v) for k, v in data.items()}
    finally:
        if owns:
            client.close()


class DryRunReporter:
    """Logs what would be billed; makes no external call."""
    def report(self, item_id, quantity, idempotency_key, timestamp):
        log.info("[dry-run] would set usage: item=%s quantity=%d ts=%d key=%s",
                 item_id, quantity, timestamp, idempotency_key)
        return "dry-run"


class StripeReporter:
    """Reports usage to Stripe metered billing (action=set -> idempotent re-runs). The API key is passed in, never
    read or logged here. Uses the same injected/created httpx client as the poller."""
    def __init__(self, api_key, client=None, base=STRIPE_API):
        import httpx
        self._key = api_key
        self._base = base
        self._client = client or httpx.Client(timeout=20)

    def report(self, item_id, quantity, idempotency_key, timestamp):
        r = self._client.post(
            "%s/subscription_items/%s/usage_records" % (self._base, item_id),
            data={"quantity": quantity, "timestamp": timestamp, "action": "set"},
            headers={"authorization": "Bearer " + self._key, "idempotency-key": idempotency_key},
        )
        if r.status_code >= 300:
            raise RuntimeError("stripe usage report failed for %s: HTTP %d %s"
                               % (item_id, r.status_code, r.text[:200]))
        return r.json().get("id", "ok")


def load_map(path):
    with open(path, encoding="utf-8") as f:
        m = json.load(f)
    if not isinstance(m, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in m.items()):
        raise ValueError("tenant map must be a JSON object of {tenant_id: subscription_item_id}")
    return m


def sync(base_url, admin_token, tenant_map, reporter, period="month", admin_prefix=ADMIN_PREFIX,
         timestamp=None, client=None):
    """Poll usage and report each MAPPED tenant to the reporter. Returns a list of per-tenant results; never
    raises for an unmapped tenant (it is recorded as skipped). The idempotency key pins a run to (period,
    bucket, tenant) so overlapping runs can't double-report."""
    ts = int(timestamp if timestamp is not None else time.time())
    bucket = time.strftime("%Y%m" if period == "month" else "%Y%m%d", time.gmtime(ts))
    usage = fetch_usage(base_url, admin_token, period, admin_prefix, client)
    results = []
    for tenant, qty in sorted(usage.items()):
        item = tenant_map.get(tenant)
        if not item:
            results.append({"tenant": tenant, "quantity": qty, "status": "skipped-unmapped"})
            continue
        key = "fortress:%s:%s:%s" % (period, bucket, tenant)
        try:
            ref = reporter.report(item, qty, key, ts)
            results.append({"tenant": tenant, "item": item, "quantity": qty, "status": "reported", "ref": ref})
        except Exception as e:                      # one tenant's failure must not stop the rest
            log.error("billing report failed for tenant %s: %s", tenant, e)
            results.append({"tenant": tenant, "item": item, "quantity": qty, "status": "error", "error": str(e)})
    return results


def main(argv=None):
    ap = argparse.ArgumentParser(description="Report Fortress per-tenant usage to Stripe metered billing.")
    ap.add_argument("--url", required=True, help="Fortress base URL, e.g. https://gateway.example.com")
    ap.add_argument("--map", required=True, help="tenant_map.json: {tenant_id: stripe_subscription_item_id}")
    ap.add_argument("--period", choices=("day", "month"), default="month")
    ap.add_argument("--admin-prefix", default=ADMIN_PREFIX)
    ap.add_argument("--dry-run", action="store_true", help="show what would be billed; make no Stripe call")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    admin_token = os.environ.get("FORTRESS_ADMIN_TOKEN", "")
    if not admin_token:
        sys.exit("FORTRESS_ADMIN_TOKEN must be set (the Fortress admin API token).")
    tenant_map = load_map(args.map)

    if args.dry_run:
        reporter = DryRunReporter()
    else:
        key = os.environ.get("STRIPE_API_KEY", "")
        if not key:
            sys.exit("STRIPE_API_KEY must be set (or use --dry-run).")
        reporter = StripeReporter(key)

    results = sync(args.url, admin_token, tenant_map, reporter, args.period, args.admin_prefix)
    reported = sum(1 for r in results if r["status"] == "reported")
    skipped = sum(1 for r in results if r["status"].startswith("skipped"))
    errors = sum(1 for r in results if r["status"] == "error")
    for r in results:
        log.info("%s", r)
    log.info("done: %d reported, %d skipped, %d errors", reported, skipped, errors)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
