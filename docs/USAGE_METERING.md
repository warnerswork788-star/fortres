# Usage metering & billing API

Fortress already meters gateway **requests** per tenant (for quota and a request-count export). This extends that
into a general **usage-metering backend**: a tenant's app reports its own business metrics — tokens, jobs, GB,
seats, anything — and Fortress aggregates them per tenant per period in the same tenant-isolated store, then
prices them into a billing export. No billing SDK or third-party key lives in the gate.

Multi-tenant only (usage is tenant-scoped).

## Report usage

A trusted backend POSTs to the ingestion endpoint with `METER_TOKEN`:

```
POST /.fortress/meter            (Authorization: Bearer $METER_TOKEN)
    {"tenant": "acme", "metric": "tokens", "quantity": 1500}
 -> {"ok": true, "tenant": "acme", "metric": "tokens", "daily_total": 41200}
```

- `metric` is lowercase `[a-z0-9_-.]`, ≤64 chars. `quantity` is a positive integer.
- The token is trusted to name the `tenant`; run the endpoint reachable only from your own backends.
- Recording is fail-open (a store blip never errors the caller), like all metering.

## Price it (rate card)

`RATE_CARD` is a JSON object mapping metric → price per unit:

```bash
export RATE_CARD='{"req": 0.00001, "tokens": 0.000002, "jobs": 0.05}'
```

## Export for invoicing

Poll the admin API (admin token); counts come from the same store the quota uses:

```
GET /.fortress/admin/usage[?period=day|month]     -> per-tenant REQUEST counts (unchanged)
GET /.fortress/admin/billing[?period=day|month]   -> costed line items:
    {"period": "month",
     "rates": {"tokens": 0.000002, ...},
     "billing": {
        "acme":   {"usage": {"req": 120000, "tokens": 8400000, "jobs": 30}, "cost": 18.3},
        "globex": {"usage": {"req": 5000,   "tokens": 0,       "jobs": 0},  "cost": 0.05}
     }}
```

`billing` costs every metric named in `RATE_CARD` (plus `req`). Unpriced metrics are still recorded and visible;
they just contribute `0` to `cost`.

## Notes

- Counters are retained well past their period (day ~45 days, month ~400 days) so a billing run can read a closed
  period before it is purged.
- Everything is per-process-tenant-namespaced, so one tenant can never see or inflate another's usage.
- This is usage aggregation, not payment processing — feed the export into your invoicing system.
