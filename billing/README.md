# Usage → billing bridge

Reports Fortress per-tenant usage to a billing system (Stripe metered billing by default). Runs **outside** the
gate — it only reads the admin `usage` endpoint — so it can never affect request handling or tenant isolation.

## Run
```
cp tenant_map.example.json tenant_map.json     # {tenant_id: stripe_subscription_item_id}
FORTRESS_ADMIN_TOKEN=... STRIPE_API_KEY=sk_live_... \
  python -m billing.usage_sync --url https://gateway.example.com --map billing/tenant_map.json --period month
```
Add `--dry-run` (no `STRIPE_API_KEY` needed) to print what would be billed without calling Stripe.

## Schedule it
Run it on a schedule (e.g. hourly for `--period month`, since `action=set` makes re-runs idempotent — each run
sets the period's cumulative total, never double-counting). Example cron:
```
17 * * * *  FORTRESS_ADMIN_TOKEN=... STRIPE_API_KEY=... /usr/bin/python -m billing.usage_sync \
              --url https://gateway.example.com --map /etc/fortress/tenant_map.json --period month >> /var/log/fortress-billing.log 2>&1
```

## Notes
- Secrets come from the environment only — never hardcode them or commit `tenant_map.json` with real ids you
  consider sensitive.
- Only mapped tenants are billed; unmapped tenants are skipped and reported, never guessed.
- Dependency: `httpx` (already used by the project). No Stripe SDK required.
- The real billing numbers must match a plan your Terms/SLA actually offer (see `docs/legal/`).
