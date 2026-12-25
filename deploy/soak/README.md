# Soak deployment (Gate 0.2)

A production-shaped, multi-tenant, fail-closed Fortress for the ≥2-week soak described in `docs/SOAK_PLAN.md`:
shared Redis store, the slowloris guard (image default), `MULTI_TENANT=1`, two sample backends, per-tenant
quotas. **This is a template** — swap the sample backends and tenant table for yours, and run it on
representative infrastructure at your target scale.

## Run
```
cd deploy/soak
cp tenants.example.json tenants.json          # edit hostnames + a 32+ char secret per tenant
SERVER_SECRET=$(python -c "import secrets;print(secrets.token_hex(32))") \
GATEWAY_SECRET=$(python -c "import secrets;print(secrets.token_hex(32))") \
ADMIN_TOKEN=$(python -c "import secrets;print(secrets.token_hex(32))") \
  docker compose up -d --build
```
Put **real TLS** in front of `127.0.0.1:8000` (your load balancer / Caddy / nginx) — the gate runs with
`COOKIE_SECURE=true`. Point DNS (or `/etc/hosts` for a lab) for each tenant hostname at that TLS endpoint.

## Drive the soak
```
python ../../attacks/soak.py --url https://<your-endpoint> --seconds 1209600 \
    --concurrency <match target RPS> --p99-ms <budget> --max-5xx 0 --max-error-frac 0.001
```
Follow `docs/SOAK_PLAN.md` for the acceptance numbers, the failure-injection drills (worker kill, Redis outage,
backend stall, slow-drip, cross-tenant), and the sign-off checklist.

## Control plane during the soak
Onboard / list / remove tenants live with the admin token (see `docs/GATE0.md` and the admin API):
```
curl -H "Authorization: Bearer $ADMIN_TOKEN" https://<endpoint>/.fortress/admin/tenants
curl -H "Authorization: Bearer $ADMIN_TOKEN" https://<endpoint>/.fortress/admin/usage?period=day
```

## Notes
- `ADMIN_NETWORKS` defaults to private ranges; restrict it to your admin network for a real deployment.
- Redis here keeps no disk state (soak counters are ephemeral); use a managed/persistent Redis in production.
- The sample `nginxdemos/hello` backends are stand-ins — replace with backends that resemble your real apps so
  latency and error numbers mean something.
