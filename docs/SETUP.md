# Fortress — setup guide

Put Fortress in front of your web app so only requests that pass the gate reach it. This is the practical
getting-started; see `README.md` for the full option list and `docs/READINESS.md` for the honest "is it ready"
picture (short version: solid to self-host in front of your own app after your own load test; **not** yet
something to resell as a paid service — see `docs/GATE0.md`).

## 1. Prerequisites
- A domain and a way to terminate HTTPS in front of Fortress (your load balancer, Caddy, nginx, or a cloud LB).
- Your app reachable only on a private network (never directly from the internet — Fortress is the only door).
- Docker (quickest) or Kubernetes + Helm, or Python 3.11+.

## 2. Generate secrets (never reuse or commit these)
```
SERVER_SECRET=$(python -c "import secrets;print(secrets.token_hex(32))")   # keys every cookie/session
GATEWAY_SECRET=$(python -c "import secrets;print(secrets.token_hex(32))")  # your app checks X-Fortress-Auth
```

## 3a. Run with Docker Compose (quickest)
Copy `docker-compose.example.yml` to `docker-compose.yml`, set `ALLOWED_HOSTS` and `UPSTREAM_URL` to your app,
then:
```
SERVER_SECRET=$SERVER_SECRET GATEWAY_SECRET=$GATEWAY_SECRET docker compose up -d
```
Only Fortress publishes a port (bound to localhost); your app has no `ports:` entry. Put HTTPS in front of
port 8000.

## 3b. Run on Kubernetes (Helm)
```
helm install fortress charts/fortress \
  --set secrets.serverSecret=$SERVER_SECRET --set secrets.gatewaySecret=$GATEWAY_SECRET \
  --set fortress.allowedHosts=example.com --set ingress.host=example.com \
  --set ingress.app.service=your-app --set ingress.app.port=80
```
Pick your ingress controller with `--set ingress.controller=traefik|istio|envoy-gateway|ingress-nginx`. For
multiple replicas, set `fortress.store=redis` and `secrets.redisUrl` (bans/limits are shared across copies).

## 3c. Run from source
```
pip install fastapi uvicorn h11                 # + redis if STORE=redis
SERVER_SECRET=$SERVER_SECRET ALLOWED_HOSTS=example.com UPSTREAM_URL=http://127.0.0.1:3000 \
GATEWAY_SECRET=$GATEWAY_SECRET \
  uvicorn fortress_app:app --http fortress_app:GuardedH11Protocol --host 0.0.0.0 --port 8000
```
Always run with `--http fortress_app:GuardedH11Protocol` (the slowloris guard).

## 4. Make your app trust only Fortress
Your app should reject any request whose `X-Fortress-Auth` header doesn't equal `GATEWAY_SECRET`, and must not be
reachable except through Fortress (private network / firewall). Drop-in middleware for common stacks is in
`integrations/` and `examples/`.

## 5. Verify
- A browser hitting your domain gets the check page once, then your app.
- `curl https://example.com/` without passing the check is challenged (401), not forwarded.
- A honeypot path (e.g. `/.git/config`) is refused and the client is flagged.
- If you enabled metrics: `curl -H "Authorization: Bearer $METRICS_TOKEN" https://example.com/.fortress/metrics`.

## 6. Common options (set as env / Helm `fortress.extraEnv`)
- `GATEWAY_OPEN_PATHS=/webhooks/stripe,/api/public/` — paths machine clients hit that can't solve a check.
- `LOGIN_PATHS=/login` — Fortress limits password-guessing against your sign-in form.
- `API_KEYS=...` — let apps/scripts through with a key (`tools/fortress_admin.py new-key`).
- `BLOCKLIST_URLS=spamhaus-drop` — refuse known-bad networks, kept current.
- `ADMIN_TOKEN` + `ADMIN_NETWORKS` — enable the admin API (bans, allow/block lists, and tenants).

## 7. Multiple tenants (optional, one deployment for many customers)
Set `MULTI_TENANT=1` and `TENANTS_FILE=/path/tenants.json` (template: `deploy/soak/tenants.example.json`). Each
tenant is resolved by Host and isolated in both the store and the signing crypto, with its own `upstream_url` and
optional `policy.quota_day`. Onboard/list/remove tenants live via the admin API
(`GET/POST /.fortress/admin/tenants`, `GET /.fortress/admin/usage`); a read-only dashboard is in
`deploy/dashboard/`, and a usage→billing bridge in `billing/`. **Before offering this as a paid service, read
`docs/GATE0.md`** — multi-tenant isolation should get an independent audit and a production soak first.

## Getting help / reporting issues
Security reports: see `SECURITY.md`. Fortress is Apache-2.0 and ships "as is" — run your own load/soak test at
your scale before trusting it in production (`attacks/soak.py`, `docs/SOAK_PLAN.md`).
