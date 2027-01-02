# Reference deployment

Two compose files ship with Fortress:

- **`docker-compose.example.yml`** — the minimal production shape: Fortress in front of your app, only Fortress
  publishes a port, shared `GATEWAY_SECRET`. Start here for a real deployment.
- **`docker-compose.platform.yml`** — a **reference that exercises the platform features**, so you can try them
  without wiring infrastructure yourself. It adds Redis as the shared store and turns on the authorization API
  (PDP), the access portal and usage metering against a demo upstream.

## Run the platform reference

```bash
SERVER_SECRET=$(python -c "import secrets;print(secrets.token_hex(32))") \
GATEWAY_SECRET=$(python -c "import secrets;print(secrets.token_hex(32))") \
docker compose -f docker-compose.platform.yml up
```

Then exercise it (all via `Host: localhost`, port 8000):

```bash
# liveness
curl -H 'Host: localhost' http://127.0.0.1:8000/.fortress/healthz

# PDP: ask for an authorization decision (same engine the gate enforces)
curl -H 'Host: localhost' -H 'Authorization: Bearer demo-authz-token' \
     -d '{"resource":"/admin","action":"GET","subject":{"groups":["admins"]}}' \
     http://127.0.0.1:8000/.fortress/authz
# -> {"allow":true,"reason":"rule:/admin","shadow":false}

# the access portal (JSON form) — shows apps the identity is entitled to
curl -H 'Host: localhost' -H 'Accept: application/json' http://127.0.0.1:8000/.fortress/apps
```

`examples/reference-policy.json` is the mounted policy the PDP, the gate and the portal all share. Edit it and
restart to change entitlements.

## What's exercisable where

| Feature | Reference has it | Notes |
|---|---|---|
| Gateway + Redis store | yes | sessions, rate limits, bans, metering all land in Redis |
| Authorization PDP | yes | `AUTHZ_TOKEN=demo-authz-token` |
| Access portal | yes | `/​.fortress/apps`; richer with an OIDC identity |
| Usage metering / billing | token set | **multi-tenant only** — set `MULTI_TENANT` + a tenants file to record metrics |
| Decision webhooks | off | set `WEBHOOK_URL` to your sink |
| Agent governance | off | uncomment `AGENT_PASSPORT`; mint with `fortress agent passport <id>` |
| OIDC / MFA | off | add an IdP (e.g. Keycloak/Dex) and the `OIDC_*` / MFA env; see `docs/` |

This is a **demo** (ephemeral Redis, a stand-in upstream, demo tokens) — not a hardened deployment. For
production, start from `docker-compose.example.yml`, set real secrets, and enable only the features you need.
