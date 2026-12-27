# Egress guard (upstream SSRF hardening)

Fortress makes a few **outbound** connections of its own — chiefly each tenant's `upstream_url`, plus
operator-fixed destinations (the OIDC IdP, SIEM collector, Vault). The semi-trusted one is a **tenant
`upstream_url` set through the control-plane admin API**: an admin — or anyone who steals the admin token —
could otherwise point a tenant's backend at the cloud **metadata** service (`169.254.169.254` /
`metadata.google.internal`) or another internal host. That is SSRF, and the egress guard blocks it.

## What it does

- **Always refuses** link-local / cloud-metadata destinations — `169.254.0.0/16`, `fe80::/10`, `fd00:ec2::/32`,
  and the `metadata.google.internal` hostname — regardless of any allowlist. Nothing legitimate proxies there.
- Enforces an optional **allowlist**, `EGRESS_ALLOW` (hostnames and/or CIDRs): when set, a tenant upstream must
  match it.
- Leaves ordinary **private backends allowed by default** (localhost, RFC1918) — that is where real backends
  live; blocking them would break normal deployments. Tighten with `EGRESS_ALLOW` when you want to.

Hostnames are resolved and **every** resolved IP is checked, so a name that resolves to a metadata/link-local
address is refused too. Enforced wherever a tenant is built — the control-plane `tenant` endpoint and the
tenants file — so a bad `upstream_url` is rejected with `400 … upstream_url refused (…)` and no tenant is
created.

## Configure

```bash
# optional: restrict all tenant upstreams to specific hosts / networks
export EGRESS_ALLOW='app.internal,backend.svc.cluster.local,10.0.0.0/8'
```

`selfcheck` reports `egress_allowlist: on|off`.

## Connect-time pinning (DNS-rebinding / TOCTOU guard)

The allowlist/metadata check above runs when a tenant is configured. To close the gap between that check and the
moment Fortress actually dials the backend — DNS can **rebind** a name to `169.254.169.254` in between — the
**gateway-mode HTTP proxy resolves and validates the upstream host at connect time and dials the validated IP
directly** (`egress.pinned_ip`). The IP that was checked is the IP connected to, so there is no DNS TOCTOU; TLS
SNI and the `Host` header still use the original name (`server_hostname`), so mTLS-to-backend is unaffected. A
name that resolves (even partly) to a link-local/metadata address — including IPv4-mapped/6to4/NAT64 forms — is
refused at connect with a 5xx, for **every** upstream (default and per-tenant), not only at config time. A short
cache bounds the per-connect DNS cost.

## Limits (honest)

- This hardens **Fortress's own upstream connections** (an ingress gateway's SSRF surface). It is **not**
  full outbound **DLP / egress filtering for the protected application** — Fortress sits at ingress and does not
  see the app's own outbound traffic. For that, run the app behind a forward proxy / egress firewall; that is a
  separate control (and a separate product), noted in `docs/ROADMAP.md`.
- Connect-time pinning covers the **gateway-mode HTTP proxy**. The WebSocket relay still resolves via its client
  library, and forward-auth mode doesn't proxy (your proxy connects to the app), so those paths rely on the
  config-time check plus host-level network egress rules — which remain the authoritative control and which this
  guard is defense-in-depth on top of. Pinning the WS relay's resolver is a documented follow-up (`docs/ROADMAP.md`).
