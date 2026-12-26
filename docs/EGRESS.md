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

## Limits (honest)

- This hardens **Fortress's own upstream connections** (an ingress gateway's SSRF surface). It is **not**
  full outbound **DLP / egress filtering for the protected application** — Fortress sits at ingress and does not
  see the app's own outbound traffic. For that, run the app behind a forward proxy / egress firewall; that is a
  separate control (and a separate product), noted on the platform roadmap.
- Configuration-time DNS resolution is best-effort and does not defend against DNS-rebinding at connect time;
  host-level network egress rules remain the authoritative control. The guard is defense-in-depth on top of them.
