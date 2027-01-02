# Ops dashboard

A read-only operations UI for Fortress: health, the signed compliance attestation (which controls are enforced),
audit-chain integrity, and per-tenant billing — all fetched live from the admin API. Self-contained static HTML
(no framework, no external resources, CSP-safe); the `ADMIN_TOKEN` is entered in the browser tab and sent only as
a Bearer header.

![dashboard](ui/dashboard.html)

## Run

```bash
fortress dashboard --port 8088          # serves the static UI locally
# open http://127.0.0.1:8088 , enter your gateway URL + ADMIN_TOKEN
```

For production, serve `fortress/ui/dashboard.html` **same-origin** with the gateway (e.g. behind the same TLS
front door) so the admin-API fetches are same-origin and need no CORS. Served cross-origin (as the local CLI is),
the admin API would need CORS headers — the dashboard is primarily a same-origin/ops-local tool.

## What it shows

- **Health** — `GET /admin/selfcheck`: overall ok/degraded + per-component states.
- **Enforced controls** — `GET /admin/attest`: the signed attestation's control flags (on/off).
- **Audit chain** — chain-intact + event count from the attestation.
- **Billing** — `GET /admin/billing?period=month`: per-tenant cost (multi-tenant).

## Verification & scope

Verified by `scripts/dashboard_smoke.js` — a headless-Chromium (Playwright) test that serves the page + a mock
admin API and asserts the live values render (health, controls, `chain intact: true`, billing). Static checks in
`tests/test_dashboard.py` cover the render targets + that nothing external is loaded.

**Read-only by design** (no mutation actions yet — managing bans/tenants/policy from the UI is the next
increment). Bundling the HTML into the frozen binary (so `fortress dashboard` works from the standalone build) is
a follow-on; today it serves from the package/source tree.
