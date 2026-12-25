# Control-plane dashboard (operator tool)

A single static `index.html` — no build, no dependencies, no CDN. Open it from disk on a trusted machine inside
your `ADMIN_NETWORKS`, paste your Fortress URL + admin token, and view tenants and per-tenant usage. It calls the
Fortress admin API **from your browser**; the token is never stored or sent anywhere else.

```
# open directly:
xdg-open deploy/dashboard/index.html      # or just double-click it
```

Read-only by design (list tenants, read usage — secrets are never returned by the API). Onboard/update/remove
tenants through the admin API directly (see `docs/GATE0.md` and the admin endpoints). **Do not host this page
publicly or embed a token in it.**
