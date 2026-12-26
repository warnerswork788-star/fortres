# Status page (scaffold)

A static, dependency-free public status page. It renders `status.json`; it does **not** talk to the gateway or
the admin API (that endpoint is token-gated and must stay private), so it keeps working when the gateway is down.

## Use it
1. Host `index.html` + `status.json` on infrastructure **separate from the gateway** (object storage / a static
   host / a different provider) — a status page that dies with the service is useless.
2. Keep `status.json` current. Two common patterns:
   - **Manual:** edit `status.json` during an incident (copy from `status.example.json`).
   - **Automated:** a monitoring job writes `status.json` from its own checks. If it reads Fortress's
     `GET <ADMIN_PATH>selfcheck`, it must do so **server-side with the admin token** and publish only the
     derived public status — never expose the token or the raw readout to the browser.
3. Wire it into your incident process (SECURITY.md) and SLA.

`status` per component is `operational` | `degraded` | `down`. This is a starting point — brand it and expand the
component list to match your deployment. It is scaffolding for your ops program, not a hosted status service.
