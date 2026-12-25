# Privacy Policy + Data Processing Addendum — OUTLINE (not legal advice; counsel + privacy must draft)

A security gateway sees request metadata and, in some configs, request content — so data handling is central.
Map what Fortress actually processes before counsel drafts; the honest data map is the hard part, and it must
match the code.

## Data map (fill from the deployment — this drives everything below)
- **What transits the gate**: client IPs, Host, User-Agent, headers, cookies, request/response bodies (gateway
  mode forwards them), WebSocket frames.
- **What Fortress stores**: bans, rate counters, sessions/CSRF, PoW challenges, login-lockout *hashes* (account
  names are keyed-hashed, not stored in clear — see `login.account_key`), the audit hash-chain, per-tenant usage
  counters. In multi-tenant mode these are namespaced per tenant.
- **Retention**: store entries are TTL'd (bans/sessions/counters); usage counters persist ~45 days (day) / ~400
  days (month) for billing; logs/audit per your config. State each concrete retention.
- **Where it lives**: the store (Redis/SQLite), logs, metrics, the tenants file (contains per-tenant secrets).

## Privacy Policy sections
1. Who the controller/processor is; contact / DPO `[…]`.
2. What personal data is processed and why (security, abuse prevention, metering) — the lawful basis.
3. Sources; recipients/sub-processors `[hosting, Redis, email/alert, billing]`.
4. International transfers `[mechanism]`.
5. Retention (from the data map).
6. Data-subject rights and how to exercise them.
7. Cookies/similar (the gate's own session/CSRF cookies — document them).
8. Security measures; breach notification.
9. Changes & contact.

## DPA sections (when you process customer End Users' personal data on their behalf)
1. Roles — customer = controller, you = processor; subject-matter, duration, nature, purpose, data categories.
2. Processing only on documented instructions; confidentiality of personnel.
3. Security measures (reference the audit + the technical controls).
4. **Sub-processors** — list, and change-notification rights.
5. Assistance — data-subject requests, DPIAs, breach notification **timelines** `[e.g. within N hours of
   awareness]`.
6. Deletion/return of data on termination.
7. Audits & information rights.
8. International transfers (SCCs or equivalent).
9. Liability, order of precedence with the main agreement.
