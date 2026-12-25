# Fortress — third-party security audit brief (Gate 0.1)

Hand this to the firm you engage for the independent security audit (see `docs/GATE0.md`, Gate 0.1). It tells
them what Fortress is, where its trust boundaries are, what to attack, and what a passing result looks like.
Fill in the bracketed `[…]` logistics before sending.

> This brief is written by the project. It is a starting map, **not** a scope limit — the auditor should test
> anything they judge relevant, including areas this brief doesn't mention.

## 1. What Fortress is
A hardened reverse-proxy / forward-auth security gateway that sits in front of a web app. Two modes:
- **Gateway mode** (`UPSTREAM_URL`): Fortress terminates the client connection, runs the gate, and forwards only
  requests that pass to the backend. The backend is assumed reachable **only** through Fortress.
- **Forward-auth mode** (`FORWARD_AUTH`): an existing proxy (nginx/Traefik/Caddy/Envoy/HAProxy) asks Fortress to
  judge each request; Fortress returns allow/deny, the proxy serves the app.

It also offers an **optional multi-tenant** layer (`MULTI_TENANT=1`): one deployment fronts many tenants, each
resolved by Host, isolated in both the store namespace and the signing crypto, with per-tenant upstreams, quotas
and a control plane. **This is the newest and highest-priority area to audit** (see §4).

Stack: Python 3.11+, FastAPI/ASGI, a custom h11 keep-alive upstream client, a pluggable store (memory / SQLite /
Redis). ~4,700 lines of core Python. Apache-2.0, ships "as is".

## 2. Threat model (what it's meant to stop)
Unauthenticated/abusive traffic reaching the backend: automated scanning, credential stuffing and login
brute-force, scraping and bot/agent traffic, L7 floods and slowloris, request smuggling / desync, header and
Host spoofing, cache poisoning, SSRF via the proxy path, session/CSRF forgery, and (multi-tenant) one tenant
affecting or reading another. The in-repo `fortress_app.py` header ("SECURITY NOTES") and `docs/` state the
intended guarantees; treat those as the claims to falsify.

## 3. Trust boundaries
1. **Internet → Fortress** — the primary boundary. Everything before the gate verdict is attacker-controlled.
2. **Fortress → backend** — Fortress must forward only clean, unspoofable requests; the backend trusts Fortress's
   `x-fortress-*` headers, so forging/injecting those from the client must be impossible.
3. **Fortress → store** (Redis/SQLite) — holds bans, rate counters, sessions, challenges, audit chain.
4. **Operator → admin API** (`ADMIN_TOKEN` + `ADMIN_NETWORKS`) — bans, allow/block lists, and tenant lifecycle.
5. **(Multi-tenant) tenant ↔ tenant** — the isolation boundary: store namespace `t:<id>:` and per-tenant signing
   keyring. A token, counter, ban, session or connection of one tenant must never reach another.

## 4. Highest-priority areas
- **Multi-tenancy isolation** (`fortress/tenancy.py`, `stores.Guarded`, `helpers._h/_h_valid`, `gateway`
  per-tenant pools, `middleware` Host→tenant binding). Try to make tenant A's cookie/session/ban/quota/counter or
  a pooled upstream connection affect or be visible to tenant B; try to bypass Host→tenant resolution; try to
  reach another tenant's backend. Review the control plane (`admin_api`) for privilege and persistence flaws.
- **Request handling / smuggling** (`fortress/protocol.py`, `gateway.py`, `GuardedH11Protocol`): CL/TE desync in
  both directions (client→gate, backend→gate), pipelining, framing ambiguity, header injection, the upstream
  connection pool (poisoning), path normalization (`helpers.canon` — a deliberate bounded 2× decoder).
- **Crypto** (`helpers._mac/_h/_h_valid`, keyring rotation, sessions, CSRF, MFA/TOTP, audit hash-chain): keyed
  length-prefixed MACs; look for forgery, replay, truncation, cross-context reuse, and timing.
- **Identity & limits** (`helpers`, `networks`, `acl`, `login`): client-IP derivation and trusted-proxy handling
  (spoofing `X-Forwarded-For`), rate/ban evasion, login-lockout bypass.
- **Fail-closed behaviour**: store outage (`StoreDown`), overload, slow bodies — verify the gate fails closed and
  never bypasses, except where `FAIL_OPEN` is explicitly set.

## 5. Assets provided to the auditor
Full source + git history; this `docs/` set (`GATE0.md`, `READINESS.md`); the test corpus — `attacks/`
(~570-case attack suite + `benchmark.py` + `soak.py`), `tests/` (unit/property/integration), `fuzz/`
(coverage-guided atheris targets), `tools/mutate.py` (mutation testing); CI definitions in `.github/workflows/`.
A disposable deployment will be stood up for live testing: `[URL]`, with `[credentials / tenant table]`.

## 6. Out of scope / known non-goals
The demo app behind the gateway (it's a stand-in, not the product); the operator's own backend; anything the
Apache-2.0 "no warranty" terms cover. Please still **report** anything found in these, flagged as such.

## 7. Deliverables expected from the audit
A written report with findings rated by severity (CVSS or the firm's scale), reproduction steps, and remediation
guidance; a readout call; and a **re-test** after fixes. Acceptance for Gate 0.1: **no unresolved High/Critical
findings**, all fixes re-tested.

## 8. Logistics
Engagement window `[dates]`. Methodology: grey-box (source + running instance). Point of contact `[name/email]`.
Responsible disclosure / embargo: `[terms]`. Test instance teardown date: `[date]`. Rules of engagement:
`[rate limits, hours, any prod-adjacent constraints]`.
