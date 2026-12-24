# Path to "ready to sell": the Gate plan

Companion to `READINESS.md`. That document gives the go/no-go verdict (**not ready to sell as a subscription
service; fine to self-host your own app with caveats**). This one is the concrete plan to change that verdict —
what must be finished, by whom, in what order, and how to know each step is done.

**Honest division of labour.** Items marked **[code]** are buildable in this repo (engineering can finish them).
Items marked **[external]** cannot be produced by writing code — they need an auditor, real production traffic
over time, lawyers, or an operating organisation. The decisive blockers (Gate 0) are **[external]**. No amount of
automated testing or code generation crosses them; claiming otherwise would be a false security assurance.

---

## Where it stands now (engineering)
Substantially complete and heavily self-tested: ~1,700-case attack suite across stores and real proxies,
mutation testing, >100M coverage-guided fuzz executions, property tests, a human pentest (no real finding), and
the backend-direction + concurrency spans now covered. Two real bugs were found and fixed in the most recent
rounds — evidence that the code is *maturing*, which is exactly why Gate 0 (independent validation) comes first.

---

## Gate 0 — Prove it. **Nothing else should be funded until these pass.** [external]

### 0.1 Independent third-party security audit
- **Who:** a reputable application-security firm (not AI, not the author). Budget weeks and real money.
- **Scope to brief them on:** the gate's threat model (see `fortress_app.py` SECURITY NOTES); the trust
  boundary (Fortress is the edge; the backend is assumed reachable only through it); the crypto (keyed
  length-prefixed MACs, rotatable keyring, TOTP, session/CSRF model); request- and backend-direction HTTP
  handling; the store/limit/ban logic; the admin API; and every opt-in feature (breach screening, MFA, audit log,
  mTLS). Hand them the repo, the attack suite, and this plan.
- **Acceptance:** no unresolved High/Critical findings; a written report; all fixes re-tested.

### 0.2 Production soak at target scale
- **Who:** you, on real/representative infrastructure. [code] a load/soak harness can be built from the existing
  `attacks/benchmark.py`; actually running weeks of representative traffic is [external].
- **Plan:** deploy fail-closed (strong `SERVER_SECRET`, `GATEWAY_SECRET`, `STORE=redis` if multi-host,
  `--http fortress_app:GuardedH11Protocol`). Drive sustained traffic at your target RPS for **≥ 2 weeks**, mixing
  real browser checks, API-key clients, and attack noise.
- **Acceptance (define your numbers):** p99 latency within budget; zero 5xx from Fortress itself under load;
  the store (Redis/SQLite) stable; ban/limit state correct across workers; a clean failover test (kill a worker /
  the store and confirm fail-closed 503, no bypass). No memory growth / fd leaks over the window.

---

## Gate 1 — Make it a product (only if Gate 0 passes). [code, large]
A single-tenant gateway is not a SaaS. Minimal design to build:
- **Multi-tenancy + hard isolation:** per-tenant config, per-tenant `SERVER_SECRET`/`GATEWAY_SECRET`, per-tenant
  store namespacing (key prefix per tenant so one tenant's bans/limits/sessions never touch another's), and a
  per-tenant upstream. Blast-radius goal: a bug or flood in one tenant cannot read or degrade another.
- **Secret/key lifecycle:** per-tenant rotation via the existing keyring, backed by a KMS; no shared secret.
- **Metering + billing:** request/▸session counters per tenant → plans, quotas, Stripe (or similar).
- **Control plane:** tenant onboarding, a dashboard (live metrics/bans/alerts), and a tenant API — built as a
  SEPARATE service, never widening the gate's own attack surface.
- **Re-audit** the multi-tenancy boundary specifically (new trust boundary = new 0.1-style review).

## Gate 2 — Make it sellable. [external / legal]
Terms of Service, SLA, Acceptable Use, Privacy Policy, DPA; a compliance roadmap (SOC 2 Type I → II; ISO 27001 if
enterprise; GDPR/CCPA if you process EU/CA data); liability review + cyber insurance. Apache-2.0 ships "as is"
with no warranty — a paid promise needs its own terms.

## Gate 3 — Operate it. [external / org, some code]
Incident response + coordinated disclosure **with committed response times** (today's `SECURITY.md` promises
none); on-call; a public status page; backups/DR; HA validated against the Gate-0 numbers; a support channel and
customer docs.

---

## Definition of ready (sign-offs)
Ready to sell to consumers when **all** are true:
1. Gate 0: audit report with no open High/Critical **and** a passed ≥2-week soak at target scale. _(auditor + you)_
2. Gate 1: multi-tenancy + isolation shipped and re-audited. _(engineering + auditor)_
3. Gate 2: ToS/SLA/privacy/DPA in place; compliance roadmap underway. _(legal)_
4. Gate 3: incident response, on-call, status page, backups/DR, support live. _(ops)_

## What this session can and cannot do
- **Can [code]:** finish engineering hardening and tests; build the soak harness; build the Gate-1 multi-tenancy/
  isolation/billing/control-plane code; wire CI and release.
- **Cannot [external]:** perform the independent audit, run the real-traffic soak, or produce the legal/compliance
  documents and the operating organisation. Those are the gating items, and they are not code.

Until Gate 0 passes, keep Fortress **free / open-source / labelled beta**. Self-hosting it in front of your own
app (your users never touch Fortress directly) is reasonable today, after your own soak and ideally one review.
