# Fortress — Readiness assessment for paid / public subscription use

**Status: NOT READY to sell as a subscription service. Suitable to self-host in front of your own app, with
caveats.** This is an honest go/no-go assessment, not marketing. Fortress's own motto — *defense in depth, not a
guarantee* — is the right frame for everything below.

_Assessed against `main` at the v30 release. Author: engineering review. This document is a decision aid; it is
not a security certification and confers no warranty._

---

## 1. What "paid subscription usage" can mean

| Model | What it is | Verdict |
|---|---|---|
| **A. Self-host** | You run Fortress in front of *your own* paid product; your subscribers never touch Fortress directly. | **Usable now**, with the caveats in §4. Fortress is one defensive layer, not the whole security posture. |
| **B. Sell Fortress as a service** | Customers pay *you* for a hosted Fortress (SaaS), or for a managed/licensed gateway they rely on for their security. | **Not ready.** Missing the product, assurance, legal, and operational layers in §3. Do not charge for this yet. |

The rest of this document is mainly about Model B, because that is the higher bar and the one the "paid
subscription" phrase implies.

---

## 2. What is genuinely strong (evidence)

Fortress's **gate** is better engineered and far better tested than typical in-house auth/proxy code:

- **Testing:** ~1,700 end-to-end attack cases across memory/sqlite/redis stores and through real nginx, Caddy,
  Traefik, Envoy, HAProxy, Apache and the language middlewares; mutation testing to ~0 survivors on the security
  modules; Hypothesis property-based fuzzing + a coverage-guided (atheris) fuzz harness; CodeQL (security-extended);
  bandit; a CI matrix over Python 3.11/3.13/3.15 and kind clusters for every supported ingress.
- **Review:** multiple independent AI review passes (Claude, Gemini, Grok) and an authorized human penetration
  test (~45M tokens) — **no real vulnerability found**; the one "finding" was a verified false positive and the
  only outcome was a one-line RFC-9112 hardening.
- **Design fundamentals:** constant-time keyed MACs (length-prefixed, rotatable keyring), fail-closed defaults,
  a sound CSRF/forced-request model, slowloris protection, request-smuggling rejection + connection close,
  per-IP/session/network sliding-window limits and bans, proof-of-work with adaptive difficulty, verified-crawler
  allow via rDNS, optional TOTP second factor, breached-password screening (HIBP k-anonymity), a tamper-evident
  (hash-chained) audit log, mutual TLS to the backend, and production config guardrails that refuse unsafe setups.
- **Supply chain:** Apache-2.0 licensed; pinned, hash-audited dependencies; SBOM + SLSA provenance attached to a
  cosign-signed multi-arch release image; weekly patched-base rebuilds; SHA-pinned GitHub Actions.
- **Operations:** Prometheus metrics, JSON logs, alerting webhook, an admin API, a Helm chart that refuses unsafe
  settings, and multi-worker / multi-host support (sqlite one host, redis many).

This is a real, credible defensive gateway. The gap to a *paid product* is not the gate — it is everything
around it.

---

## 3. Gaps that block selling it (Model B)

Grouped by who can close them. **"Code" = buildable in-repo (engineering). "Process/Org/Legal" = NOT something
code can produce** — these are the decisive blockers.

### 3a. Assurance — DECISIVE, not code
- **No independent professional security audit.** AI reviews and one classmate pentest are not a paid third-party
  audit. For a security product this is table stakes and the single biggest blocker.
- **No production track record / soak.** Fortress has never carried real traffic at scale over time. Load tests
  exist; weeks of real users do not. Security and operational surprises appear under real load, not in CI.
- **Still maturing.** Real bugs were found as recently as the v30 cycle (a TOTP MFA-bypass footgun; a
  release-signing step that failed the first real release). Healthy, but the signature of *maturing*, not *mature*.

### 3b. Product layer — mostly code (large)
- **No multi-tenancy or tenant isolation.** Fortress is single-tenant. A SaaS needs per-tenant config, data and
  secret isolation, and blast-radius containment.
- **No billing / plans / metering / quotas per customer.**
- **No customer control plane:** no dashboard, self-serve onboarding, account management, or API for tenants.
- **No managed secret/key lifecycle** for many tenants (rotation, per-tenant `SERVER_SECRET`, KMS integration).

### 3c. Legal / compliance — NOT code
- **No commercial Terms of Service, SLA, Acceptable Use, or privacy policy.** Apache-2.0 ships "as is" with no
  warranty — fine for open source, insufficient for a paid promise.
- **No compliance posture** (SOC 2 / ISO 27001 are commonly required before businesses buy a security product;
  GDPR/CCPA data handling if you process EU/CA user data; DPA for customers).
- **Liability.** Selling "security" shifts real liability onto you; this needs legal review and insurance.

### 3d. Operations / organization — mostly NOT code
- **No incident-response and coordinated-disclosure process with commitments** (SECURITY.md exists, but promises
  no response time or advisory/CVE workflow).
- **No on-call, status page, backups/DR, or support channel.**
- **No defined HA/scale targets** validated against real numbers (throughput, p99 latency, failover behavior).

---

## 4. If you self-host it (Model A) — do this first
1. Read `fortress_app.py`'s **SECURITY NOTES** and the README end-to-end; understand the threat model and its
   explicit limits.
2. Deploy fail-closed with the production guardrails on (`COOKIE_SECURE=true`, a strong unique `SERVER_SECRET`,
   `GATEWAY_SECRET`, real `ALLOWED_HOSTS`, `STORE=redis` if multi-host).
3. **Load/soak test at your real target scale** and watch p99 latency, the store, and failover.
4. Keep your backend reachable *only* through Fortress (firewall / private network / unix socket + mTLS).
5. Get at least one **independent security review** before it guards anything that matters to paying users.
6. Treat Fortress as *one layer* — keep your app's own authz, input validation, and parameterized queries.

---

## 5. Go-to-market checklist (Model B), sequenced

Ordered so the cheapest disqualifiers come first. **Gate 0 must pass before spending on the rest.**

- **Gate 0 — Prove it (do before anything else):**
  - [ ] Independent third-party security audit (pentest + code/design review). _(Process — hire)_
  - [ ] Production soak: real traffic at target scale for weeks; measured throughput, p99, failover. _(Process)_
- **Gate 1 — Make it a product:**
  - [ ] Multi-tenancy + hard tenant isolation (config, secrets, data, blast radius). _(Code — large)_
  - [ ] Per-tenant secret/key lifecycle + KMS. _(Code)_
  - [ ] Billing, plans, metering, quotas. _(Code + Stripe/etc.)_
  - [ ] Customer control plane: onboarding, dashboard, tenant API. _(Code — large)_
- **Gate 2 — Make it sellable:**
  - [ ] ToS, SLA, AUP, privacy policy, DPA. _(Legal)_
  - [ ] Compliance roadmap (SOC 2 Type I → II). _(Process/Legal)_
  - [ ] Liability review + insurance. _(Legal)_
- **Gate 3 — Operate it:**
  - [ ] Incident response + coordinated disclosure with SLAs; status page; on-call. _(Org)_
  - [ ] Backups/DR; HA validated against real targets. _(Code + Process)_
  - [ ] Support channel and docs for paying customers. _(Org + Code)_

---

## 6. Bottom line
- **Self-hosting in front of your own app:** reasonable today, after a load/soak test and ideally one independent
  review. Fortress is a strong *layer*, not a guarantee.
- **Charging other people for it:** not yet. The blocker is not the code quality — it is the absence of an
  independent audit, a production track record, and the product/legal/operational layers a paid security service
  requires. Keep it **free / open-source / "beta"** until Gate 0 passes. Shipping a paid security service on
  "it passed our tests" would be selling an assurance that has not been independently established.

## Gateway conformance probe (`tools/gateway_conformance.py`)

A correct Fortress build can still be deployed behind a terminator that strips security headers, leaks a server
banner, or exposes the internal decision endpoint. Operators run this black-box probe against their deployed edge
to catch that before users do:

```
python -m tools.gateway_conformance --target https://edge.example.com [--sec-prefix /.fortress] [--insecure]
```

It checks the gate's own response for the required security headers (`X-Content-Type-Options`, `X-Frame-Options`,
`Referrer-Policy`, `Content-Security-Policy`; plus HSTS on https), warns on a leaked `Server:` version banner,
confirms any gate-set cookies are `HttpOnly`/`SameSite`/`Secure`, and verifies the forward-auth decision endpoint
(`<sec-prefix>/auth`) is not usable from outside. Exits non-zero on any required failure (CI / post-deploy gate).
Stdlib-only, no auth or secrets. **Honest scope:** a black-box HTTP probe of the deployed surface — it validates
headers/exposure, not the correctness of your TLS cert chain or your terminator's H2 frame limits (use
`tools/h2_conformance.py` for the latter).
