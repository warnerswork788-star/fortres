# Fortress threat model (STRIDE + LINDDUN)

A security architecture document for reviewers, pentesters and procurement. It states what Fortress defends, the
trust boundaries, and — per threat category — the concrete control and the module that implements it. It is
deliberately honest about residual risk and about what is **out of scope** (the front door, the backend app,
the host/kernel).

## System & trust boundaries

```
 Internet ──▶ [TLS terminator: nginx/Envoy/Istio/LB]* ──▶ [Fortress ASGI gateway] ──▶ [your app / backend]
                     (HTTP/2, HTTP/3, TLS)                    (HTTP/1.1, L7 policy)        (trusted upstream)
                                                                   │
                                        shared store (Redis/sqlite/memory)  ·  IdP (OIDC)  ·  SIEM/OTel  ·  Vault
```
\* In gateway mode Fortress can also be the front edge over HTTP/1.1; H2/H3 termination is always a separate tier
(see `docs/FRONTDOOR_H2.md`). Trust boundaries crossed: Internet→terminator, terminator→Fortress, Fortress→app,
Fortress→(store, IdP, SIEM, secrets). Each is addressed below.

## Assets
Sessions & identity cookies · signing/MAC keyring · tenant config bundles · the audit chain · admin/control-plane
API · upstream credentials (mTLS, API keys) · the backend application behind the gate · users' PII in transit.

## STRIDE

| # | Threat | Primary controls | Modules |
|---|--------|------------------|---------|
| **S** Spoofing | Forged sessions/CSRF; spoofed client IP, Host, verified-crawler or forward-auth headers; stolen cookie replay | Keyed-MAC sessions + CSRF (tenant-bound); strip/overwrite client-supplied `X-Forwarded-*`/`X-Fortress-*`/`X-Envoy-*` and other identity/route headers; strict `Host` syntax (a malformed value is refused, never forwarded); reverse-DNS crawler verification; `__Host-` cookies + HSTS; OIDC alg-pinning + JWKS; MFA (TOTP/WebAuthn); DPoP sender-constraint with a server-side one-key-per-session binding; CAE revocation matched on `sub` or email | `helpers`, `middleware`, `crawlers`, `oidc`, `totp`, `webauthn`, `dpop`, `cae` |
| **T** Tampering | Request smuggling / desync; path/normalization tricks; config rollback; audit-log edits; block-list poisoning | `canon()` normalization (fixed-point decode, absolute-URI stripping, Windows/IIS and NFKC aliases folded) applied to classification **and** to every path-scoped protection (policy, SSO, DPoP, step-up, risk); request targets that backends route differently (raw `#`, overlong UTF-8) refused; CL/TE desync defense; `GuardedH11Protocol`; signed epoch-fenced config bundles; HMAC hash-chain audit + external anchoring; poisoned-entry-resistant feed parsing | `middleware`, `protocol`, `config`, `tenancy`, `audit`, `feeds` |
| **R** Repudiation | "I didn't do that" / log forgery | Tamper-evident audit chain (per-record MAC, keyring-aware) + transparency anchoring to a WORM witness; structured security events → SIEM, escaped per wire format (CEF header/extension, quoted RFC 5424 values) so request data can't forge fields | `audit`, `observability`, `siem` |
| **I** Information disclosure | Secrets/PII in logs & traces; SSRF to metadata/internal; verbose errors; cookie leakage | Secret/PII redaction across logs/SIEM/OTel/alerts; egress guard (v4-mapped/6to4/NAT64 unwrap + connect-time IP pinning); generic error bodies; private cache-control; secrets never in env echoes | `redact`, `egress`, `gateway`, `secrets_source` |
| **D** Denial of service | Floods, slowloris, rapid-reset, stream/WS exhaustion, PoW abuse, alert floods | Per-IP/session sliding-window limits + bans; overload shedding; slowloris timeouts; adaptive PoW; per-stream SSE/gRPC caps; WS idle/rate/per-session caps; front-door H2/H3 lint; alert-rate cap | `middleware`, `stream`, `gateway`, `networks`, `observability` |
| **E** Elevation of privilege | Reaching the app unauthenticated; admin/control-plane abuse; cross-tenant access; MFA/policy bypass | Fail-closed gate (deny on store outage); admin token + network allowlist (exact address); per-tenant crypto/store isolation, with operator-level controls (block/allow lists, unbans, revocations) in one global namespace every tenant reads; per-route policy engine (+ shadow) matched on canonical paths; MFA step-up enforcement; CAE fresh-re-verify step-up; API-key scoping | `middleware`, `admin_api`, `tenancy`, `policy`, `apikeys` |

## LINDDUN (privacy)
- **Linkability / Identifiability** — session ids are **hashes**, not raw tokens; audit/anchor keys are **MACs of the subject**, so the store never reveals who; PII is redacted before export. (`helpers`, `cae`, `redact`)
- **Non-repudiation (privacy sense)** — the audit chain is deliberately strong for *security* repudiation; it records security events, **not** request bodies (which are never logged).
- **Detectability / Disclosure** — egress guard + redaction prevent leaking internal topology and credentials to logs or SSRF targets.
- **Unawareness / Non-compliance** — `docs/COMPLIANCE.md`, `docs/CONTROLS_MAP.md`, `docs/SOC2_EVIDENCE.md` map controls to frameworks; data handling is documented.

## Out of scope (explicitly)
- **The TLS/H2/H3 terminator** in front — its frame-level mitigations are the front door's job (Fortress ships a conformance lint, not a replacement).
- **The backend application** — Fortress controls *access*; app-layer bugs behind it are the app's responsibility.
- **Host / kernel / network fabric** — OS hardening, L3/L4 DDoS scrubbing, and physical/cloud security are the operator's.
- **A fully compromised host running Fortress** — if an attacker has root and the live signing key, local tamper-evidence degrades to what the **external** anchor witness still proves.

## Residual risk & assurance status (honest)
- In-memory/single-worker store makes some counters per-process; Redis is required for true fleet-wide state.
- The concurrency caps (WS/stream) are per-worker by design.
- **Not yet done, and required before "trust us in production":** an **independent third-party pentest**, a **public bug-bounty** on a live deployment, and a **≥2-week production soak** (`docs/GATE0.md`, `docs/READINESS.md`, `docs/SOAK_PLAN.md`). This document is the input to that review, not a substitute for it.

## Supply-chain posture
Signed releases + SLSA provenance + SBOM; hash-pinned dependencies audited in CI (`pip-audit`); CodeQL; weekly
patched-image rebuild; and the **OpenSSF Scorecard** workflow (`.github/workflows/scorecard.yml`, actions pinned
by commit SHA per the repo's supply-chain policy) publishing posture to the Security → Code scanning tab and the
public Scorecard API. Target: Scorecard ≥ 9/10 and the OpenSSF Best Practices badge.
