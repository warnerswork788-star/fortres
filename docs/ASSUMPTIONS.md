# Threat-model assumptions ledger

What Fortress **enforces itself** vs what it **relies on the deployment** to provide. Generated from
`docs/assumptions.json` and validated in CI (`python -m tools.assumptions check`) -- every *enforced*
claim points to the module + test that back it, so this table cannot drift from the code.

## Enforced by Fortress

| # | property | evidence |
|---|----------|----------|
| `canon` | Trap/login/honeypot classification resists path-normalization and smuggling tricks (multi-encoding, backslash, matrix params, absolute-URI). | `fortress/helpers.py`, `tests/test_diff_fuzz.py` |
| `protection-paths` | Every protection that applies by path -- policy rules, SSO-required paths, DPoP-required paths, CAE step-up and risk sensitivity -- matches in canonical form, so //, /./, ../, case, ;params and percent-encodings cannot step outside a rule. Path EXEMPTIONS (gateway open paths, API-key paths) accept only plain raw paths, so canonicalisation never widens what is exempt. | `fortress/helpers.py`, `tests/test_path_normalization.py` |
| `session-integrity` | Session and CSRF tokens are keyed-MAC bound and tenant-scoped; forged or cross-tenant tokens are rejected. | `fortress/helpers.py`, `tests/test_gate.py` |
| `rate-ban` | Per-IP/session/network rate limits and bans throttle floods and credential stuffing. | `fortress/helpers.py`, `fortress/middleware.py`, `tests/test_gate.py` |
| `ssrf-egress` | Outbound requests to link-local / cloud-metadata destinations are always refused (including IPv4-mapped, 6to4 and NAT64 forms), with connect-time IP pinning against DNS rebinding. Private and loopback destinations are refused only when EGRESS_ALLOW restricts egress -- by default they pass, because tenant upstreams normally live on private networks. | `fortress/egress.py`, `tests/test_egress.py` |
| `cae-revocation` | A revoked subject is evicted fleet-wide within store-visibility, checked every request; sensitive routes can demand fresh re-verification. | `fortress/cae.py`, `tests/test_cae_stepup.py` |
| `oidc-alg-pin` | id_token signatures are verified with an asymmetric-only pinned alg set; alg-confusion and alg:none are impossible. | `fortress/oidc.py`, `tests/test_oidc.py` |
| `audit-chain` | Security events are hash-chained and (optionally) externally anchored; tampering is detectable. | `fortress/audit.py`, `tests/test_audit.py` |
| `fail-closed-store` | A store outage fails closed by default (or degrade-safe with FAIL_OPEN); a per-worker circuit breaker short-circuits during the cooldown and probes with a single request at half-open, so an outage costs one timeout per worker per cooldown, not one per request. | `fortress/stores.py`, `tests/test_store_breaker.py` |

## Required of the TLS terminator / ingress

| # | assumption |
|---|------------|
| `tls-termination` | TLS is terminated with a sound cipher/version policy. Fortress is an L7 app and does not terminate TLS in a typical deployment. |
| `sole-ingress` | In gateway mode the upstream app is reachable ONLY through Fortress (private network / firewall); nothing bypasses the gate. |
| `ja4-authenticity` | The JA4 header is set by the terminator and client-supplied copies are stripped -- unless JA4_ATTEST_KEY is set, in which case Fortress verifies the signature itself. |
| `client-ip` | The real client IP reaches Fortress via a trusted proxy header from a trusted hop; spoofed forwarded-for from untrusted sources is not believed. |
| `h2h3-pseudoheaders` | HTTP/2 and HTTP/3 pseudo-headers are normalized/validated at the terminator; Fortress lints the shipped terminator configs but does not itself terminate H2/H3. |

## Required of the operator

| # | assumption |
|---|------------|
| `secret-strength` | SERVER_SECRET (and signing keys) are high-entropy, kept secret, and rotated; optionally backed by HSM/Vault. |
| `cookie-secure` | COOKIE_SECURE=true in production over HTTPS so cookies get __Host- and HSTS. |
| `store-availability` | The shared store (Redis/SQLite) is available and access-controlled; its outage behaviour is chosen via FAIL_OPEN. |

## Required of the IdP

| # | assumption |
|---|------------|
| `idp-claims` | The IdP issues correct id_token claims and emits lifecycle/revocation signals (CAE/SSF, SCIM) that Fortress fans out. |

