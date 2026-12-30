# Fail-mode matrix

What Fortress does when a dependency is down, slow, or tampered with. The gate is **fail-closed by default**:
if it cannot make a safe decision it refuses rather than waves traffic through. The few availability-first
exceptions are explicit, opt-in, and listed below. Tested in `tests/test_failmodes.py` (and the attack suite's
`FA20` / `MW05` / `MW06`, which kill Fortress mid-request and assert the proxy/middleware refuse).

| Dependency | Failure | Behavior | Default / knob |
|---|---|---|---|
| **Security store** (Redis / sqlite / memory) | unreachable | gate returns **503** — fail-**closed** | `FAIL_OPEN=0` (default). `FAIL_OPEN=1` degrades to allow *without* counters/bans (availability over protection) |
| **Store — DPoP replay check** | unreachable | request on a DPoP path **refused** — fail-**closed** | a proof's `jti` can't be checked for replay → deny (high-assurance path) |
| **Store — CAE revocation check** | unreachable | `is_revoked → False` — fail-**open** | by design: a store blip must not evict everyone; the normal session/MFA gates still apply, and a store-down request is already `503` unless `FAIL_OPEN=1`. Revocation resumes when the store returns |
| **HIBP** (breached-password) | unreachable | password **allowed** — fail-**open** | `BREACH_FAIL_OPEN=1` (default). `=0` refuses sign-up/in when HIBP is unreachable |
| **Vault / secrets source** | unreachable at startup | process **refuses to start** | secrets are resolved once at boot; a missing required secret aborts (fail-closed at boot) |
| **OIDC IdP** (discovery / JWKS) | down | new logins **denied**; JWKS **self-heals** on the next good fetch; existing valid sessions continue until expiry. Never opens an OIDC-required path to an unauthenticated visitor | alg-pinned; `oidc.py` |
| **STIX/TAXII threat feed** | poisoned / tampered / unreachable | over-broad or malformed entries **ignored**; a bad list can neither block legitimate traffic nor lock operators out; the last good list is kept on a fetch failure | `feeds.py` caps + validates |
| **Upstream backend** | down / timeout | **502 / 504** to the client — never bypassed, never served unauthenticated | `gateway.py` |
| **Audit log sink** | unwritable | audit **disabled** with one logged error; the request path continues (audit is evidentiary, not on the critical path). With external **anchoring**, a gap/rewrite is still detectable after the fact | `audit.py` |
| **SIEM / OTel exporter** | unreachable | events are dropped/queued; the request path is never blocked by telemetry | `siem.py`, `tracing.py` |

## Per-route posture
There is no per-route fail-open: the gate's decision is global and fail-closed. "Availability-first" is only
ever an explicit operator opt-in (`FAIL_OPEN`, `BREACH_FAIL_OPEN`) or the CAE revocation check's documented
fail-open. A route can be made *more* permissive (public/open paths, `POLICY_DEFAULT=allow`) but a dependency
outage never silently flips a protected route open.

## Chaos testing (roadmap)
Automated weekly fault injection — killing Redis mid-flight, clock skew on JWT/DPoP/epoch checks, DNS blackholes
on egress, disk-full on the audit log — with published recovery metrics is the next step (`docs/SOAK_PLAN.md`).
The invariants above are unit/integration-tested today; the *continuous* chaos CI is not yet wired.

## Store circuit breaker (degrade-safe, per worker)

A store outage no longer makes every request pay `STORE_TIMEOUT`. After `STORE_CB_FAILS` (default 5) consecutive
store failures, a worker **opens a circuit breaker** for `STORE_CB_COOLDOWN` seconds (default 3): store calls
short-circuit to a fast `StoreDown` instead of waiting the timeout and hammering the dead backend. The fast
`StoreDown` is handled exactly like any other store outage — `FAIL_OPEN` decides degrade-safe (allow, counters
skipped) vs fail-closed (503) — so a Redis blip degrades gracefully **per worker, without a thundering herd**.
After the cooldown the breaker goes **half-open** and probes with **exactly one** request (single-flight): every
other request short-circuits while that probe is in flight (`probing`), the first successful probe **closes** the
breaker, and a failed one re-opens it. `selfcheck` reports `store_breaker: closed|half-open|probing|open`; set
`STORE_CB_FAILS=0` to disable. This bounds the blast radius of a store partition to one timeout per worker per
cooldown window, not one per request. (v31 let every concurrent request through at half-open, so each cooldown
ended in a burst of full timeouts; fixed in v32.)
