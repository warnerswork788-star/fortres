# Self-healing and self-improvement — what Fortress does on its own (and what it deliberately won't)

Fortress is built to **recover from trouble by itself at runtime** and to **surface its own improvements for a
human to approve**. It does **not** rewrite its own running code or auto-apply unreviewed changes — that is a
deliberate non-goal, explained at the end.

## 1. Runtime self-healing (automatic, bounded, already on)
- **Fails closed, then recovers.** If the store (Redis/SQLite) hangs or errors, requests get a fast 503 instead
  of slipping through unjudged (unless you set `FAIL_OPEN`); when the store comes back, normal service resumes
  with no restart. Store calls are time-bounded so a wedged store can't hold connections open.
- **Connection-pool repair.** The gateway's keep-alive pool drops any connection that went stale or left
  leftover bytes, opening a fresh one — so a flaky backend or a mid-stream failure can't poison later requests.
- **Threat-feed resilience.** Block lists refresh in the background on a schedule; a download or parse that fails
  keeps the last-good copy (and a saved cache across restarts) instead of dropping protection. STIX/TAXII feeds
  are parsed the same resilient way.
- **OIDC signing-key rotation self-heal.** If an IdP rotates its JWT signing keys, id_token validation would
  otherwise fail every login until the 1-hour JWKS cache expired. Instead, on a validation failure Fortress
  refetches the JWKS once and retries — with a 60-second cooldown so a flood of bad tokens can't turn into a
  flood of JWKS fetches. Logins recover on their own within seconds of a rotation.
- **Adaptive proof-of-work.** The browser-check difficulty rises automatically under load/attack and relaxes when
  things calm down — the gate tunes its own cost without intervention.
- **Overload shedding.** Under a flood the gate sheds load (configurable ceilings) rather than falling over, and
  recovers when pressure drops.
- **External transparency anchoring.** The audit log is a local hash chain; `audit.py` can also publish the
  signed chain **head** every `AUDIT_ANCHOR_EVERY` records to an append-only witness at `AUDIT_ANCHOR_FILE`
  (put it on WORM / object-lock storage in a different trust domain). `python -m tools.verify_anchor <log>
  <anchors>` then detects a log that was **rewritten or truncated after being witnessed** — even by an attacker
  who holds the signing key and forges an internally-consistent chain, because the already-witnessed heads are
  immutable. `selfcheck` reports `audit_anchor`. (Rekor/transparency-log and webhook witnesses are a documented
  follow-up; the append-only file sink is the buildable core.)

- **Store circuit breaker (single-flight).** After `STORE_CB_FAILS` consecutive store failures a worker stops
  paying `STORE_TIMEOUT` on every request: it short-circuits for `STORE_CB_COOLDOWN`, then probes with **exactly
  one** request while everything else keeps short-circuiting; the first success closes it. A Redis blip degrades
  per worker, without a thundering herd and without a restart.
- **HSM token self-heal.** If the PKCS#11 token can't be opened, the HSM signer retries after a 30-second cooldown
  instead of staying dead until restart, and it drops a stale token handle after a token/session error (device
  re-plugged, token re-initialised) so the next call reopens it.
- **Rust fast-path fallback.** If the optional native CIDR accelerator fails at runtime, the gate logs it once and
  switches to the identical pure-Python predicate for the rest of the process. A native fault never fails a
  request.
- **Vault Transit** signing is a fresh request each time, so it recovers by itself as soon as Vault does.

## 2. Self-diagnosis + orchestrator-driven restart (the safe "self-repair")
The industry-safe way for a service to "repair itself" is to **report its health and let the orchestrator recycle
it** — not to restart itself from inside (which risks restart storms turning a blip into an outage).
- **`GET <ADMIN_PATH>selfcheck`** (admin-token + `ADMIN_NETWORKS`) actively probes the store and reports each
  subsystem's health, returning **200** when healthy and **503** when a core component is down. Point monitoring
  at it. It covers the whole current feature set:
  - `store` (live round-trip), `signing_keys` (keyring size), `gateway_mode`, `blocklist_networks`;
  - `multi_tenant`, `tenants` (count), and `control_plane` — `writable` / `readonly` (onboarding-by-API turned
    off on purpose, e.g. a read-only tenants mount — a valid mode) / `missing` (the registry lost its backing
    file → degraded);
  - `metering` (per-tenant usage/quota, on in multi-tenant mode), `upstreams` (configured backends: the default
    plus distinct per-tenant upstreams), `mfa_totp`, `audit_log`;
  - the access-platform subsystems and their deeper signals: `mfa_webauthn`; `sso_oidc` + `oidc_discovery`
    (`loaded`/`cold` — `cold` while enabled points at an unreachable IdP); `policy` + `policy_rules` (`0` while
    policy is on means a misconfigured rules file); `siem` + `siem_dropped` (a rising count means the SIEM
    collector is unreachable and events are being shed); `secrets_provider` (`env`/`file`/`vault`);
    `egress_allowlist` + `egress_entries`; `config_version` (the fleet-convergence fingerprint).
  - the newer subsystems, each distinguishing **off** (not configured) from **degraded** (configured but
    impaired): `store_breaker` (`closed`/`half-open`/`probing`/`open`); `fastpath` (`rust`/`python`, `degraded` =
    the native accelerator failed and the gate fell back); `hsm` and `vault_transit` (`degraded` = configured but
    unreachable, self-heals on retry); `fips` (`degraded` = `FIPS_MODE` on an OpenSSL provider that is not
    enforcing FIPS); `ja4_attest` + `ja4_attest_failures` (rising = the terminator isn't signing);
    `client_integrity` + `client_integrity_beacons` (still 0 long after enabling = the collector isn't on your
    pages); `risk_scoring`, `ai_scraper_policy`, `cae_stepup`;
  - **`config_warnings`**: settings that look on but can't do anything, so nobody is silently unprotected:
    CAE step-up without OIDC, JA4 attestation or the JA4↔UA check without a `JA4_HEADER`, risk scoring with no bot
    signal (it can then never reach `RISK_HIGH`), and FIPS mode on a non-FIPS provider. They are also logged once
    at startup.
  Only `store` down, no signing key, or a `missing` tenants file flip it to 503, so a transient feed/backend/IdP
  blip or a SIEM outage doesn't flap liveness — those surface as component signals for monitoring to act on,
  not as a dead gate.
- **`GET <READY>`** (`/readyz`) is store-probed and cached; wire it to your **readiness** probe so a copy with a
  dead store is taken out of rotation and returned when it recovers.
- **`GET <HEALTH>`** (`/healthz`) is intentionally shallow; wire it to **liveness** so a transient store blip does
  **not** kill a healthy pod. Kubernetes/systemd/Docker then restart only a genuinely dead process.
- **Weekly patched-image rebuild** (`.github/workflows/rebuild.yml`) rebuilds and republishes the image with the
  latest base-image and dependency security fixes, so deployments that track it self-update their CVEs.

Recommended Kubernetes probes (the Helm chart wires these):
```
livenessProbe:  { httpGet: { path: /healthz, port: 8000 }, periodSeconds: 10, failureThreshold: 6 }
readinessProbe: { httpGet: { path: /readyz,  port: 8000 }, periodSeconds: 5,  failureThreshold: 3 }
```

## 3. Self-improvement — with a human in the loop
`.github/workflows/self-improve.yml` runs weekly (and on demand): it runs the project's own scanners
(`pip-audit` for vulnerable dependencies, `bandit` for static security and `ruff` for lint across `fortress/`, `tools/`, `integrations/` and `tests/`) **plus the program's own self-checks**: the threat-model assumptions ledger (every enforced claim still has its module and test), the compliance evidence drift check, a 50,000-target differential fuzz of `canon()`, and the adversarial replay demo. And, **if anything turns
up, opens/updates a GitHub issue labelled `self-improve`** for a maintainer to review. It has only `issues:write`
permission — it **never edits code, pushes, or merges**. The program proposes; a person decides and acts. This
sits alongside the existing CI (unit + attack suite + mutation + coverage-guided fuzzing) that already catches
regressions on every change.

## 4. What Fortress deliberately will NOT do
**No autonomous self-modification.** Fortress will not rewrite its own running code, fetch-and-apply code changes
unattended, or auto-deploy "improvements" without human review. For a security gateway this is a feature, not a
limitation:
- A gate that can change itself is a gate an attacker — or a malformed input, or a buggy heuristic — can change.
  Self-modification would be the single most valuable thing to compromise.
- Every change must stay on the audited path: human review → CI (tests, attack suite, mutation, fuzz) → **signed**
  release. Autonomous edits would break that chain and the audit trail the whole design depends on.
- "It improved itself" is not something you can hand an auditor or a customer. Reviewed, signed, test-gated
  changes are.

So Fortress heals itself at runtime and tells you how to make it better — but a human, and the signed pipeline,
stay in the loop for anything that changes the code.
- **JA4 ↔ User-Agent consistency.** When the terminator passes the client's JA4 (TLS) fingerprint in `JA4_HEADER`
  and `JA4_UA_CHECK=1`, a request whose **User-Agent claims a mainstream browser but whose TLS fingerprint is not
  a browser's** (a headless Python/Go/curl stack: TLS < 1.2 or ALPN ≠ `h2`) is given the **harder, appeal-level**
  proof-of-work — friction, never a hard block, so a false positive only costs a tougher puzzle. Conservative: an
  absent or unparseable JA4 is never treated as a mismatch. `selfcheck` reports `ja4_ua_check`
  (`fortress/fingerprint.py`).
