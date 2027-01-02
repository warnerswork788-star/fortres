# Changelog

Fortress is released as sequential `vN` tags; pushing a `v*` tag triggers the signed-image release workflow
(build + SBOM + SLSA provenance + cosign keyless signing). This file records notable changes per release.

## Unreleased

- **Hardening from live red-teaming (two fixes).** A fresh break-in battery against a live gateway found: (1) the
  **authorization PDP** would `allow` a resource containing a decoded control character (e.g. `/public/..%00/admin`)
  that the **gate itself rejects with 400** -- a PDP<->gate drift; the PDP now applies the gate's control-char rule
  (`CTRL`) to the resource and its canonical form and returns 400, so it never authorizes a path the gate blocks.
  (2) The **AI gateway** raised `TypeError`->HTTP 500 on a non-string `model` (a JSON list/dict is unhashable);
  it now returns 400 for a non-string/empty model and `model_allowed()` is hardened. Both are covered by new
  `PHASES=platform` attacks (PL08, PL26) and a unit test. No authentication/authorization bypass was found.

- **Pen-test suite now attacks the platform surfaces (`attacks/run_attacks.py`, `PHASES=platform`).** 29 new
  adversarial checks against a live multi-tenant gateway exercise the AI gateway (token gate, model allowlist,
  prompt-injection block, server-side provider-key injection with the caller's token never forwarded, oversized
  body, method), usage metering (strict non-coercing quantities incl. the v37 regression, unknown-tenant,
  bad-metric, oversized, and cross-tenant isolation), the authorization PDP (path-canonicalization parity with
  the gate so traversal can't escalate, requirement enforcement, malformed-JSON 400, oversized), signed
  compliance attestation (signature verifies; a flipped control flag breaks it), signed decision webhooks
  (delivered, signature verifies over the exact body, no secret in the body), agent-budget governance (daily cap
  enforced, other UAs unaffected), and the ZTNA access portal (unauthenticated refused, gated app hidden from an
  unentitled session). Runs on memory + sqlite; a negative-control confirms the oracles catch a reintroduced bug.

- **Data-plane design doc (`docs/DATA_PLANE.md`).** Honest plan for the high-performance Rust/WASM data plane:
  the control-plane/data-plane split, candidate hot paths in priority order, the PyO3-extension vs sidecar
  options, and the non-negotiables (pure-Python fallback + byte-parity oracle per primitive, no behavior
  change). Records that the one proven hot path (CIDR membership) is already accelerated, and that a full
  rewrite is a deliberate, load-tested effort — not an autonomous slice. No code change.

- **Ops dashboard (`fortress dashboard`, `fortress/ui/dashboard.html`).** A read-only, self-contained (no
  framework, CSP-safe) web UI that renders live health (`selfcheck`), the signed attestation's enforced
  controls, audit-chain integrity, and per-tenant billing from the admin API; the ADMIN_TOKEN stays in the
  browser tab. Verified by a headless-Chromium Playwright smoke (`scripts/dashboard_smoke.js`) plus static
  render-target checks. Read-only for now (mutation actions are the next increment). See `docs/DASHBOARD.md`.

- **Terraform provider (`terraform-provider-fortress/`).** Manage Fortress as Terraform resources; the first
  resource, `fortress_tenant`, drives the multi-tenant control plane through the admin API (upsert on
  create/update, list-backed read, remove on delete; secret marked sensitive). Go/terraform-plugin-framework
  v1.13; the admin-API client is unit-tested against an httptest mock and the provider builds + `go vet`s clean
  (acceptance tests need the terraform binary). See `terraform-provider-fortress/README.md`.

- **Workload identity / internal PKI (`fortress/workload_ca.py`, `fortress ca`).** A small internal CA that
  issues short-lived EC mTLS leaf certs with a SPIFFE identity URI in the SAN -- extending zero-trust from users
  to workloads. `fortress ca init|issue|verify`; library `self_signed_ca/issue/verify/spiffe_id_of`. TTL clamped
  to <=90d, keys written 0600. Issuance+verification core is unit-tested; an issuance API + auto-rotation is the
  documented next increment. See `docs/WORKLOAD_PKI.md`.

- **DLP scanner (`fortress/dlp.py`, `fortress dlp`).** Find and mask sensitive data classes in text -- credit
  cards (Luhn-validated), US SSNs, AWS keys, JWTs, PEM private keys, bearer tokens, emails. Pure/offline:
  `fortress dlp <file|-> [--json|--redact]` (exit 1 when sensitive data is found, for export/CI gates);
  `findings()`/`redact()`/`scan_json()` as a library. Findings never echo the full secret. Live response-body
  wiring is the documented next increment. The egress counterpart to the gate's ingress controls. See `docs/DLP.md`.

- **Detection engine / XDR-lite (`fortress/detect.py`, `fortress detect`).** Correlates the security-event /
  audit stream into incidents -- credential-stuffing, policy/authz probing, block storms, agent abuse -- by
  counting matching events grouped by ip/subject/agent within a sliding window. Pure and offline (no request-
  path hooks), run over the audit log: `fortress detect audit.log [--json]` (exit 1 when incidents found).
  Automated response (auto-ban) is a documented next increment, intentionally not wired unverified. See
  `docs/DETECTION.md`.

- **LLM / AI gateway (`fortress/ai_gateway.py`).** Route model-provider calls through Fortress
  (`POST /.fortress/ai`, Bearer `AI_GATEWAY_TOKEN`) so AI traffic is governed like everything else: a model
  allowlist (`AI_ALLOWED_MODELS`), heuristic prompt-injection screening (`AI_PROMPT_GUARD` off|flag|block),
  per-tenant metering of `ai_request`/`ai_tokens`, and SSRF screening of the provider URL. The provider key
  (`AI_UPSTREAM_KEY`) lives only in Fortress, never reaching the caller. Builds on agent governance + metering +
  egress. Off unless `AI_GATEWAY_TOKEN` and `AI_UPSTREAM` are set. See `docs/AI_GATEWAY.md`.

- **Kubernetes operator + `FortressGateway` CRD (alpha, `fortress.dev/v1alpha1`).** Declare a gateway as a K8s
  custom resource; the operator reconciles it into an owner-referenced Deployment + Service. The CR→manifests
  translation (`fortress_operator/reconcile.py`) is pure and unit-tested; the live reconcile is verified on kind
  (`deploy/operator/e2e.sh`). Install manifests, RBAC, Dockerfile and an example under `deploy/operator/`. The
  cloud-native adoption path. See `docs/OPERATOR.md`.

- **Python SDK (`sdk/python`, `pip install fortress-sdk`).** A dependency-free client (stdlib only) for the
  platform APIs — `FortressClient.authorize()` (PDP) and `.meter()` (usage) — plus `verify_webhook()` and
  `verify_attestation()` that reproduce the server's HMAC exactly, so receivers can trust decision webhooks and
  compliance attestations offline. First of the SDK/adoption items. See `docs/SDK.md`.

- **Hardening pass over the platform surfaces.** Added an adversarial + cross-feature suite
  (`tests/test_platform_hardening.py`) targeting the paths unit tests skip: cross-tenant passport forgery,
  PDP↔gate canonicalization parity (a drift there would be an authorization bypass — verified identical), SSRF
  encoding variants, audit-chain aggregate integrity, and portal entitlement edges. It found and fixed one issue:
  the usage-metering `record()`/ingest path **coerced** `"5"→5` and `1.5→1` into the billing counter; quantities
  are now a strict `int` (bool/float/string rejected), so a billing count can't be silently coerced or truncated.
- **Project & release hygiene.** Added `.github/CODEOWNERS` and `CONTRIBUTING.md`; a `release-guard` workflow that
  fails a `v*` tag which is not the tip of `main` — closing the tag-on-wrong-commit class — plus `RELEASING.md`;
  and `docker-compose.platform.yml` + `docs/REFERENCE_DEPLOY.md`, a Redis-backed reference stack that exercises
  the PDP, access portal and metering. (Operators: enable a branch-protection review rule on `main` to activate
  CODEOWNERS.)

## v37 — 2027-01-02

Platform expansion: Fortress grows from a hardened L7 gateway into a coherent application-security **platform**.
Seven new, independently-flagged capabilities (all default-off, so existing deployments are unchanged), plus the
version-from-tag fix. Highlights: AI/agent governance (passports + per-agent budgets), a standalone authorization
API (PDP), the SSRF/egress guard as a reusable library + screening sidecar, a signed runtime compliance
attestation, a usage-metering & billing API, an identity-aware ZTNA access portal, and signed decision webhooks.

- **Decision webhooks: a programmable data-plane hook.** With `WEBHOOK_URL` set, Fortress pushes a compact,
  already-redacted JSON event for notable gate decisions (block, policy/agent denial, authz decision, shadow
  would-block, ...) to an HTTP endpoint, so external automation can react and build on the gate. Delivery is
  strictly off the request path (bounded queue + background worker, best-effort), HMAC-signed
  (`X-Fortress-Signature`, `WEBHOOK_SIGNING_KEY` else `SERVER_SECRET`) so receivers can verify authenticity, and
  the destination is SSRF-screened by the egress guard. `WEBHOOK_EVENTS` filters which types are sent. Fans out
  from the same `security_event` path as logs/audit/SIEM. See `docs/WEBHOOKS.md`.
- **Identity-aware access portal (ZTNA app launcher).** A new `GET /.fortress/apps` shows each signed-in user
  only the applications their identity is entitled to reach, from an `APPS` catalog
  (`[{"name","url","description"?,"require"?}]`), filtered by the **same** rule engine that enforces per-route
  policy — so the launcher never offers a link the gate would deny. Returns an HTML launcher, or JSON with
  `Accept: application/json`; app text is HTML-escaped; off (404) unless `APPS` is set. Turns authentication +
  policy into a Zero-Trust access experience. See `docs/ACCESS_PORTAL.md`.
- **Usage-metering & billing API: meter a tenant's OWN business metrics, not just gateway requests.** A trusted
  backend POSTs `{tenant, metric, quantity}` to `/.fortress/meter` (Bearer `METER_TOKEN`); Fortress aggregates
  each metric per-tenant per-period in the same tenant-isolated store behind quota, and `GET
  /.fortress/admin/billing` returns costed per-tenant line items using a `RATE_CARD` (`{metric: price_per_unit}`).
  New `metering.record/usage_of/metrics_snapshot/cost/billing`; request metering unchanged. Multi-tenant only.
  See `docs/USAGE_METERING.md`.
- **Runtime compliance attestation (`fortress attest`): a signed snapshot of what a live deployment actually
  enforces.** Where the evidence bundle attests to the *code* at build time, this attests to the *running*
  process: which controls are enabled (SSO, MFA, per-route authz, the PDP, agent governance, audit chain, egress
  allowlisting, mTLS-to-backend, redaction, SIEM, tenant isolation, ...) and whether the tamper-evident audit
  chain verifies, with an event-type breakdown and the period covered. Signed with HMAC-SHA256 (`EVIDENCE_SIGNING_KEY`
  else `SERVER_SECRET`) over the whole document, so a flipped flag or forged summary fails `fortress attest verify`.
  Also pullable live via `GET /.fortress/admin/attest`. See `docs/COMPLIANCE_ATTESTATION.md`.
- **SSRF/egress guard is now a standalone library + a screening sidecar proxy.** The outbound-destination
  screening moved into a dependency-free `fortress/ssrfguard.py` any app can import (`check(url, allow=...)` →
  `(ok, reason)`; always refuses cloud-metadata/link-local through IPv4-mapped/NAT64/integer spellings). `egress.py`
  now binds that same library to `EGRESS_ALLOW` (identical behaviour — one source of truth, so the gateway and the
  library can't drift). New sidecar `fortress egress-proxy` screens any client's egress (HTTPS via CONNECT, plain
  HTTP via absolute-form) *before* connecting — point `HTTPS_PROXY` at it. See `docs/SSRF_GUARD.md`.
- **Standalone authorization API / PDP (`fortress/authz.py`): ask Fortress "may this subject do this action on
  this resource?" over HTTP.** `POST /.fortress/authz` (Bearer `AUTHZ_TOKEN`) with `{resource, action, subject}`
  returns `{allow, reason, shadow}`, decided by the **same** policy engine and `POLICY_FILE` the gate enforces —
  so the gateway and the PDP can never drift. Shadow rules are surfaced; every decision is audited
  (`type: authz`); a missing/wrong token falls through to the gate like the admin/metrics endpoints; `503` when no
  policy is loaded. Turns the per-route gateway policy into an authorization layer other services call. Off unless
  `AUTHZ_TOKEN` is set. See `docs/AUTHZ.md`.
- **Agent governance (`fortress/agents.py`): treat AI crawlers, partner automation and LLM agents as a
  first-class identity with a budget, not an anonymous request to block.** An agent is recognised by a signed
  **passport** (HMAC over id + expiry on the session keyring, so it is tenant-bound and survives key rotation;
  presented in `AGENT_PASSPORT_HEADER`, minted with `fortress agent passport <id> [days]`) or by a **UA
  registry** match (`AGENTS` JSON). Once identified, the agent id is put on the request context (visible to
  policy / logging / metering) and metered against a per-agent daily **budget** (`budget_day` per agent, else
  `AGENT_BUDGET_DAY`; over budget → 429), reusing the tenant-quota store counters so budgets are tenant-isolated.
  A recognised, in-budget agent is governed rather than swept up by `AI_SCRAPER_POLICY`. Off unless `AGENTS` or
  `AGENT_PASSPORT` is set. First of the platform-expansion capabilities. See `docs/AGENTS.md`.
- **Version is resolved from the release tag, not a hand-edited constant.** `fortress version` now reports, in
  order: `$FORTRESS_VERSION`, a `VERSION` file the release build writes from the git tag (bundled into the
  PyInstaller binary), `git describe` in a source checkout, else `dev`. The release-binaries workflow stamps
  `VERSION` from the tag, so the frozen binary reports the exact release with no constant to drift. (The Docker
  image already carried the tag as an OCI `org.opencontainers.image.version` label.)

## v35 — 2027-01-01

First release to formally capture all work since v32: the five-track hardening roadmap (assurance gates,
incident-replay suite, distributed-state hardening, module refactor, threat-edge + redaction audit), hybrid
envelope encryption, the standalone drop-in binary, and the four adoption/assurance workstreams (atomic
single-use race fix + stateful auth fuzzer, O(log n) CIDR matching, registry publishing + signed checksums,
shadow-mode replay). Grouped by area below.

### atomic single-use consume + stateful auth fuzzing

- **Atomic single-use `take()` closes a WebAuthn challenge replay race.** The WebAuthn assertion/registration
  challenge was consumed with `exists()` **then** `delete()` — two round trips, so two assertions replayed
  concurrently could both pass the `exists()` check before either `delete()` ran, defeating the single-use guard.
  A new store primitive `take(key) -> bool` (atomic delete-if-present: Redis `DEL` count, SQLite
  `DELETE … RETURNING`/rowcount, in-process pop with no await between read and delete) makes the consume atomic —
  the first of N concurrent requests wins, every replay loses. Every other single-use flow (DPoP jti, OIDC nonce,
  PoW, TOTP) already used the atomic `add`/`claim` and was unaffected; the audit confirmed quota (increment-first)
  and the sliding-window lockout (one `multi` round trip) were already race-safe, so no change was needed there.
- **Stateful auth-flow fuzzer.** `tests/test_stateful_auth_fuzz.py` is a Hypothesis `RuleBasedStateMachine` that
  drives random interleavings of challenge issue → consume → replay, DPoP session bind → rebind, and
  revoke, asserting the invariants that must hold under *every* ordering: single-use is consumable exactly once,
  a DPoP binding is sticky (no other key can steal a bound session), and a revocation stays in force for its ttl.
- Store parity now covers `take` (single-use, expiry, and a 16-way concurrent-consume "exactly one winner" check)
  on Memory/SQLite/Redis and through the Guarded breaker.

### incident replay regression suite (roadmap Track 2)

- **`tools/replay_demo.py` is now an incident regression suite.** Alongside the original smuggling / SSRF /
  SCIM-CAE / DPoP / audit-chain scenarios it replays the real findings this project fixed, each a
  deterministic offline in-process check that must stay DEFENDED: the servlet matrix-param+`%2f` bypass
  (caught in both backend readings; canon faithful to nginx/Go), the AI-scraper metric gate-crash (with a
  counter assertion), Host-header injection, the atomic single-use `claim()` binding, and login/register
  path obfuscation. `tests/test_replay_demo.py` asserts every scenario DEFENDED.

### O(log n) CIDR matching (large allow/block lists)

- **`acl` block/allow matching is now O(log n), not a linear scan.** `fastpath.Prepared` pre-reduces a net list
  ONCE (when it changes) to intervals sorted by start with a prefix-max of end; membership and containment each
  become one binary search. For a 5,000-entry list this cut a block/allow decision from ~1.5 ms to <1 us
  (~4,700x) -- real headroom when a deployment runs large ALLOW_IPS/BLOCK_IPS or many admin bans. The arrays
  live on the Rust side (a query marshals three integers) when the optional accelerator is built; the always-
  present pure-Python form uses `bisect` and is the fallback and the parity oracle. (The large threat-intel
  blocklist was already fast via `feeds.Matcher`'s per-prefix sets; this targets the acl lists.)
- The accelerator (`accel/`) gains a `Prepared` class alongside the existing CIDR functions; results are
  byte-for-byte identical to the linear scan and to `ipaddress`, fuzzed over thousands of random net sets with
  and without the extension. `acl` derives the prepared structure from its current lists, rebuilding only when
  they change (identity-tracked across all inputs), so the fast path can never go stale.

### threat edges + redaction (roadmap Track 5)

- **Redaction at every sink, not just the structured ones.** The three direct `log.info` lines on DPoP/policy
  denials now run the request path through `redact.text()` like the structured sinks (SIEM, OpenTelemetry,
  `security_event`/audit) already do, so a `;jsessionid=`/`token=` in a path can't land un-masked in an operator
  log. `redact.fields()` now also scrubs **list/tuple-valued** fields (a secret inside a sequence — e.g. a list of
  header lines — was previously passed through), closing the last gap in the "a log pipeline is a copy of your
  traffic" guarantee. New tests lock both.
- **Threat-edge audit (egress / fastpath / ACL): no new gaps found; invariants confirmed locked.** Re-verified
  that the egress guard refuses cloud-metadata/link-local at both config and connect time, un-embeds IPv4-mapped /
  6to4 / NAT64 so a v6 wrapper can't smuggle a blocked v4 destination, and refuses a mixed DNS answer (rebinding);
  that the ACL folds IPv4-mapped IPv6 into v4 space so a `::ffff:` form can't dodge a v4 rule; and that the Rust
  fast-path and the pure-Python fallback agree byte-for-byte (3,000-case randomized parity, version isolation).
  These are exercised by the existing egress/rebind/fastpath suites — documented here as the audit's outcome.

### envelope encryption (AES-256-GCM + RSA-4096-OAEP)

- **Hybrid envelope encryption** (`fortress/envelope.py`): encrypt data so only the holder of an RSA
  private key can read it. AES-256-GCM locks the data (authenticated; any tamper is rejected), RSA-OAEP
  (SHA-256) wraps the one-time data key. Fortress holds only the public key (encrypt-only); the private key
  stays offline/KMS/HSM, so a stolen host yields ciphertext only. Audited `cryptography` library; RSA keys
  below 3072 bits refused (4096 default). First consumer: `python -m tools.evidence_bundle seal ... --to
  <pubkey>` / `open ... --key <privkey>` for confidential evidence/audit exports. See `docs/ENCRYPTION.md`.
  (Confidential identity cookies and at-rest payload encryption build on the same primitive next.)

### adoption: registry publishing + signed binary checksums

- **One-command installs are now a tag away.** `publish-packages.yml` publishes the middleware clients on a
  `v*` tag -- PyPI via OIDC trusted publishing (no stored token) and npm with build provenance -- each job
  inert until a maintainer opts in with a repo variable (`PUBLISH_PYPI` / `PUBLISH_NPM`) and completes the
  registry-side setup. RubyGems (trusted publishing), Packagist (webhook), Go (tag-only) and Maven Central
  (manual) are documented with ready-to-paste steps.
- **Signed binary checksums.** `release-binaries.yml` now emits one `SHA256SUMS` over every built binary and
  cosign-signs it keyless (Sigstore/Fulcio via GitHub OIDC), so operators can `cosign verify-blob` + `sha256sum --check`
  a download without trusting a shared key.
- New `docs/PUBLISHING.md` (per-registry setup + verification); README points at it. All actions pinned to
  commit SHAs; no runtime code changed.

### continuous assurance (roadmap Track 1)

- **Cross-backend store parity test.** One spec runs against Memory, SQLite and Redis (and through the
  `Guarded` breaker), asserting identical `get`/`set`/`incr`/`add`/`claim`/`multi`/TTL and single-use
  semantics, so a backend can't silently drift a primitive the gate's rate-limits/bans/replay-guards rely on.
- **Locked diff-fuzz regression corpus.** `tools/diff_fuzz.py` now replays an append-only corpus
  (`tools/diff_fuzz_corpus.txt`) on every run, including `--live-nginx`/`--live-go`, seeded with the v33
  path-normalization regression shapes so a triaged finding can never silently come back.
- **Mutation coverage extended to the auth-critical modules.** `policy.py`, `dpop.py`, `egress.py` and
  `breach.py` are now mutation targets (also fixing a missing comma that had silently string-concatenated two
  module paths in `SECURITY_MODULES`). The full test suite kills all 145 planted bugs locally. A blocking
  PR gate for these modules is deferred until its CI dependency set matches the full suite (otherwise
  optional-dep test skips inflate survivors); run on demand with
  `python tools/mutate.py --all --files fortress/policy.py,fortress/dpop.py,fortress/egress.py,fortress/breach.py`.

### distributed-state hardening (roadmap Track 3)

- **Bounded-staleness / split-brain guarantees locked by tests** (`tests/test_distributed_state.py`): a CAE
  revocation is key-rotation-safe (survives a SERVER_SECRET rotation -- the v31 un-revoke bug), bounded by
  its TTL, email-case-insensitive, and fails OPEN only on a store blip (the gate's own fail-closed 503 is
  the backstop). The tenant-config **epoch fence** refuses a rollback (a replayed older bundle) and a
  tampered signature, and the highwater never regresses.
- **Per-tenant stream budget** (`STREAM_TENANT_MAX`, off by default): caps concurrent SSE/gRPC streams per
  TENANT on a worker, so one tenant's fan-out across many identities can't monopolise the worker's stream
  slots and starve other tenants. Complements the existing per-identity cap and per-tenant upstream pools;
  control-plane/auth routes are served by Fortress directly and never touch the upstream pool.

### shadow-mode replay + repo navigation

- **`tools/shadow_replay.py`:** replay a captured request log through the gate in `SHADOW_MODE` and get a
  per-request would-allow / would-block / would-step-up report -- with the same secret/PII redaction as the
  live logs, against a throwaway stub (your real backend is never touched). Lets an operator see what stricter
  settings (a new policy, PoW, the AI-scraper trap, tighter limits) would do before enabling them. Builds on
  the existing audit-only `SHADOW_MODE`; protocol-integrity refusals (malformed/smuggling, store-down) still
  show as enforced. Covered by `tests/test_shadow_replay.py`.
- **Docs for evaluators:** README gains a *What's in this repo (core vs. lab)* map so the gateway (`fortress/`,
  entrypoints, `integrations/`, `accel/`, chart) is distinguishable at a glance from the test/assurance lab
  (`tests/`, `attacks/`, `fuzz/`, `tools/`). QUICKSTART gains a *Try your settings safely first* section
  (live `SHADOW_MODE` canary + the offline replay).

### module refactor (roadmap Track 4)

- **`stores.py` split for reviewability (no behavior change).** The 538-line module is now a 104-line public
  aggregator: `stores_base.py` holds `StoreBase`/`StoreDown`/`PROTECTED_PREFIXES`, `stores_backends.py` holds
  the Memory/Redis/SQLite/Notes backends, and `stores.py` keeps the `Guarded` breaker, `make_store` and the
  `store`/`notes` singletons and re-exports every public name. The runtime globals tests/callers monkeypatch
  (`STORE_CB_FAILS`, `STORE_CB_COOLDOWN`, `STORE_TIMEOUT`, `store`) stay in `stores.py`, so `fortress.stores.X`
  is unchanged. Verified behavior-identical: 1,227-1,230 pass on memory/sqlite/redis, store parity green,
  campaign 0 findings.
- **`canon`/path-rules extracted from `helpers.py` into `pathrules.py` (no behavior change).** The
  decode-to-fixed-point `canon()`, the servlet strip-first reading, `canon_views`/`canon_rule` and
  `path_under()` rule matching -- the security-critical path logic where the recent servlet/proxy-diff
  bypasses lived -- now live in one focused, side-effect-free module (no store, tenancy or module globals),
  re-exported from `helpers.py` so every `from fortress.helpers import canon, path_under, ...` is unchanged.
  Verified identical: full suite 1,227 pass; diff-fuzz **2,081 targets, 0 gating bugs** vs live nginx+Go;
  campaign 0 findings. The crypto/net-parse functions in `helpers.py` stay put (they read monkeypatched
  module globals -- `COOKIE_SECURE`, `TRUSTED`, `BAN_CACHE`, the keyring -- so a mechanical move would risk
  silently breaking those bindings for a cosmetic-only gain; deferred to a globals-to-config change).

### standalone binary (drop-in, no runtime)

- **Fortress now ships as a single self-contained executable** (`fortress_main.py` + `fortress.spec`, frozen with
  PyInstaller). No Python, virtualenv or container needed on the host: drop the binary on any supported platform
  and run it. The app you protect stays any-language/any-OS/any-hardware (Fortress is in front over HTTP or beside
  it as forward-auth). The `release-binaries` workflow builds **linux-amd64, linux-arm64, windows-amd64,
  macos-arm64 and macos-amd64**, smoke-tests each (boot + `/.fortress/healthz`), and uploads artifacts. The binary
  also runs the offline operator verifiers as subcommands (`version`, `verify-audit`, `verify-anchor`, `evidence`,
  `policy-check`, `firewall`, `admin`), so audit/evidence checks need nothing installed either. OIDC (Authlib),
  Redis and WebAuthn are bundled; configuration is unchanged (environment variables; see `docs/BINARY.md`).
- **`LOG_LEVEL` is now case-insensitive and crash-proof.** `logging.basicConfig` previously received `LOG_LEVEL`
  verbatim, so a casual `LOG_LEVEL=warning` (lowercase) or an unknown value raised `ValueError` at startup and the
  process never came up. It now accepts any case, a numeric level, or an unknown value (falling back to `INFO`).

## v32 — security fixes, v31 corrections, and auto-repair for the v31 additions

**Security — upgrade from v31.** Every protection that applies by path matched the **raw** request path: policy
rules, SSO-required paths (`OIDC_PATHS`), DPoP-required paths, CAE step-up paths and risk sensitivity. A
spelling such as `//admin/x`, `/./admin/x`, `/ADMIN/X`, `/admin;x=1/y` or a percent-encoded form fell through to a
broader rule, e.g. an authenticated non-admin reaching `/admin` behind nginx forward-auth (nginx merges slashes
before routing). All five now compare in canonical form (`helpers.path_under`). Path *exemptions*
(`GATEWAY_OPEN_PATHS`, `API_KEY_PATHS`) still accept only plain raw paths, so nothing becomes more exempt. A new
regression test drives the real gate as an authenticated non-admin across 12 spellings. **Affects v31 only**
(v30 and earlier don't contain these matchers).

**Security — found by a full audit of v31.** Each was reproduced against v31 first; each fix has a regression
test that fails on the v31 code.
- **DPoP session binding could be bypassed (High).** The binding lived only in the `zt_dpop` cookie, whose MAC did
  not cover the session, and a session was re-bound whenever that cookie was absent. A thief with a stolen session
  cookie left `zt_dpop` out (or brought one minted for their own session) and was bound to their own key, which
  is the attack DPoP exists to stop. The server now records which key each session is bound to (claimed
  atomically on first use), and the cookie is MAC'd with the session id. A legitimate client's parallel first
  requests still all pass. Trust on first use remains: whoever uses a session first binds it. **Affects v31 only.**
- **Revocation by email never matched (High).** The gate checked a revoked identity against the OIDC `sub` only.
  SCIM revokes by `userName` (an email at Okta and Entra by default), the admin API documents "sub or email", and
  most IdPs issue an opaque `sub`. So a deprovisioned user kept access until their session expired. Revocations
  now match the `sub` or the email (case-insensitively). **Affects v31 only.**
- **Multi-tenant: operator controls reached no tenant (High, multi-tenant only).** The admin API and SCIM run
  before a tenant is bound, but the gate reads tenant-bound, so admin block/allow lists, unbans and admin/SCIM
  revocations were written where no tenant looked. The admin API answered "ok" and nothing changed. Operator-level
  state now lives in one global namespace that every tenant reads; unban and status cover every tenant.
  **Affects v31 only.**
- **Rotating `SERVER_SECRET` un-revoked everyone (Medium).** Revocation lookups used the primary key only, while
  the revoked user's old session still verified under the retired key. Lookups now try every key on the keyring.
  **Affects v31 only.**
- **SIEM log injection (Medium).** CEF (the default format) escaped `|` in header fields but not `\` first, so a
  request path containing `\|` broke out of the Name field and forged Severity. Paths reach the header through
  shadow-mode events and the breached-password event. RFC 5424 values were unquoted, so an encoded space could add
  a forged `key=value` field. Both are now escaped per format. **Affects v31 only.**
- **Replay guards evicted first under a key flood (Low).** When the memory store filled up, it evicted TOTP,
  DPoP and OIDC replay marks and WebAuthn sign counts before ordinary counters, because they are the shortest-
  lived keys and weren't protected. They are now evicted last. **The TOTP part affects v30 too.**
- **IPv6 admins were always refused (Low, fails closed).** `ADMIN_NETWORKS` was checked against the address
  collapsed to its /64, which can't be parsed as an address, so every IPv6 admin and SCIM client got 403. The
  exact address is now checked. **Affects v30 and v31.**
- **`MULTI_TENANT` with `FORWARD_AUTH` (fails closed).** It started, then refused every tenant's sessions, because
  forward-auth decisions run before a tenant is bound. It is now refused at startup. **Affects v31.**
- Hardening, not reachable: the OIDC return path also refuses control characters.
- **Dependency: `pyo3` 0.22.6 → 0.30.1** in the optional Rust accelerator, closing Dependabot alerts for GHSA-36hh-v3qg-5jq4 (high), GHSA-chgr-c6px-7xpp (medium) and GHSA-pph8-gcv7-4qj5 (low). The accelerator uses none of the affected APIs, so they weren't reachable. No source change was needed. Its stable-ABI floor is now Python 3.11, the project's supported minimum. Verified: 100,000 random cases agree with the pure-Python path.

Audited and found sound: client address derivation (`X-Forwarded-For`, Cloudflare), the PoW challenge, session
and MFA tokens, the gateway's header stripping, TOTP and WebAuthn replay, OIDC state/nonce and redirects, API
keys, admin and SCIM authentication, tenant hostname ownership, body and JSON limits, GitHub Actions
(no untrusted input in `run:` steps, every action pinned by SHA, least-privilege permissions), the container and
Helm security context, and fail-closed behaviour in all six language integrations.

**Security — found by a pathway-capped pen-test campaign.** `attacks/pathway_campaign.py` ran 5,162 attacks over
5,154 distinct pathways (no pathway more than 3 times) against live gateway, forward-auth, multi-tenant and OIDC
servers. Each fix below has a regression test that fails on the code before it.
- **Policy and second-factor bypass with a raw `#` (High).** gunicorn (Flask/Django) and Node's URL parser
  (Express) cut the path at a raw `#`, so `/admin#panel` is routed as `/admin`, while every path rule here saw
  `/admin#panel`. Reproduced against a real gunicorn backend: a staff member reached `/admin`, and `/mfa#settings`
  reached `/mfa` without the second factor. RFC 9112 doesn't allow a raw `#` in a request target, so it is now
  refused (400) at every entry point. **Policy part: v31. Second-factor part: v30 and v31.**
- **Host header injection (Medium-High).** Only the text before the first `:` of `Host` was checked, so
  `Host: app.example:@evil.example` passed `ALLOWED_HOSTS` and reached the app verbatim as `X-Forwarded-Host`. A
  password-reset link built from it points at `evil.example`. A `Host` that isn't a valid `host[:port]` is now
  refused (400), as RFC 9112 requires. **Affects v20 (the oldest release checked) through v31.**
- **Groups and roles matched case-insensitively (Low-Medium, IdP-dependent).** `Admins` satisfied a rule requiring
  `admins`. They now match exactly; emails and domains stay case-insensitive. **Affects v31.**
- **Spoofable headers reached the app (Low-Medium).** Client copies of `X-Envoy-*` (an Envoy/Istio sidecar behind
  the gate would honour them), `X-Original-Host`, `X-Host`, `X-Originating-IP`, `X-Remote-IP`, `X-Remote-Addr`,
  `X-ProxyUser-Ip`, `X-Forwarded-By`, `X-Forwarded-Uri` and `X-Forwarded-Method` are now stripped.
- **Windows/IIS and Unicode path aliases (Low).** `/admin.`, `/admin%20`, `/admin::$DATA` and full-width
  `/ａｄｍｉｎ` escaped every path rule; `canon()` now folds them, which can only widen what a rule covers. Overlong
  UTF-8 escapes (`%c0%ae`), which no valid encoder produces, are refused.
- **DPoP `htm` compared case-insensitively (Info).** It now must equal the request method exactly (RFC 9449).
- **Open paths refused by a catch-all policy rule, silently (usability).** `selfcheck` `config_warnings` and the
  startup log now name any `GATEWAY_OPEN_PATHS` entry the policy refuses to anonymous visitors.

- **AI-scraper policy crashed the gate (correctness, fail-closed).** With `AI_SCRAPER_POLICY` set to
  block/limit/tarpit/allow, every request from a recognised AI-scraper User-Agent raised `TypeError` in the metrics
  counter (`Metrics.inc` took the metric as `name`, and the counter also labels by `name=<scraper>`). The gate
  caught it and answered 400, so the scraper was still refused, but the policy never actually blocked, rate-limited,
  tarpitted or counted, and each request logged a traceback. `Metrics.inc` now takes the metric as `metric`, freeing
  `name` as a label. Found by the pen-test campaign's new scraper family. **Affects v31 (AI-scraper policy) and v32.**

- **"Classify what you forward" made universal.** The servlet matrix+%2f fix now covers EVERY path-based
  security decision, not just the policy/SSO/DPoP/step-up/risk matchers: honeypot matching and MFA-required
  (TOTP/WebAuthn) in the gate, and login- and register-path protection in the proxy, all classify the RAW
  forwarded target too. Forward-auth modes (nginx `$request_uri`, Envoy `raw_path`, Traefik) already carry
  the raw original URI, so they are covered by the same change. The campaign's new `universal` family drives
  the obfuscation against policy, DPoP, MFA, honeypot and SSO and asserts each enforces.

- **Servlet matrix-param + encoded-slash path bypass (found pen-testing v32-rc).** A servlet container (Tomcat/
  Jetty) strips a `;`-matrix segment from the RAW request target BEFORE decoding, so `/;x=1%2f%u002e;/admin/.`
  (the whole first segment is one matrix param) collapses to `/admin`. Two problems combined: the ASGI server
  decodes `%2f` to `/` before the gate, splitting that segment; and `canon()` then stripped matrix params only
  after decoding, leaving `/%2e/admin`, so a path rule for `/admin` did not fire and a non-admin was forwarded
  (a servlet backend then serves `/admin`). Fixed without weakening protection for other servers: `canon()` stays
  faithful to proxies that keep `;` literal and decode `%2f` into real segments (nginx, Go `net/http`), so it
  still matches what they route; a new `canon_servlet()` captures the strip-first servlet reading; and protection
  matching tests BOTH readings via `canon_views`/`path_under`, enforcing if either reaches a rule (over-match,
  never under-match). The gate also classifies the RAW forwarded target (not the ASGI-decoded path) everywhere.
  Normal paths (no literal `;`) are unchanged. Verified against **live nginx and Go** (`diff_fuzz --live`,
  0 gating divergences), Node and Werkzeug (do not route it to `/admin`), and a servlet (does) -- the gate now
  denies it. **Affects v31-v32** (the policy/DPoP/step-up matchers).

Still informational: a leading `//host/...` is routed as an authority only by backends that misparse it
(Werkzeug, gunicorn, Go and Node treat it as a path).

**Corrections to v31**
- **Store breaker:** half-open is now single-flight. In v31 every concurrent request probed the dead store (200 of
  200 waited the full timeout); now exactly one does and the rest short-circuit.
- **Evidence drift check:** CI now compares control docs with a committed, reviewed baseline
  (`docs/evidence-baseline.json`) and fails on an unreviewed edit. v31's CI step built and verified the same tree,
  which can never fail.
- **`AI_SCRAPER_POLICY=allow`** is documented as what it is: classify and count only, still gated. v31's docs said
  it lets crawlers through, which a User-Agent-only rule can never do safely.
- **Assumptions ledger:** the egress claim now says private/loopback destinations are refused only with
  `EGRESS_ALLOW`; a new enforced claim covers canonical path matching.
- **Load-test harness:** the default path is this mode's health route, ASGI mode sends an allowed Host, and it
  warns when the first request is already refused. v31's ~3,970 req/s sample measured refusals of a path that
  isn't a route in default mode; the corrected single-source run shows 200, then 429, then 403.
- **Scorecard workflow:** pinned to v2.6.0, whose image is on ghcr.io. v2.4.0 pulled from gcr.io, which no longer
  serves it, so the workflow had failed on every run since it was added.

**Auto-repair extended to the v31 additions**
- *Runtime self-healing:* the HSM signer reopens its token after a 30 s cooldown (v31 stayed dead until restart)
  and drops a stale token handle; the Rust fast-path falls back to pure Python on a runtime error; the breaker
  probes single-flight.
- *Self-diagnosis:* `hsm`, `vault_transit`, `fastpath` and `fips` distinguish `degraded` (configured but impaired)
  from `off`; new `ja4_attest_failures`, `client_integrity_beacons` and `config_warnings` (settings that look on
  but can't work, also logged at startup). The 503 set is unchanged: only core components flip liveness.
- *Self-improvement:* the weekly scan also runs the assumptions ledger, the evidence drift check, a 50,000-target
  `canon()` differential fuzz and the replay demo; bandit and ruff cover `tools/`, `integrations/` and `tests/`.
  Its "anything to review?" check no longer matches its own section heading (it used to file an issue every
  week).

Verified before merge: full test suite **1206 passed**, attack suite **570 / 0**, differential fuzz 8,070 targets
with 0 gating bugs, policy fixtures 8/8, replay demo all defended, assumptions ledger and evidence baseline OK,
ruff + bandit clean, and the pen-test campaign at 0 findings over 5,154 pathways.

## v31 — hardening release

A sequenced hardening program against the architecture/zero-trust/bot-defense/evidence roadmap. Every item was
verified before merge: full test suite **1087 passed**, attack suite **570 attacks / 0 findings**, ruff + bandit
clean.

**Resilience**
- **Store circuit breaker** (`fortress/stores.py`): after `STORE_CB_FAILS` consecutive store failures a worker
  short-circuits for `STORE_CB_COOLDOWN`, so a Redis/SQLite outage degrades gracefully per worker (one timeout
  per cooldown, not one per request) with a half-open probe to recover — no thundering herd. *(Not true at half-open in v31; fixed in v32.)* `selfcheck:
  store_breaker`.

**Zero-trust / auth**
- **Signed/attested JA4 header** (`fortress/fingerprint.py`): with `JA4_ATTEST_KEY`, the terminator signs the TLS
  fingerprint (`<ja4>|<hmac>`) and a forged/unsigned JA4 is ignored — a client that can inject the header can't
  spoof a browser-like JA4. `selfcheck: ja4_attest`.
- **CAE deterministic staleness budget + step-up** (`fortress/cae.py`): async revocation is per-request
  (store-visibility fan-out, not cookie TTL); high-sensitivity routes (`CAE_STEPUP_PATHS`) require a fresh
  re-verification within `CAE_FRESH_SECONDS` (identity cookie now carries `iat`). `selfcheck: cae_stepup`.
- **canon() hardening** (`fortress/helpers.py`): fixed-point percent-decoding (defeats triple/quadruple-encoded
  traversal) and absolute-URI/authority-form stripping — **two real classification bypasses** found by the
  expanded nginx/Go differential and fixed.

**Bot defense — economics, not just heuristics**
- **Risk-scored continuous friction budget** (`fortress/risk.py`): composes client-integrity, JA4↔UA, hosting
  ASN, threat-feed and session signals weighted by route sensitivity into a tier; reads stay cheap, auth/write/
  export escalate. `selfcheck: risk_scoring`.
- **Distinct AI-scraper policy class** (`fortress/crawlers.py`): GPTBot/ClaudeBot/CCBot/… governed on their own
  terms (`AI_SCRAPER_POLICY`: off|allow|limit|tarpit|block), separate from verified search and generic bots.
  `selfcheck: ai_scraper_policy`.

**Proof & adoption**
- **One-command adversarial-replay demo** (`tools/replay_demo.py`): replays smuggling, SSRF, SCIM→CAE and a DPoP
  challenge against the real modules, then verifies the tamper-evident audit chain.
- **Signed CI evidence bundle** (`tools/evidence_bundle.py`): binds the git commit + control-doc hashes +
  SBOM/SLSA refs under an HMAC signature; the CI `static` job builds + verifies it so docs can't drift. *(It could not detect drift; fixed in v32.)*
- **Machine-checkable threat-model assumptions ledger** (`docs/assumptions.json`, `tools/assumptions.py`):
  separates what Fortress enforces from what it requires of the terminator/operator/IdP; every "enforced" claim
  must point to a module + test that exist, checked in CI.

**Earlier buildable-here work in this line** (merged ahead of the above): optional Rust/PyO3 CIDR fast-path with
pure-Python fallback; FIPS mode (OpenSSL provider); proxy-chain differential vs real Go net/http + Envoy; optional
PKCS#11/HSM and Vault-Transit signing backends; load-test harness (built-in + k6/wrk).

**Still out of scope here (need a dedicated host):** Rust/Envoy data-plane split, HTTP/3 pseudo-header fuzzing,
and absolute published soak numbers (p50/p99.9, CPU/RSS per 10k RPS).

Prior releases are tagged `v1`..`v30`.
