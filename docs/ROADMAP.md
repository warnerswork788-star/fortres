# Fortress roadmap

What Fortress is today, and where it could go. The **Delivered** section is built, tested and on `main`. The
**Proposed** section is a forward roadmap of recommendations — *not implemented*, annotated honestly with how
each relates to what exists, whether it fits the current architecture, and what it would depend on.

> None of the Proposed items change the external readiness gates (independent audit, production soak,
> legal/compliance, an ops org — see `docs/GATE0.md` / `docs/READINESS.md`). They are product direction, not a
> substitute for the work that makes a gateway *trustworthy to sell*.

---

## Delivered (on `main`)

**Core gate:** zero-trust per-request verification, adaptive proof-of-work, JA4/JA4H fingerprinting, honeypots,
verified-crawler allowance, request-smuggling/parser hardening, rate/ban limits, slowloris guard, fail-closed
store with recovery. Reverse-proxy (gateway) **and** forward-auth (nginx/Traefik/Caddy/Envoy/Istio) modes.

**Access platform (Tier 1):** OIDC/SSO forward-auth (`docs/SSO.md`); per-route authorization policy engine
(`docs/POLICY.md`); TOTP + WebAuthn MFA; SIEM export over syslog (`docs/SIEM.md`); secrets from env/file/Vault
(`docs/SECRETS.md`); gRPC-Web/SSE/streaming fronting (`docs/API_GRPC.md`); egress/SSRF guard (`docs/EGRESS.md`).

**Operations (Tier 2):** multi-tenancy + isolation, metering/billing export, control plane, fleet config +
no-restart reload + convergence fingerprint (`docs/FLEET.md`); Istio north-south **and** east-west ext_authz
(`docs/MESH.md`); STIX/TAXII threat-intel ingestion; signed releases + SBOM + provenance; mTLS to backend;
tamper-evident audit log; self-diagnosis + self-heal (`docs/SELF_HEALING.md`).

---

## Proposed (recommendations — not yet built)

### 1. Continuous & context-aware authorization (beyond login)
Authentication at T=0 isn't enough; authorization should stay live for the life of a session.

- **Continuous Access Evaluation (CAE) / Shared Signals Framework (SSF).** Subscribe to real-time revocation
  signals from the IdP (Entra/Okta/Google). On suspend, group change, or impossible-travel, instantly kill the
  active session instead of waiting for the cookie/JWT to expire.
  *Fit:* extends the OIDC subsystem + the existing server-side session-revocation (`rev:` keys). In-architecture;
  needs an SSF receiver endpoint and an IdP that emits SSF.
- **Device posture & mTLS client certs.** Integrate MDM/EDR (CrowdStrike, Jamf, Kandji, Intune) or a lightweight
  posture signal to gate sensitive routes ("/admin only if disk-encrypted and EDR healthy").
  *Fit:* feeds the policy engine as another `require` dimension; mTLS client-cert auth is new inbound plumbing.
  Depends on external EDR/MDM APIs.
- **Policy-as-code (OPA / AWS Cedar / Rego).** Replace/augment the static per-route rules with an embedded,
  expressive, Git-versioned, testable policy engine.
  *Fit:* a natural evolution of `fortress/policy.py`; integrate as an optional engine so the lean default stays.

### 2. Data-layer awareness (API security & DLP)
At L7 in front of APIs, Fortress can protect the *data*, not just the endpoints.

- **Schema enforcement (OpenAPI / GraphQL).** Validate requests against an ingested spec; block shadow/undocumented
  endpoints; for GraphQL add query depth/complexity limits against resource-exhaustion.
  *Fit:* in-architecture (request inspection); new spec-ingestion + validation layer.
- **Outbound DLP & redaction.** Inspect response payloads to detect/redact PII, SSNs, card numbers, and leaked
  secrets before they reach the client.
  *Fit:* the proxy already streams responses — this adds inspection/redaction on that path. Cost/latency and
  streaming-vs-buffering trade-offs need care.
- **BOLA / IDOR anomaly detection.** Track per-identity access patterns to flag/throttle sequential object-ID
  enumeration (`?id=100`→`101`) that classic WAFs miss.
  *Fit:* builds on metering + identity; needs per-identity behavioural state.

### 3. Next-gen bot & abuse defense
Already ahead of most self-hosted tools (JA4/JA4H, PoW, honeypots). To reach Cloudflare/DataDome tier:

- **Cryptographic client attestation.** Privacy Pass (RFC 9576–9578), Apple Private Access Tokens, Web Bot Auth —
  so legitimate clients and verified AI agents prove trustworthiness without challenges or heavy PoW.
  *Fit:* complements PoW; token verification is in-architecture.
- **AI scraper & agentic governance.** Detect LLM crawlers / headless AI agents and let operators block,
  rate-limit, or **monetize/meter** them separately from search engines (e.g. `HTTP 402 Payment Required`).
  *Fit:* extends crawler verification + metering; strong tie-in to the billing layer.
- **Optional JS sensor (client-side telemetry).** A lightweight sensor (canvas/WebGL entropy, event-loop timing,
  DOM/CDP artifacts) to catch stealth headless browsers that mimic passive fingerprints.
  *Fit:* optional, privacy-sensitive; must stay opt-in and documented.

### 4. Enterprise readiness & ecosystem integration
Lowers adoption friction now that multi-tenancy, billing and a control plane exist.

- **Shadow / audit-only mode (canary rollout).** A first-class per-rule "simulate / log-only" mode plus a replay
  engine ("this rule would have blocked 0.4% of last week's valid traffic"). Removes the fear of deploying a
  strict gate inline. *High adoption value, in-architecture* (verdicts already flow through one chokepoint).
- **eBPF / XDP kernel fast-path.** Drop known-bad IPs / JA4 signatures (and STIX/TAXII blocks) at the NIC before
  they reach user-space L7, for heavy DDoS/bot floods.
  *Fit:* a separate, platform-specific data-plane component beside the proxy — Linux-only, significant new scope.
- **OpenTelemetry-native.** Export distributed traces with **policy-decision spans** so engineers see why a
  request was slow/blocked in Datadog/Tempo/Honeycomb. *Already flagged as the next step beyond syslog SIEM
  export (`docs/SIEM.md`).* In-architecture via the OTel SDK (kept optional).

### 5. Developer & AI-era workflows
- **MCP (Model Context Protocol) gateway.** Act as the Zero-Trust proxy for AI tools: per-tool authorization,
  human-in-the-loop approval for destructive tool calls, full audit of every prompt/tool invocation.
  *Fit:* a strong, differentiated direction — reuses policy + audit + the control plane; MCP transport is new.
- **Ephemeral / just-in-time access.** Slack/Teams/PagerDuty workflows to request temporary access to a sensitive
  route, get peer approval, and have Fortress auto-revoke at TTL.
  *Fit:* reuses session revocation + policy; needs the chat/approval integrations.

---

## How these would be sequenced (suggested, honest)

1. **Shadow/audit-only mode** (4) and **OTel-native** (4) first — highest adoption value, squarely in-architecture,
   lowest risk.
2. **Policy-as-code** (1) and **CAE/SSF** (1) — deepen the access platform's core.
3. **Schema enforcement + outbound DLP** (2) and **client attestation / AI governance** (3) — new inspection and
   trust layers; larger, security-critical, build with the same test-first rigor used so far.
4. **MCP gateway** / **JIT access** (5) — differentiated, build once the core deepens.
5. **eBPF/XDP** (4) — a separate data-plane effort; treat as its own project, Linux-only.

Each would ship the way everything above did: opt-in, off by default, with a dedicated adversarial test battery
and a `selfcheck` signal, documented honestly including its limits.

---

## Proposed — advanced hardening (second tranche)

Deeper, mostly enterprise/zero-trust-grade hardening. Same honesty rules: not built; annotated with how each
relates to what exists and whether it fits the current architecture.

### 1. Hardware-backed crypto & zero-trust identity
- **HSM / TPM 2.0 sealing** for the keyring and backend-mTLS client keys (PKCS#11, non-exportable, hardware
  rotation). *Extends `secrets_source` / mTLS; depends on host HSM/TPM. In-architecture behind an optional
  signer interface.*
- **DPoP & mTLS-bound tokens (RFC 9449 / 8705)** — bind sessions/API keys to a sender key so stolen material
  can't be replayed elsewhere. *Extends the session + API-key layer; new proof verification.*
- **CAE & token-revocation fan-out** — evict sessions immediately on IdP disable via SCIM/shared-signals push,
  not at TTL. *Builds on OIDC + existing server-side session revocation.*
- **Step-up & risk-based policy** — trigger WebAuthn re-verification on high-risk routes / ASN-geo jumps /
  anomalous bursts. *Extends the policy engine + fingerprint + network signals.*

### 2. Protocol & edge blind spots
- **HTTP/2 & HTTP/3 (QUIC) hardening** — CONTINUATION-flood guards, HPACK/QPACK bomb limits, rapid-reset
  (CVE-2023-44487 class) mitigation, 0-RTT replay protection. **Architectural assessment (honest):** Fortress is
  an **ASGI app served over HTTP/1.1** (uvicorn + the custom `GuardedH11Protocol` slowloris guard). It does **not
  terminate** H2/H3 — in every supported deployment a front door does (nginx / Envoy / Istio / a cloud L7 LB),
  and that is exactly where the H2/H3 frame-level mitigations belong and already exist (e.g. nginx
  `http2_max_concurrent_streams` + patched rapid-reset, Envoy `max_concurrent_streams` / overload manager). So
  re-implementing an H2/H3 stack inside Fortress would *duplicate* the terminator's job and add a large new
  attack surface for no real gain. The correct, buildable deliverable here is **front-door hardening guidance +
  a CI conformance check** (document and lint the required H2/H3 limits for each supported terminator), not an
  in-process H2/H3 server. The in-process guards that *do* apply at L7 — request/header-size caps, slowloris
  timeouts, body limits, per-stream SSE/gRPC caps — are already implemented. ✅ **Delivered as guidance + a
  conformance lint**: `tools/h2_conformance.py` checks a terminator config (nginx/Envoy/Istio) for the required
  H2/H3 settings (stream-concurrency cap, connection recycling for rapid-reset, header-count/size bounds, 0-RTT
  review); the shipped `examples/` are hardened and kept passing by CI + a unit test. See `docs/FRONTDOOR_H2.md`.
  *Not* an H2/H3 termination rewrite — that remains correctly the front door's job.
- **gRPC & SSE/streaming abuse controls** — ✅ **Delivered** (`fortress/stream.py`): per-stream idle timeout,
  max-duration and byte caps, plus a per-identity concurrency cap for SSE (`text/event-stream`) and gRPC
  (`application/grpc*`) responses — the same discipline WebSockets already had. `selfcheck` reports
  `stream_guard`; see `docs/API_GRPC.md`. (Backpressure is inherent in the ASGI relay — `send()` awaits.)
  *Still open:* trace-context propagation across SSE reconnects.
- **Behavioural / sequence bot defense** — cross-request timing/Markov models, credential-stuffing velocity,
  escalate PoW/WebAuthn only on ambiguous cohorts. *Complements JA4/JA4H + PoW.*
- **Egress DNS-rebinding / TOCTOU + SNI/TLS pinning** — resolver-pinned IP checks (no gap between the DNS check
  and connect), strict SNI/ALPN allowlists, OCSP stapling on upstream mTLS. *Directly hardens the current
  `egress.py` limitation (documented there); highest-leverage.*

### 3. Control plane, multi-tenancy & fail-closed resiliency
- **Signed, consensus-backed config bundles** — cryptographic signatures + monotonic epoch fencing on
  `config_version` reloads so a stale/compromised node can't roll policy back. *Extends the fleet config +
  `config_version`; highest-leverage.*
- **Cryptographic tenant erasure (crypto-shredding)** — per-tenant DEKs wrapped by KEKs so GDPR/offboarding
  deletion is provable without scanning backups. *Extends per-tenant crypto in `tenancy`.*
- **Noisy-neighbour fairness** — token-bucket borrowing, per-tenant connection/fd isolation, per-upstream
  circuit-breaking. *Extends metering/quota + the upstream pools.*
- **Chaos / split-brain game-days** — Redis partition + fail-closed recovery, JWKS-outage grace boundaries,
  control-plane blackholes under L7 load. *Test/ops discipline on top of existing fail-closed + JWKS self-heal.*

### 4. Verifiable audit, compliance & forensics
- **External transparency / witness anchoring** — periodically publish the audit-chain Merkle root to an
  append-only witness / WORM bucket / Rekor-style log, so even a root compromise can't rewrite history. *Extends
  `audit.py` (local hash-chain) — strong, in-architecture; highest-leverage.*
- **Policy-as-code formal checks & simulation** — static/SMT/property checks on policy rules (shadowed rules,
  over-broad wildcards, escalation paths) + replay-based diffing before rollout. *Builds on the policy engine +
  the shadow report tool.*
- **PII/secret redaction at the gate** — ✅ **Delivered.** `fortress/redact.py` scrubs secret field keys
  (authorization/cookie/token/password/secret/api-key/jsessionid/…) and secret-bearing URL/query patterns
  (`token=`, `code=`, `Bearer …`, `;jsessionid=`) out of SIEM, OpenTelemetry spans, structured logs and alerts.
  On by default (`LOG_REDACT`); `selfcheck` reports `log_redaction`. See `docs/SIEM.md`.

### 5. Supply chain, packaging & adversarial testing
- **Reproducible builds & VEX/KEV gating** — fail CI on exploited (KEV) / reachability-confirmed CVEs, attach VEX
  to releases, verify reproducible digests across deb/rpm/brew. *Extends the existing SBOM/provenance + CI audit.*
- **Differential & protocol fuzzing** — ✅ **Delivered** (`tools/diff_fuzz.py`): structural invariants on
  `canon()` (idempotent, lowercased, no `;`/`//`/`\` residue) over a large crafted+random corpus, gated in CI
  (`static`); a conservative backend-normalisation reference flags divergences informationally; and a
  `--live-nginx` mode runs the ground-truth differential against a real nginx→echo. It already found and fixed a
  real bypass — `canon()` not folding `\`→`/` (servlet/Windows backends route `\` as `/`). The **proxy-chain** differential (a smuggling/desync corpus) now runs against real **nginx, Go net/http
  and Envoy** (`tests/test_diff_fuzz.py`, skipped where a binary is absent) and in a non-required CI job
  (`proxy-diff`, nginx+Go); canon() agrees with all three on the corpus.
- **Ephemeral/distroless runtime** — non-root, read-only rootfs, seccomp/AppArmor, no shell/package managers in
  release images, memory-safe isolation for untrusted plugins. *Extends the Docker/packaging layer.*

### Highest-leverage order (as recommended)
1. **H2/H3 hardening + egress DNS-rebinding/TOCTOU + signed config fencing** — close real-world exploit paths.
2. **External audit anchoring + CAE/revocation fan-out** — raise the enterprise/zero-trust bar.
3. **HSM/TPM + DPoP/token binding + differential parser fuzzing** — harden the trust anchor.

> As before: these are product direction. Several (H2/H3 termination, HSM, consensus config, differential
> fuzzing) are substantial, security-critical efforts — each would be built opt-in, test-first, documented with
> limits, and none removes the external readiness gates (`docs/GATE0.md`).
