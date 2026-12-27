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
