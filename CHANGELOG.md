# Changelog

Fortress is released as sequential `vN` tags; pushing a `v*` tag triggers the signed-image release workflow
(build + SBOM + SLSA provenance + cosign keyless signing). This file records notable changes per release.

## v31 — hardening release

A sequenced hardening program against the architecture/zero-trust/bot-defense/evidence roadmap. Every item was
verified before merge: full test suite **1087 passed**, attack suite **570 attacks / 0 findings**, ruff + bandit
clean.

**Resilience**
- **Store circuit breaker** (`fortress/stores.py`): after `STORE_CB_FAILS` consecutive store failures a worker
  short-circuits for `STORE_CB_COOLDOWN`, so a Redis/SQLite outage degrades gracefully per worker (one timeout
  per cooldown, not one per request) with a half-open probe to recover — no thundering herd. `selfcheck:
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
  SBOM/SLSA refs under an HMAC signature; the CI `static` job builds + verifies it so docs can't drift.
- **Machine-checkable threat-model assumptions ledger** (`docs/assumptions.json`, `tools/assumptions.py`):
  separates what Fortress enforces from what it requires of the terminator/operator/IdP; every "enforced" claim
  must point to a module + test that exist, checked in CI.

**Earlier buildable-here work in this line** (merged ahead of the above): optional Rust/PyO3 CIDR fast-path with
pure-Python fallback; FIPS mode (OpenSSL provider); proxy-chain differential vs real Go net/http + Envoy; optional
PKCS#11/HSM and Vault-Transit signing backends; load-test harness (built-in + k6/wrk).

**Still out of scope here (need a dedicated host):** Rust/Envoy data-plane split, HTTP/3 pseudo-header fuzzing,
and absolute published soak numbers (p50/p99.9, CPU/RSS per 10k RPS).

Prior releases are tagged `v1`..`v30`.
