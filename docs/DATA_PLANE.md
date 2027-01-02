# High-performance data plane — design & status

**Status: design doc, not shipped.** This is the one roadmap item that is *not* a single reviewable slice — a
Rust/WASM data-plane is a dedicated, multi-month, hot-path re-implementation that should be built and reviewed
deliberately, not landed autonomously and blind. This document is the honest plan plus what is already done.

## Why

Fortress's control logic is Python/ASGI — excellent for correctness, testing and iteration, adequate for most
deployments behind a normal front door. At very high request rates the per-request Python work (parsing,
canonicalization, pattern checks, rate accounting) becomes the bottleneck. The goal is a **split**: keep the
control plane (config, policy, tenancy, auth ceremonies, admin) in Python, and move the **per-request hot path**
to a compiled data plane, with Python as the source of truth the data plane is generated/configured from.

## Already done (the proof of concept)

The pattern is proven, not hypothetical: the **CIDR-membership hot path** (blocklist/allowlist matching, the real
cost at scale — 5k nets was ~1,500 µs/req in Python) is already a Rust extension (`accel/`, `fortress_accel`,
built with maturin/PyO3), giving ~1,500 µs → ~0.33 µs with a **pure-Python fallback** and an **exact-parity
oracle** (6,000 randomized cases, zero mismatches). See Workstream B / `fortress/fastpath.py`. That is the
template every further acceleration must follow:

> Rust primitive + Python fallback that is always importable + a property test asserting byte-for-byte parity
> between the two. The gate never depends on the accelerator being present.

## Candidate hot paths, in priority order

1. **Request-target canonicalization (`canon`/`path_under`).** Runs on every request and every path-scoped
   protection. *Caveat:* today it is ~99% stdlib C (percent-decode, NFKC) — a Rust port is lateral unless the
   whole decode+match is fused. Worth it only with a careful parity oracle across the nginx/Tomcat/Jetty readings
   the Python already models.
2. **Suspicious-pattern screening (`suspicious`).** Per-request regex/scan; similar caveat (stdlib `re` is C).
3. **Sliding-window rate accounting.** Hot and CPU-bound, but **stateful** (store-backed) — the Rust piece would
   be the in-process window math, not the store.
4. **DLP response scanning** (if/when wired into the response path) — Luhn + pattern scan over bodies is CPU-bound
   and a natural Rust win.
5. **CIDR membership — done.**

## Architecture options (to choose at build time)

- **PyO3/maturin extension (incremental).** Keep the ASGI app; move individual hot primitives into
  `fortress_accel` behind the fallback+parity discipline above. Lowest risk; this is the path already in use.
- **Sidecar data plane (Rust/Envoy/WASM).** A compiled proxy handles L7 on the wire and calls Python (or a
  generated rule bundle) for control decisions — closest to "serious scale", highest effort, changes the
  deployment shape. A WASM filter (Envoy/proxy-wasm) compiled from the policy is the most ambitious variant.

## Non-negotiables for whoever builds it

- Every accelerated primitive keeps a **pure-Python fallback** and a **parity property test**; the gate must run
  correctly with the accelerator absent or disabled (`fastpath` already models `available()`/`degraded`).
- No behavior change: the data plane is a performance substitute, never a second, subtly-different implementation
  of a security decision (that is exactly the PDP↔gate drift class we test against).
- Benchmarks gate the work: port a primitive only when a profile shows it is actually the bottleneck (as the
  CIDR scan was), not on spec.

## Why it's a design doc here

A ground-up data plane can't be verified in this environment to the standard the rest of this platform holds
(it needs sustained load testing, a soak, and review). Shipping it blind would contradict the project's own bar.
The incremental PyO3 path is open and proven; the next concrete step is a profile of a high-RPS deployment to pick
primitive #1 — not speculative Rust.
