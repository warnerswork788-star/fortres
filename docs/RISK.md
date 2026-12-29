# Risk-scored continuous friction budget

`RISK_SCORING=1` replaces the independent, binary bot triggers (JA4↔UA, client-integrity) with one **continuous
budget**. Fortress composes the signals it already has into a score, then maps the score to a **friction tier**:

| signal | points |
|--------|--------|
| client-integrity verdict = bot | 40 |
| JA4↔UA mismatch | 30 |
| source ASN is hosting/cloud | 15 |
| source on a known-bad threat feed | 50 |
| unauthenticated (no session) | 10 |
| **route sensitivity** | read 0 · write +20 · export +25 · auth +25 |

A valid session halves the score. Tiers: `score ≥ RISK_HIGH` (default 70) → **appeal-level PoW**; `≥ RISK_ELEVATED`
(40) → elevated; `≥ 20` → low; else ok. `selfcheck: risk_scoring`; metric `fortress_risk_tier_total{tier}`.

**The point:** the *same* "looks automated" signal is cheap on a low-risk GET but escalates on auth/write/export
— so you stop taxing ordinary reads while making credential-stuffing, scraping of export endpoints, and automated
writes expensive. Reads stay silent; harder challenges land where they matter.

**Off by default.** When off, the individual JA4 and client-integrity triggers behave exactly as before. Tune
`RISK_HIGH`/`RISK_ELEVATED` and list bulk-read routes in `RISK_EXPORT_PATHS`. This is a friction budget, **never a
hard block** — a false positive only costs a tougher puzzle, consistent with the rest of the gate.
