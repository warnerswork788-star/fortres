# Deployment profiles

With a large feature surface, the cheapest security win is carrying only what you use. `FORTRESS_PROFILE` makes
that explicit and *enforced*: a profile **refuses to start** if a feature outside it is switched on, so the
active attack surface is bounded by configuration — not merely left off by default.

| `FORTRESS_PROFILE` | Includes | Refuses (fails startup if enabled) |
|---|---|---|
| `full` *(default)* | everything | — |
| `edge-lite` | bot-defense CDN edge: challenge/PoW, bans, crawler checks, JA4/JA4H, egress guard, SIEM, audit (+anchoring), redaction, stream guard | OIDC, MFA (TOTP/WebAuthn), policy engine, DPoP, multi-tenancy (and, transitively, CAE/SCIM which need OIDC) |
| `iap` | identity-aware proxy: the full identity + access stack (OIDC, MFA, policy, CAE, SCIM, DPoP) on top of the gate | multi-tenancy / metering / control-plane (single-tenant IAP) |

If a forbidden feature is configured, startup aborts with a message naming it, e.g.:

```
FORTRESS_PROFILE=edge-lite does not include: OIDC (OIDC_ISSUER), DPoP (DPOP_PATHS). Unset them, or use FORTRESS_PROFILE=full.
```

`selfcheck` reports the active `profile`. **Honest scope:** this bounds which features may be *active* (the real
risk), enforced at the config layer for the gateway's feature flags; it is a guardrail against accidental
over-exposure, not a separate build. The Python modules still ship in the image — use a distroless/minimal image
(roadmap) to shrink the on-disk surface further.
