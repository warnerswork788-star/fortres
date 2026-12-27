# Shadow / audit-only mode (canary rollout)

Putting a strict security gate inline in front of production is scary: what if a rule blocks real users? Shadow
mode removes that fear. With it on, Fortress **evaluates every decision exactly as it would in enforce mode, but
does not act on access decisions** — instead it logs what it *would* have done and lets the request through. You
run the gate inline, watch the "would-block" stream for a while, and flip to enforce once you're confident.

## Enable it

```bash
export SHADOW_MODE=1      # audit-only; off (enforce) by default
```

Fortress logs a loud startup warning while it's on, and `selfcheck` reports `shadow_mode: on|off` so no one
forgets the gate is observing rather than protecting.

## What it does and doesn't suppress

| Decision | Enforce mode | Shadow mode |
|---|---|---|
| Browser challenge (PoW), bot/automation blocks | challenge / refuse | **log "would block", allow through** |
| MFA / SSO step-up (TOTP, WebAuthn, OIDC redirect) | require | **log, allow through** |
| Policy / ACL / ban / `403 Forbidden` | refuse | **log, allow through** |
| Rate / session limits (`429`) | refuse | **log, allow through** |
| **Malformed / smuggling / bad Host (`400`)** | refuse | **still refused** |
| **Store down / overload (`503`)** | refuse | **still refused** |

The line is deliberate: shadow mode is for testing the **access policy** you're unsure about, not for disabling
**protocol integrity**. A request that is malformed, a smuggling attempt, or arriving for an unknown Host is
refused even in shadow — you never want to pass those through, canary or not, and they aren't decisions you're
"evaluating for impact."

## Measuring impact

Every suppressed decision is emitted as a structured security event `type=shadow` (`would=<status>`, with the
method and path) — through the normal log pipeline, the tamper-evident audit log, and the **SIEM export** — and
counted in the Prometheus metric **`fortress_shadow_allowed_total{verdict="..."}`**. Point a dashboard at that
counter (and filter the logs for `type=shadow`) to answer "what fraction of real traffic would this gate have
blocked, and exactly which requests?" before you enforce.

## Rollout recipe

1. Deploy inline with `SHADOW_MODE=1`.
2. Watch `fortress_shadow_allowed_total` and the `type=shadow` events for a representative period (a full business
   cycle). Investigate any legitimate traffic that would have been blocked; adjust policy / allowlists / crawler
   rules accordingly.
3. When the would-block rate is only genuine abuse, set `SHADOW_MODE=0` (or remove it) to enforce.

## Honest limits

- This first version is a **global** switch (enforce vs. audit-only for the whole gate). **Per-rule** shadowing
  (audit one new policy rule while enforcing the rest) and a traffic **replay** engine are the natural next step
  (`docs/ROADMAP.md`, item 4) and are not built yet.
- Shadow mode means the gate is **not protecting** the app for the suppressed decisions. It is a rollout tool,
  not a run state — the startup warning and `selfcheck` signal are there so it can't be left on by accident.
