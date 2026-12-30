# Authorization policy engine (ZTNA)

Fortress's other layers establish that a caller is a **real, verified client**. The policy engine adds the next
Zero-Trust question: **is *this identity* allowed to reach *this path and method*?** It turns Fortress from "are
you verified?" into "are you verified **and** permitted here?" — so one gateway can enforce per-app, per-group
access across a fleet.

**Off by default.** Enable it by pointing `POLICY_FILE` at a JSON rules file. Requires gateway or forward-auth
mode. Identity comes from the OIDC/SSO login (see `docs/SSO.md`): a signed, **session-bound** identity cookie
carrying `sub` / `email` / `groups` / `roles`. A visitor with no SSO identity is treated as anonymous and can
satisfy only rules that require nothing.

## Rules file

```json
{
  "rules": [
    {"path": "/",        "require": {"authenticated": true}},
    {"path": "/admin",   "methods": ["*"],   "require": {"groups": ["admins"], "domains": ["acme.com"]}},
    {"path": "/reports", "methods": ["GET"], "require": {"roles": ["analyst", "owner"]}},
    {"path": "/health",  "methods": ["GET"], "require": {}}
  ]
}
```

- **Matching:** the **longest** matching path prefix whose `methods` cover the request wins (`"*"` = any method).
  `"/admin"` matches `/admin` and `/admin/anything`. Request and rule are both compared in **canonical form**
  (`canon()`: percent-decoding to a fixed point, `//` and `.`/`..` collapsed, `;params` dropped, lower-cased), so
  `//admin/x`, `/./admin/x`, `/ADMIN/X`, `/admin;x=1/y` and `/%61dmin/x` all fall under the `/admin` rule, as a
  normalising proxy or app will route them. *(Security fix in v32: v31 matched the raw path, so those spellings
  fell through to a broader rule.)*
- **`require` semantics:** within a dimension the identity needs **any one** value (member of `admins` *or* …);
  across dimensions it needs **all** present dimensions (a group **and** a domain). Dimensions: `groups`,
  `roles`, `emails`, `domains`. `"authenticated": true` just requires a logged-in identity; `{}` allows anyone.
- **Unlisted paths:** allowed by default. Set `POLICY_DEFAULT=deny` to require an explicit allow (deny-by-default).
- **Per-rule shadow (audit-only):** add `"shadow": true` to a rule. A request that rule *would* deny is instead
  logged as a would-block and **allowed** — while every non-shadow rule keeps enforcing. This lets you add one new
  restrictive rule and measure its real-world impact before turning it on. Flip `"shadow"` off to enforce it.

```json
{"path": "/reports", "methods": ["GET"], "require": {"groups": ["analyst"]}, "shadow": true}
```

Would-blocks from shadow rules are emitted as `type=shadow` events (logs + audit log + SIEM) and counted in
`fortress_shadow_rule_total{rule}`. Summarise them with **`python -m tools.shadow_report <logfile> --total N`**
(see `docs/SHADOW.md`). `selfcheck` reports `policy_shadow_rules` (how many rules are in shadow).

## Enable it

```bash
export POLICY_FILE=/etc/fortress/policy.json       # setting it turns the engine on
export POLICY_DEFAULT=allow                         # or 'deny' for deny-by-default
# where group/role claims live in your IdP's id_token (defaults shown):
export POLICY_GROUPS_CLAIM=groups
export POLICY_ROLES_CLAIM=roles
```

Group/role values come from the OIDC `id_token`. Point `POLICY_GROUPS_CLAIM` / `POLICY_ROLES_CLAIM` at whatever
claim your IdP emits (e.g. Entra app roles in `roles`, Keycloak client roles, a `groups` claim). An example file
is in `examples/policy.example.json`.

## Security properties (tested in `tests/test_policy.py`)

- The identity cookie is **signed and bound to the session** (`sid`): lifting it to another session fails, and a
  forged or tampered cookie is rejected — so a user cannot self-assign groups/roles.
- An **anonymous** visitor can never satisfy a group/role/email/domain requirement.
- **Longest-prefix precedence** means a broad `authenticated`-only rule can't accidentally open a nested
  admin-only path.
- Expired identity cookies are rejected.

## Interactions to know (honest)

- **Policy needs an identity source.** Attribute rules (`groups`/`roles`/`emails`/`domains`, and `authenticated`)
  are satisfied only for a request carrying a valid **OIDC identity cookie**. With no identity source configured
  (OIDC off), any path that has a rule requiring an attribute is **denied for everyone** — a PoW-only session is
  anonymous to the policy engine. Use `{}` (allow) rules, or enable OIDC, accordingly.
- **Policy is enforced on WebSocket upgrades too**, not only HTTP — the WS handler runs the same gate decision
  (regression-tested in `tests/test_policy_ws.py`).
- **Groups and roles match exactly** (case-sensitive): they are opaque IdP identifiers, so `Admins` does not
  satisfy a rule that requires `admins`. Emails and domains stay case-insensitive. (Until v32 groups and roles were
  lower-cased on both sides, which let a user who could create or join a group differing only by case satisfy the
  rule.) If your policy spells a group differently from your IdP, requests now fail closed: fix the spelling.
- **Open paths (`GATEWAY_OPEN_PATHS`) still pass through the policy.** They skip the session check, not
  authorization, so a catch-all rule like `{"path": "/", "require": {"authenticated": true}}` refuses anonymous
  webhooks. Allow each one explicitly, e.g. `{"path": "/webhooks/stripe", "require": {}}`. `selfcheck` and the
  startup log name any open path the policy refuses (`config_warnings`).
- **API-key clients are governed by `API_KEY_PATHS`, not the policy engine.** A valid API key authenticates a
  machine client by its own path allowlist and bypasses the identity-based policy check. Scope keys with
  `API_KEY_PATHS` so a key can only reach the paths it should; do **not** rely on a policy rule to constrain an
  API key, and avoid issuing broadly-scoped keys for a deployment that also uses policy on sensitive paths.

## Limits (honest)

- Authorization is **attribute-based** (groups/roles/email/domain), not a full policy language yet. Richer
  conditions (time-of-day, request attributes, ABAC, external PDP/OPA) are a later step.
- Identity today comes only from OIDC/SSO. API-key or mTLS-derived identity for policy is future work.
- `selfcheck` reports `policy: on|off` so the self-repair system is aware of the subsystem.

## Testing & diffing a policy before rollout (`tools/policy_check.py`)

Signed, epoch-fenced bundles stop a *tampered* policy; this stops a *wrong* one. Evaluate a candidate policy
file offline — against request fixtures or anonymised access logs — before you ship it.

```
# assert fixtures behave as expected (CI-friendly; non-zero exit on any mismatch)
python -m tools.policy_check test policy.json fixtures.json

# show exactly which routes/identities flip allow<->deny between the current and candidate policy
python -m tools.policy_check diff old-policy.json new-policy.json requests.json
# (exits non-zero if anything flips; re-run with --accept-flips once a reviewer has signed off)
```

A **fixture/request** is `{"path", "method"?, "identity"?, "expect"?}` where `identity` is `null` (anonymous) or
`{"sub","email","groups","roles"}` — the shape `policy.identity_of` returns — and `expect` is `"allow"`/`"deny"`.
`diff` prints `LOSES access` / `GAINS access` per flipped decision, so a reviewer sees the blast radius of a
change at a glance. The shipped `examples/policy.example.json` + `examples/policy.fixtures.json` are checked in CI
(the `static` job), so the documented behaviour can't silently drift.

**Honest scope.** This replays the *authorization* decision (`policy.decide`) exactly as the gateway computes it;
it does not model rate limits, MFA step-up, CAE revocation or the bot-defense gates — those are separate layers.
Feed it real (anonymised) access logs converted to the request shape for the most realistic blast-radius preview.
