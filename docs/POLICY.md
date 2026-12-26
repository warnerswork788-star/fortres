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
  `"/admin"` matches `/admin` and `/admin/anything`.
- **`require` semantics:** within a dimension the identity needs **any one** value (member of `admins` *or* …);
  across dimensions it needs **all** present dimensions (a group **and** a domain). Dimensions: `groups`,
  `roles`, `emails`, `domains`. `"authenticated": true` just requires a logged-in identity; `{}` allows anyone.
- **Unlisted paths:** allowed by default. Set `POLICY_DEFAULT=deny` to require an explicit allow (deny-by-default).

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

## Limits (honest)

- Authorization is **attribute-based** (groups/roles/email/domain), not a full policy language yet. Richer
  conditions (time-of-day, request attributes, ABAC, external PDP/OPA) are a later step.
- Identity today comes only from OIDC/SSO. API-key or mTLS-derived identity for policy is future work.
- `selfcheck` reports `policy: on|off` so the self-repair system is aware of the subsystem.
