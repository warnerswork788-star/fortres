# Access portal (ZTNA app launcher)

Fortress already authenticates users (OIDC/SSO, MFA, sessions) and authorizes per route. The access portal adds
the piece that makes it feel like a Zero-Trust *access* product rather than a gateway: a launcher that shows each
signed-in user **only the applications their identity is entitled to reach**, and lets them click through.

Off (`404`) unless an `APPS` catalog is configured.

## Configure the catalog

`APPS` is a JSON array of applications. Each entry has a `name` and `url`, an optional `description`, and an
optional `require` (the same requirement shape as a policy rule — `groups`, `roles`, `emails`, `domains`,
`authenticated`):

```bash
export APPS='[
  {"name": "Admin Console", "url": "https://admin.example.com", "require": {"groups": ["admins"]}},
  {"name": "Analytics",     "url": "https://analytics.example.com", "require": {"roles": ["analyst"]}},
  {"name": "Status",        "url": "https://status.example.com", "description": "Public status page"}
]'
```

An app with no `require` is shown to everyone who reaches the portal; an app with a `require` is shown only to
identities that satisfy it — decided by the **same** engine (`policy._satisfies`) that enforces per-route access,
so the launcher never offers a link the gate would then deny.

## Use it

The portal lives at `GET /.fortress/apps` (non-edge: `/security/apps`). It is a normal protected path, so the
gate requires a valid session first; the signed-in OIDC identity (from the identity cookie) decides entitlements.

- **Browser** → an HTML launcher listing the entitled apps (all text HTML-escaped; styling uses the page nonce so
  it is CSP-safe).
- **`Accept: application/json`** → the machine-readable form:

  ```json
  {
    "identity": {"sub": "u1", "email": "a@example.com", "groups": ["admins"], "roles": []},
    "apps": [
      {"name": "Admin Console", "url": "https://admin.example.com", "description": ""},
      {"name": "Status", "url": "https://status.example.com", "description": "Public status page"}
    ]
  }
  ```

  A user with no OIDC identity gets `"identity": null` and sees only apps with no requirement.

## Notes

- The portal only *reflects* entitlements; access is still enforced at each app's route by the gate/policy (and,
  with the PDP, by any service that asks). The launcher and the enforcement share one rule engine.
- Catalog entries are operator configuration, not user input, but names/descriptions are escaped regardless.
