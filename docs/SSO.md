# OIDC / SSO forward-auth (gateway mode)

Put Fortress in front of an app and have it delegate **the first factor to your identity provider** (Microsoft
Entra ID, Okta, Google Workspace, Auth0, Keycloak — any OpenID Connect provider). Visitors sign in with your
company SSO; Fortress validates the result and mints its usual hardened session. This is how one gateway can
guard a whole fleet of internal apps with real identity instead of a per-app login.

This is **opt-in** and **off by default**. It requires **gateway mode** (`UPSTREAM_URL`). It uses the vetted
[`authlib`](https://authlib.org/) library for all token/JWKS crypto — Fortress never hand-rolls JWT validation.

## How it works (authorization-code flow, confidential client)

1. An unauthenticated visitor requests an `OIDC_PATHS` path. Fortress **302-redirects** them to your IdP with a
   signed, single-use `state` and a `nonce`.
2. The IdP authenticates the user and redirects back to `…/.fortress/oidc/callback?code=…&state=…`.
3. Fortress verifies `state` (HMAC + expiry + **single-use**, so a code/state replay is refused), exchanges the
   `code` for tokens at the IdP, and validates the `id_token`: **signature against the IdP's JWKS**, plus
   `iss` / `aud` / `exp` / `nonce`. An optional allowlist (email / domain / sub) is enforced.
4. On success Fortress sets its session cookie and sends the visitor back to where they were going.

`state` is signed with the same keyed-MAC used for the proof-of-work challenge, so there is **no server-side
session store for the login round-trip**; single-use is enforced with a presence key (fail-closed if the store
is down). Defenses verified in `tests/test_oidc.py`: state tampering, code/state replay, nonce mismatch, wrong
audience, expired token, allowlist bypass, and open-redirect `return_to`.

## Enable it

```bash
pip install -r requirements-oidc.txt        # optional dep (authlib); stays out of the core lock

export UPSTREAM_URL=http://127.0.0.1:8080    # your app (gateway mode)
export OIDC_ISSUER=https://login.microsoftonline.com/<tenant>/v2.0    # your IdP's issuer
export OIDC_CLIENT_ID=<client-id>
export OIDC_CLIENT_SECRET=<client-secret>    # confidential client
export OIDC_REDIRECT_URL=https://app.example.com/.fortress/oidc/callback   # register this at the IdP
export OIDC_PATHS=/                           # which paths require SSO (comma-separated; "/" = everything)
# optional authorization allowlist (if none set, any user your IdP authenticates is allowed in):
export OIDC_ALLOWED_DOMAINS=example.com
# export OIDC_ALLOWED_EMAILS=alice@example.com,bob@example.com
# export OIDC_ALLOWED_SUBS=<idp-subject-id>
```

Register `OIDC_REDIRECT_URL` as an allowed redirect URI in your IdP application. The issuer must be `https://`
(only `http://localhost` is accepted, for local testing). Logout: `GET …/.fortress/oidc/logout` clears the
session and bounces to `OIDC_POST_LOGOUT_URL` (or `/`).

| Variable | Default | Meaning |
|---|---|---|
| `OIDC_ISSUER` | — | Provider issuer URL. **Setting it turns OIDC on.** |
| `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | — | Confidential-client credentials (required). |
| `OIDC_REDIRECT_URL` | — | Full https URL of the callback, registered at the IdP (required). |
| `OIDC_SCOPES` | `openid email profile` | Requested scopes. |
| `OIDC_PATHS` | `/` | Comma-separated path prefixes that require SSO, compared in canonical form (so `//app` or `/APP` can't skip SSO). |
| `OIDC_ALLOWED_EMAILS` / `_DOMAINS` / `_SUBS` | — | Optional authorization allowlist. None set ⇒ trust the IdP's user base. |
| `OIDC_STATE_TTL` | `600` | Seconds a login round-trip may take. |
| `OIDC_POST_LOGOUT_URL` | `/` | Where logout sends the browser. |

## Relationship to the second factor

OIDC is the **first** factor (who you are). It composes with Fortress's TOTP/WebAuthn **second** factor: enable
both and an SSO-authenticated user on a WebAuthn-protected path still has to present a passkey. The `selfcheck`
endpoint reports `sso_oidc`, `mfa_totp` and `mfa_webauthn` so the self-repair system is aware of this subsystem.

## Limitations (honest)

- **Gateway mode only.** Forward-auth OIDC (nginx/Traefik/Envoy driving the redirect) is not implemented yet.
- **PKCE** is not added on top of the confidential-client secret yet (defense-in-depth; planned).
- Group/role-based authorization beyond the email/domain/sub allowlist belongs to the planned **policy engine**
  (delivered — see `docs/POLICY.md` and `docs/ROADMAP.md`), not here.

## Continuous Access Evaluation (CAE) / revocation fan-out

A valid session normally lives until its cookie expires. CAE lets an identity provider evict a user's sessions
**immediately** — on disable, group change, impossible-travel, or any risk signal — instead of waiting out the
TTL.

**How it works.** An IdP / Shared-Signals (SSF) receiver / SCIM webhook posts the revoked subject to the admin
API (authenticated with the admin token):

```
POST <ADMIN_PATH>cae-revoke        Authorization: Bearer <ADMIN_TOKEN>
{"subject": "alice@acme.com", "ttl": 43200}     # ttl optional; defaults to a full session lifetime
```

Fortress records it as a short-lived **presence key in the shared store**, keyed by a MAC of the subject (the
subject itself never appears in the store). Every instance in the fleet reads the same store, so the revocation
**fans out within seconds**: the next request on any instance carrying that subject's identity cookie is refused
(`401`, forced re-auth), and its session id is killed locally too. The key expires after `ttl`, by which point
the original cookies have also expired.

Needs **OIDC** (so sessions carry a subject). `selfcheck` reports `cae`. Works with a shared Redis store for true
fleet-wide fan-out; with the in-memory store it is per-process (single-worker dev), like all other gate state.

**Honest scope.** Fortress exposes the *revocation mechanism* and an admin endpoint. Parsing a full SSF **SET**
(Security Event Token, a signed JWT) and SCIM event shapes is a thin **adapter** in front of this endpoint — the
adapter verifies the IdP's signature and calls `cae-revoke` — and is documented as the integration point rather
than baked into the gate, so any IdP's event format can drive it.

## DPoP: sender-constrained sessions (RFC 9449)

A cookie is a bearer token: whoever copies it is you. **DPoP** binds a session to a key the client holds
privately, so a stolen cookie is useless from another machine. Enable it per-path:

```
DPOP_PATHS=/api,/account        # path prefixes that require a DPoP proof (needs the optional authlib dep)
DPOP_LEEWAY=30                  # seconds a proof's iat may differ from now (replay window)
```

On each request to a protected path the client sends a `DPoP` header — a short-lived JWT ("proof") signed by its
private key, carrying `htm` (method), `htu` (this URL), `iat` and a unique `jti`, with its **public** key in the
JWT header. Fortress verifies: the signature (asymmetric algs only — never `none`/HS), `typ: dpop+jwt`, that
`htm`/`htu` match this exact request (a proof can't be replayed elsewhere), that `iat` is fresh, and that the
`jti` hasn't been seen (store-backed replay guard, **fail-closed** if the store is down). It then computes the
JWK thumbprint (`jkt`, RFC 7638) and **binds the session to it**: the first protected request records the `jkt`
for that session **server-side** (claimed atomically, so two racing first requests can't bind two keys) and sets a
`zt_dpop` cookie MAC'd with the session id. Every later request must present a proof from the **same** key, or
it's refused, with or without the cookie. (v31 kept the binding only in the cookie, so a thief with a stolen
session cookie could leave `zt_dpop` out and be bound to their own key. Fixed in v32.) The binding is
trust-on-first-use: whoever makes the first protected request with a session binds it. `selfcheck` reports `dpop` (`on`, `off`, or `degraded` if `DPOP_PATHS` is set but authlib is absent).

**Honest scope.** This sender-constrains the session cookie against replay from another device; it is not a full
OAuth DPoP access-token issuer, and it needs a client that actually generates a key and signs proofs (browsers
via the WebCrypto/`DPoP` fetch pattern, or an SDK). Paths without `DPOP_PATHS` are unaffected. DBSC (Device Bound
Session Credentials) and mTLS client-cert binding remain future options (`docs/ROADMAP.md`).
## SCIM 2.0 deprovisioning -> CAE revocation

Pair the IdP's **lifecycle** signal with CAE: when Okta / Entra ID deprovisions or deactivates a user, their
Fortress sessions are evicted everywhere within seconds. Point the IdP's SCIM app at:

```
<SCIM_PATH>/Users         (default /.fortress/scim/v2/Users)   Authorization: Bearer <SCIM_TOKEN>
```

Enabled only when `SCIM_TOKEN` is set **and** OIDC is on (CAE needs a subject); source-restricted by
`ADMIN_NETWORKS`. `selfcheck` reports `scim`.

**What it does.** Fortress is a gateway, not a user directory, so it stores **no** SCIM users. It consumes the
lifecycle operations only: a `PATCH active:false`, a `PUT/POST` with `active:false`, or a `DELETE /Users/{id}`
triggers `cae.revoke(subject)` (the #89 fan-out). Creates/updates of active users are acknowledged as no-ops;
`GET` lookups return not-found / empty so the IdP proceeds to provision normally. `ServiceProviderConfig` is
served so the IdP's connection test passes.

**Subject mapping (important).** With no user store, the subject revoked is, in order: the resource's `userName`,
its primary/first email, else the `{id}` in the URL. Configure the IdP's SCIM `userName` to the **same
identifier Fortress sees** for that user, their email or their OIDC `sub`, so a `DELETE /Users/<id>` revokes the
right person. Revocations match either one (emails case-insensitively). v31 matched the `sub` only, so with the
usual `userName` = email setup and an IdP that issues opaque `sub`s, SCIM deprovisioning never evicted anyone.
Fixed in v32.

**Honest scope.** This is a deprovisioning *receiver*, not full SCIM CRUD or directory sync; it exists to close
the loop from "disabled in the IdP" to "evicted at the gate." Provisioning *into* an app is the app's / IdP's job.
