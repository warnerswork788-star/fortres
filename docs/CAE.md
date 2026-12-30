# CAE: staleness window & step-up re-verification

Continuous Access Evaluation evicts a user's sessions when the IdP says so, instead of waiting out the cookie TTL.
This documents the **exact staleness window** and the **step-up** control for high-sensitivity routes.

## The staleness window, precisely
Two distinct cases:

1. **Full revocation** (disable / impossible-travel / explicit CAE/SSF or SCIM event → `cae.revoke(subject)`):
   Fortress checks the session's `sub` **and** email against the revocation list **on every request**, in the
   shared store's one global namespace (so a revocation from the admin API or SCIM reaches every tenant, and it
   survives a `SERVER_SECRET` rotation: lookups try every key on the keyring). So enforcement lag =
   **store write-to-read visibility** (sub-second on Redis; immediate on a single SQLite host) **+ at most one
   in-flight request** — **not** the cookie TTL, and fleet-wide (every instance reads the same key).

2. **Claims change without revocation** (e.g. the IdP drops a group but issues no revocation): the identity
   cookie caches `groups`/`roles`, so without step-up this is only as fresh as the cookie (`ID_COOKIE_TTL`).
   **Step-up bounds this** — see below.

So the deterministic budget is: `revocation ≤ store-visibility + 1 request`; `claims-change ≤ CAE_FRESH_SECONDS`
on step-up routes, else `≤ ID_COOKIE_TTL` elsewhere.

## Step-up (fresh re-verification) on sensitive routes
Set `CAE_STEPUP_PATHS` (comma list of path prefixes, compared in canonical form so `//admin` or `/./admin` can't skip step-up) and `CAE_FRESH_SECONDS` (default 300). The identity cookie
carries an issued-at (`iat`); on a step-up route, an identity older than the budget is refused: a navigation is
**redirected to the IdP** (`authorize_url`) to re-verify (which re-reflects current claims and any revocation),
and an API call gets `401 Re-verification required`. A missing/zero `iat` fails safe (forces re-auth).

`selfcheck` reports `cae_stepup` (`off` or e.g. `300s`); metric `fortress_cae_stepup_total`. Use it on admin,
export, billing, and write-heavy routes so a privileged action always rests on a recent trip to the IdP — a
short-lived binding rather than sole reliance on async revocation.
