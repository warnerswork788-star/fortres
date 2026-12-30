"""Continuous Access Evaluation (CAE) / revocation fan-out.

A valid session normally lives until its cookie expires. CAE lets Fortress evict a user's sessions *immediately*
when the identity provider says so -- on disable, group change, impossible-travel, etc. -- instead of waiting out
the TTL. An IdP / Shared-Signals (SSF) receiver / SCIM webhook posts a revocation for a subject to the admin API;
Fortress records it as a presence key in the SHARED store, so every instance in the fleet enforces it within
seconds (fan-out), and every request carrying that subject's identity is refused until it re-authenticates.

Store-friendly by design: the only state is a short-lived presence key keyed by a MAC of the subject (so the
subject itself never appears in the store). Needs OIDC (identity cookies carry the subject). OFF when OIDC is off.
"""
import logging
import time

from .config import CAE_FRESH_SECONDS, CAE_STEPUP_PATHS, OIDC, SESSION_TTL
from .helpers import _h, _h_all, canon, path_under
from . import stores, tenancy

log = logging.getLogger("fortress.cae")


def enabled():
    return bool(OIDC)


# --- Deterministic staleness: step-up re-verification on sensitive routes --------------------------------------
# Async revocation (revoke/is_revoked) is checked on EVERY request, so a full disable propagates within the
# store's write-to-read visibility (sub-second on Redis) + at most one in-flight request -- not the cookie TTL.
# But a *claims* change (groups/roles) that the IdP does NOT revoke is only as fresh as the identity cookie. For
# high-sensitivity routes, step-up bounds that to CAE_FRESH_SECONDS: an identity older than the budget must make
# a fresh trip to the IdP (which re-reflects the current claims / any revocation) before the route is served.

def needs_stepup(path):
    """True if `path` is a configured step-up (fresh-re-verification) route."""
    if not CAE_STEPUP_PATHS:
        return False
    c = canon(path)                     # canonical, so //admin or /./admin can't skip step-up
    return any(path_under(path, s if s.endswith("*") else s + "*", c) for s in CAE_STEPUP_PATHS if s)


def fresh(identity, now=None):
    """True if the identity was (re)issued within CAE_FRESH_SECONDS. A missing/zero iat is treated as NOT fresh,
    so step-up fails safe (forces a re-auth) rather than trusting an un-timestamped cookie."""
    iat = int((identity or {}).get("iat", 0) or 0)
    if iat <= 0:
        return False
    return (int(now if now is not None else time.time()) - iat) <= CAE_FRESH_SECONDS


def staleness_budget():
    """The step-up freshness budget in seconds (0 / no paths = step-up off)."""
    return CAE_FRESH_SECONDS if CAE_STEPUP_PATHS else 0


def _key(subject):
    # MAC the subject so the store key never reveals who was revoked. Written under the primary key ...
    return "cae:rev:" + _h("cae-revoke", subject or "")


def _lookup_keys(subject):
    # ... and looked up under every key on the keyring: v31 looked up the primary only, so rotating SERVER_SECRET
    # silently un-revoked everyone -- while the revoked user's old session still verified under the retired key.
    return ["cae:rev:" + m for m in _h_all("cae-revoke", subject or "")]


def _forms(subject):
    """The keys one identifier is revoked/checked under. Emails are matched case-insensitively (identity_from_claims
    lower-cases the email claim; an IdP's SCIM userName may not be)."""
    s = (subject or "").strip() if isinstance(subject, str) else ""
    if not s:
        return ()
    return tuple(sorted({s, s.lower()})) if "@" in s else (s,)


async def revoke(subject, ttl=None):
    """Mark `subject` (an OIDC sub or email) revoked for `ttl` seconds (default a full session lifetime). All of
    that subject's sessions, on every instance AND every tenant, are refused until the key expires. Returns the ttl
    used. Written in the global namespace: revocations come from operator-level sources (admin API, SCIM, IdP)."""
    ttl = int(ttl or SESSION_TTL)
    with tenancy.unbound():
        for f in _forms(subject):
            await stores.store.set(_key(f), ttl)
    log.info("cae: revoked subject (ttl=%ds)", ttl)
    return ttl


async def is_revoked(*subjects):
    """True if ANY of `subjects` -- the session's OIDC sub AND email -- has an active revocation. v31 checked only
    the sub, so a revocation by email (the SCIM userName default at Okta/Entra, and what the admin API documents)
    never matched a user whose sub is opaque. Fail-OPEN on a store outage (the normal session/MFA gates still
    apply); a store-down 503 is handled upstream by the gate's own fail-closed path."""
    try:
        with tenancy.unbound():
            for subject in subjects:
                for f in _forms(subject):
                    for k in _lookup_keys(f):
                        if await stores.store.exists(k):
                            return True
    except stores.StoreDown:
        return False
    return False
