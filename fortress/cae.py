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
from .helpers import _h, canon, path_under
from . import stores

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
    # MAC the subject so the store key never reveals who was revoked; tenant-aware via _h.
    return "cae:rev:" + _h("cae-revoke", subject or "")


async def revoke(subject, ttl=None):
    """Mark `subject` (an OIDC sub or email) revoked for `ttl` seconds (default a full session lifetime). All of
    that subject's sessions, on every instance, are refused until the key expires. Returns the ttl used."""
    ttl = int(ttl or SESSION_TTL)
    await stores.store.set(_key(subject), ttl)
    log.info("cae: revoked subject (ttl=%ds)", ttl)
    return ttl


async def is_revoked(subject):
    """True if this subject has an active revocation. Fail-OPEN on a store outage (the normal session/MFA gates
    still apply); a store-down 503 is handled upstream by the gate's own fail-closed path."""
    if not subject:
        return False
    try:
        return await stores.store.exists(_key(subject))
    except stores.StoreDown:
        return False
