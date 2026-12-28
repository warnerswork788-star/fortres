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

from .config import OIDC, SESSION_TTL
from .helpers import _h
from . import stores

log = logging.getLogger("fortress.cae")


def enabled():
    return bool(OIDC)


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
