"""Fortress: time-based one-time-password second factor (gateway/edge mode). Part of the fortress package.

An optional step-up second factor ENFORCED AT THE GATE, in front of an app that may have no MFA of its own.
When TOTP_SECRETS is set, a request to a TOTP_PATHS path needs -- on top of a valid browser session -- a valid
6-digit TOTP code (RFC 6238), after which Fortress issues a short-lived, session-bound MFA cookie so the code is
entered once per step-up, not per request. The secrets are provisioned by the operator (one per authorised
person, as a `otpauth://` URI loaded into any authenticator app); Fortress stores no user database.

This is pure RFC 6238: HMAC-SHA1 over the counter (time // step), the dynamic-truncation offset, modulo 10**d.
No network. Codes are compared in constant time, a +/-1 step window absorbs clock skew, and each accepted
(secret, timestep) is burned in the store so a code cannot be replayed inside its validity window.

WebAuthn / passkeys are a stronger, phishing-resistant second factor and are now also available (see
fortress/webauthn.py, enabled by WEBAUTHN_RP_ID); both issue the same session-bound MFA cookie, so they are
interchangeable. TOTP remains the zero-dependency, universally portable baseline. See fortress_app.py SECURITY NOTES.
"""
from __future__ import annotations
import base64
import binascii
import hashlib
import hmac
import struct
import time

from .config import TOTP_DIGITS, TOTP_PATHS, TOTP_SECRETS, TOTP_STEP, log
from .helpers import canon, canon_views
from .observability import METRICS
from .stores import store

# Canonical forms of the protected paths. "/" protects everything behind the gate.
_PATHS = frozenset(canon(p) for p in TOTP_PATHS)
_PROTECT_ALL = "/" in _PATHS


def required(path):
    """Does this path need the second factor? Matches the canonical path, or any path under a protected prefix,
    so /admin also covers /admin/users. '/' protects everything."""
    if not _PATHS:
        return False
    if _PROTECT_ALL:
        return True
    return any(c == p or c.startswith(p.rstrip("/") + "/") for c in canon_views(path) for p in _PATHS)

# Decode the configured base32 secrets once. An unparseable secret is dropped with a warning rather than taking
# the gate down; config.py has already refused an empty/short set when TOTP is required.
_KEYS = []
for _i, _s in enumerate(TOTP_SECRETS):
    try:
        _KEYS.append(base64.b32decode(_s.strip().upper() + "=" * (-len(_s.strip()) % 8)))
    except (binascii.Error, ValueError):
        log.error("TOTP secret #%d is not valid base32 and was ignored.", _i + 1)


def enabled():
    return bool(_KEYS)


def _code(key, counter):
    # HMAC-SHA1 is mandated by RFC 6238 (TOTP) and RFC 4226 (HOTP); every authenticator app computes it this
    # way. SHA-1 here is a MAC primitive over a server-held secret, not a collision-sensitive digest.
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    num = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(num % (10 ** TOTP_DIGITS)).zfill(TOTP_DIGITS)


def _match(code, now):
    """(key index, timestep) of the first secret whose code matches within the +/-1 window, else None. Every
    candidate is compared in constant time; the match is not short-circuited on the comparison itself."""
    try:
        code = code.strip()
    except AttributeError:
        return None
    if not code.isascii() or not code.isdigit() or len(code) != TOTP_DIGITS:
        return None
    step = int(now // TOTP_STEP)
    found = None
    for idx, key in enumerate(_KEYS):
        for ts in (step - 1, step, step + 1):
            if hmac.compare_digest(code, _code(key, ts)) and found is None:
                found = (idx, ts)
    return found


async def verify(code, now=None):
    """True when `code` is a valid TOTP for one of the configured secrets AND has not already been spent in its
    window. Burns the (secret, timestep) in the store so the same code cannot be replayed. Raises StoreDown if
    the replay guard cannot be consulted -- the caller must then refuse rather than accept a code blindly."""
    now = time.time() if now is None else now
    m = _match(code, now)
    if m is None:
        METRICS.inc("fortress_totp_total", result="bad")
        return False
    idx, ts = m
    fresh = await store.add("totp:%d:%d" % (idx, ts), 2 * TOTP_STEP + 1)
    if not fresh:
        METRICS.inc("fortress_totp_total", result="replayed")
        return False
    METRICS.inc("fortress_totp_total", result="ok")
    return True
