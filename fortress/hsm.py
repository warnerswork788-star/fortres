"""Optional PKCS#11 / HSM-backed signer.

Fortress signs its sessions, CSRF tokens, config bundles and audit chain with HMAC-SHA256 keys held in the
process keyring. For deployments that require signing *keys* never to exist in application memory, this module
signs with an HMAC-SHA256 key that lives inside a PKCS#11 token -- SoftHSM for testing, a hardware HSM or a
Cloud-KMS PKCS#11 bridge in production. The token performs the MAC; Fortress only ever sees the request and the
resulting signature, never the key.

This is OFF by default and OPTIONAL (the `python-pkcs11` dependency is not in the core install). It is NOT used
on the per-request hot path -- a token round-trip per request would be orders of magnitude too slow. It is for
low-frequency, high-value signing: release/config/audit artifacts. See docs/HSM.md.

Config (all from fortress.config): PKCS11_MODULE (provider .so), PKCS11_TOKEN_LABEL, PKCS11_KEY_LABEL,
PKCS11_PIN (secret, sourced like the other secrets).
"""
from __future__ import annotations

import hmac
import threading
import time

from .config import PKCS11_KEY_LABEL, PKCS11_MODULE, PKCS11_PIN, PKCS11_TOKEN_LABEL, log

try:                                    # optional dependency -- kept out of the core install
    import pkcs11 as _pkcs11
    from pkcs11 import Mechanism as _Mech
except ImportError:                     # pragma: no cover - exercised by the import-guard, not in CI
    _pkcs11 = None
    _Mech = None

_lock = threading.Lock()
_token = None                           # cached pkcs11 Token (opening the library is expensive)
_retry_at = 0.0                         # monotonic time before which a failed open is not retried
RETRY_SECONDS = 30.0                    # self-heal cooldown: a dead HSM is re-tried, but never hammered


def wanted() -> bool:
    """True when the operator configured an HSM signer (whether or not it is usable right now)."""
    return bool(PKCS11_MODULE and PKCS11_TOKEN_LABEL)


def configured() -> bool:
    """True when a PKCS#11 provider and token label are configured and the binding is importable."""
    return bool(_pkcs11 and wanted())


def _get_token():
    """The cached token, (re)opening it when needed. Self-healing: a failed open is retried after RETRY_SECONDS
    instead of disabling the signer until restart (v31 cached the failure forever)."""
    global _token, _retry_at
    if _token is not None:
        return _token
    now = time.monotonic()
    if now < _retry_at:
        return None
    try:
        _token = _pkcs11.lib(PKCS11_MODULE).get_token(token_label=PKCS11_TOKEN_LABEL)
    except Exception as e:              # noqa: BLE001 - any provider/token error -> signer unavailable for now
        log.warning("hsm: PKCS#11 token %r unavailable via %s (%s); retrying in %ds",
                    PKCS11_TOKEN_LABEL, PKCS11_MODULE, e, RETRY_SECONDS)
        _token, _retry_at = None, now + RETRY_SECONDS
    return _token


def _invalidate():
    """Drop the cached token after a token/session error (device re-plugged, token re-initialised, session
    invalidated) so the next call reopens it instead of failing on a stale handle forever."""
    global _token
    _token = None


def available() -> bool:
    """True when the token can actually be opened and holds the signing key (a real readiness probe)."""
    if not configured():
        return False
    try:
        with _lock:
            tok = _get_token()
            if tok is None:
                return False
            try:
                with tok.open(user_pin=PKCS11_PIN or None) as s:
                    s.get_key(label=PKCS11_KEY_LABEL)
            except Exception:           # noqa: BLE001 - stale handle / missing key: reopen next time
                _invalidate()
                return False
        return True
    except Exception:                   # noqa: BLE001
        return False


def sign(data: bytes) -> bytes:
    """HMAC-SHA256 of `data` computed inside the PKCS#11 token. Raises if the signer is not usable -- callers
    choose the HSM path explicitly, so a silent fall back to an in-memory key would defeat the point."""
    if not configured():
        raise RuntimeError("HSM signer not configured (set PKCS11_MODULE and PKCS11_TOKEN_LABEL)")
    with _lock:
        tok = _get_token()
        if tok is None:
            raise RuntimeError("HSM signer unavailable: PKCS#11 token could not be opened")
        try:
            with tok.open(user_pin=PKCS11_PIN or None) as s:
                key = s.get_key(label=PKCS11_KEY_LABEL)
                return bytes(key.sign(data, mechanism=_Mech.SHA256_HMAC))
        except Exception as e:          # noqa: BLE001 - self-heal: next call reopens the token
            _invalidate()
            raise RuntimeError("HSM signer error: %s" % e) from e


def verify(data: bytes, sig: bytes) -> bool:
    """Constant-time check that `sig` is the token's HMAC-SHA256 over `data`."""
    try:
        return hmac.compare_digest(sign(data), sig)
    except Exception:                   # noqa: BLE001 - unusable signer -> not verified
        return False


def status() -> str:
    """selfcheck signal: 'off' (not configured), 'pkcs11' (token reachable, key present), or 'degraded'
    (configured, but the binding is missing or the token/key is unreachable -- it self-heals on retry)."""
    if not wanted():
        return "off"
    return "pkcs11" if available() else "degraded"
