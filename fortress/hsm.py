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

from .config import PKCS11_KEY_LABEL, PKCS11_MODULE, PKCS11_PIN, PKCS11_TOKEN_LABEL, log

try:                                    # optional dependency -- kept out of the core install
    import pkcs11 as _pkcs11
    from pkcs11 import Mechanism as _Mech
except ImportError:                     # pragma: no cover - exercised by the import-guard, not in CI
    _pkcs11 = None
    _Mech = None

_lock = threading.Lock()
_token = None                           # cached pkcs11 Token (opening the library is expensive)
_loaded = False


def configured() -> bool:
    """True when a PKCS#11 provider and token label are configured and the binding is importable."""
    return bool(_pkcs11 and PKCS11_MODULE and PKCS11_TOKEN_LABEL)


def _get_token():
    global _token, _loaded
    if _token is not None or _loaded:
        return _token
    _loaded = True
    try:
        _token = _pkcs11.lib(PKCS11_MODULE).get_token(token_label=PKCS11_TOKEN_LABEL)
    except Exception as e:              # noqa: BLE001 - any provider/token error -> signer unavailable
        log.warning("hsm: PKCS#11 token %r unavailable via %s (%s)", PKCS11_TOKEN_LABEL, PKCS11_MODULE, e)
        _token = None
    return _token


def available() -> bool:
    """True when the token can actually be opened and holds the signing key (a real readiness probe)."""
    if not configured():
        return False
    try:
        with _lock:
            tok = _get_token()
            if tok is None:
                return False
            with tok.open(user_pin=PKCS11_PIN or None) as s:
                s.get_key(label=PKCS11_KEY_LABEL)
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
        with tok.open(user_pin=PKCS11_PIN or None) as s:
            key = s.get_key(label=PKCS11_KEY_LABEL)
            return bytes(key.sign(data, mechanism=_Mech.SHA256_HMAC))


def verify(data: bytes, sig: bytes) -> bool:
    """Constant-time check that `sig` is the token's HMAC-SHA256 over `data`."""
    try:
        return hmac.compare_digest(sign(data), sig)
    except Exception:                   # noqa: BLE001 - unusable signer -> not verified
        return False


def status() -> str:
    """selfcheck signal: 'pkcs11' when the token is reachable and holds the key, else 'off'."""
    return "pkcs11" if available() else "off"
