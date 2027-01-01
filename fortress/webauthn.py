"""Fortress: WebAuthn / passkey second factor (gateway/edge mode). Part of the fortress package; see
fortress_app.py for the documentation.

An OPTIONAL, phishing-resistant step-up ENFORCED AT THE GATE, parallel to TOTP and issuing the SAME
session-bound MFA cookie -- so WebAuthn and TOTP are interchangeable strong factors. OFF unless WEBAUTHN_RP_ID is
set. Like TOTP, it is operator-provisioned with NO user database: WEBAUTHN_CREDENTIALS is an allowlist of
registered authenticators; a credential minted at SEC/webauthn/register is inert until the operator adds it
there. The cryptographic heavy lifting -- attestation/assertion parsing, COSE keys, signature verification,
rpIdHash/origin/flags/sign-count checks -- is delegated to the vetted `py_webauthn` library and NEVER hand-rolled
(that is where WebAuthn CVEs come from).

Challenges are single-use and session-bound without needing value storage: each issued challenge is recorded as
a presence key `wa:ch:<sid>:<challenge>` with a 5-minute TTL; verify checks-and-deletes it, so a challenge works
once, only for the session it was issued to, and only within its window. The echoed challenge is read from the
assertion's clientDataJSON purely to look up that key -- py_webauthn still verifies the assertion signature
covers that exact clientDataJSON, so a tampered challenge breaks the signature.
"""
from __future__ import annotations

import json
import secrets

from .config import (WEBAUTHN, WEBAUTHN_CREDENTIALS, WEBAUTHN_ORIGIN, WEBAUTHN_PATHS, WEBAUTHN_RP_ID,
                     WEBAUTHN_RP_NAME, log)
from .helpers import canon, canon_views
from .observability import METRICS
from .stores import store

_PATHS = frozenset(canon(p) for p in WEBAUTHN_PATHS)
_PROTECT_ALL = "/" in _PATHS
_CHALLENGE_TTL = 300
_SIGN_COUNT_TTL = 400 * 86400          # credentials are long-lived; keep their sign-count well beyond a session

# Allowlist: credential_id (bytes) -> COSE public key (bytes). Parsed once from WEBAUTHN_CREDENTIALS.
_CREDS = {}


def _b64(b):
    from webauthn.helpers import bytes_to_base64url
    return bytes_to_base64url(b)


def _unb64(s):
    from webauthn.helpers import base64url_to_bytes
    return base64url_to_bytes(s)


if WEBAUTHN:
    for _i, _entry in enumerate(WEBAUTHN_CREDENTIALS):
        try:
            _cid_s, _pk_s = _entry.split(":", 1)
            _CREDS[_unb64(_cid_s)] = _unb64(_pk_s)
        except Exception:   # noqa: BLE001 - a malformed entry is dropped, not fatal (config did the shape check)
            log.error("WEBAUTHN_CREDENTIALS entry #%d is malformed and was ignored.", _i + 1)


def enabled():
    """True only when WebAuthn is configured AND at least one credential is allowlisted -- so an operator who has
    turned it on but not yet enrolled a key is not locked out (registration endpoints still work)."""
    return WEBAUTHN and bool(_CREDS)


def configured():
    """True when WebAuthn is switched on (registration may proceed even before any credential is allowlisted)."""
    return WEBAUTHN


def required(path):
    """Does this path need the WebAuthn step-up? Canonical match, or any path under a protected prefix; '/'
    protects everything. Mirrors totp.required."""
    if not _PATHS:
        return False
    if _PROTECT_ALL:
        return True
    return any(c == p or c.startswith(p.rstrip("/") + "/") for c in canon_views(path) for p in _PATHS)


def _echoed_challenge(cred):
    """The base64url challenge the authenticator echoed, read from clientDataJSON (for the single-use lookup)."""
    cdj = json.loads(_unb64(cred["response"]["clientDataJSON"]))
    return cdj["challenge"]


async def options(sid):
    """Authentication (assertion) options for the browser's navigator.credentials.get(). Returns a JSON string."""
    from webauthn import generate_authentication_options, options_to_json
    from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement
    ch = secrets.token_bytes(32)
    await store.set("wa:ch:%s:%s" % (sid, _b64(ch)), _CHALLENGE_TTL)
    opts = generate_authentication_options(
        rp_id=WEBAUTHN_RP_ID, challenge=ch,
        allow_credentials=[PublicKeyCredentialDescriptor(id=cid) for cid in _CREDS],
        user_verification=UserVerificationRequirement.PREFERRED)
    return options_to_json(opts)


async def verify(sid, credential_json):
    """True when `credential_json` (the browser's assertion) is a valid WebAuthn assertion from an allowlisted
    credential, for a live single-use challenge issued to THIS session. Burns the challenge, enforces sign-count
    monotonicity, and delegates signature verification to py_webauthn. Raises StoreDown if the replay guard can't
    be consulted (the caller must then refuse)."""
    from webauthn import verify_authentication_response
    try:
        cred = json.loads(credential_json) if isinstance(credential_json, str) else credential_json
        challenge_b64 = _echoed_challenge(cred)
        cid = _unb64(cred["rawId"])
    except Exception:
        METRICS.inc("fortress_webauthn_total", result="bad")
        return False
    key = "wa:ch:%s:%s" % (sid, challenge_b64)
    if not await store.take(key):                   # atomic single-use consume: the first of N concurrent
        METRICS.inc("fortress_webauthn_total", result="replayed")   # requests wins, replays lose -- exists()+
        return False                                # delete() let two assertions both pass the check first
    pub = _CREDS.get(cid)
    if pub is None:                                 # not an allowlisted authenticator
        METRICS.inc("fortress_webauthn_total", result="unknown-cred")
        return False
    sc = await store.incr("wa:sc:%s" % cred["rawId"], _SIGN_COUNT_TTL, 0)   # current sign count (0 = none yet)
    try:
        res = verify_authentication_response(
            credential=credential_json if isinstance(credential_json, str) else json.dumps(cred),
            expected_challenge=_unb64(challenge_b64), expected_rp_id=WEBAUTHN_RP_ID,
            expected_origin=WEBAUTHN_ORIGIN, credential_public_key=pub, credential_current_sign_count=sc)
    except Exception as e:   # noqa: BLE001 - any verification failure is a refusal, logged by type only
        log.info("webauthn assertion rejected: %s", type(e).__name__)
        METRICS.inc("fortress_webauthn_total", result="fail")
        return False
    if res.new_sign_count and res.new_sign_count > sc:     # advance stored count (authenticators that count)
        await store.incr("wa:sc:%s" % cred["rawId"], _SIGN_COUNT_TTL, res.new_sign_count - sc)
    METRICS.inc("fortress_webauthn_total", result="ok")
    return True


async def register_options(sid, label=""):
    """Registration (attestation) options for navigator.credentials.create(). Returns a JSON string."""
    from webauthn import generate_registration_options, options_to_json
    from webauthn.helpers.structs import AuthenticatorSelectionCriteria, UserVerificationRequirement
    ch = secrets.token_bytes(32)
    await store.set("wa:rch:%s:%s" % (sid, _b64(ch)), _CHALLENGE_TTL)
    opts = generate_registration_options(
        rp_id=WEBAUTHN_RP_ID, rp_name=WEBAUTHN_RP_NAME,
        user_name=(label or "fortress-operator")[:64], user_id=secrets.token_bytes(16), challenge=ch,
        authenticator_selection=AuthenticatorSelectionCriteria(user_verification=UserVerificationRequirement.PREFERRED))
    return options_to_json(opts)


async def register_verify(sid, credential_json):
    """Verify a registration attestation and return the config string '<credential_id>:<public_key>' to paste
    into WEBAUTHN_CREDENTIALS -- or None on failure. The returned credential is INERT until the operator adds it
    to the allowlist, so this endpoint grants no access by itself."""
    from webauthn import verify_registration_response
    try:
        cred = json.loads(credential_json) if isinstance(credential_json, str) else credential_json
        challenge_b64 = _echoed_challenge(cred)
    except Exception:
        return None
    key = "wa:rch:%s:%s" % (sid, challenge_b64)
    if not await store.take(key):                   # atomic single-use consume (see verify())
        return None
    try:
        res = verify_registration_response(
            credential=credential_json if isinstance(credential_json, str) else json.dumps(cred),
            expected_challenge=_unb64(challenge_b64), expected_rp_id=WEBAUTHN_RP_ID,
            expected_origin=WEBAUTHN_ORIGIN)
    except Exception as e:   # noqa: BLE001
        log.info("webauthn registration rejected: %s", type(e).__name__)
        return None
    return "%s:%s" % (_b64(res.credential_id), _b64(res.credential_public_key))
