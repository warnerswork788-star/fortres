"""OIDC / SSO forward-auth (gateway mode).

Delegates the first factor to an identity provider (Entra ID / Okta / Google / any OIDC IdP) using the
confidential-client **authorization-code flow**:

1. An unauthenticated visitor to an ``OIDC_PATHS`` path is 302-redirected to the IdP's authorization endpoint
   with a signed, single-use ``state`` and a ``nonce``.
2. The IdP authenticates the user and redirects back to ``SEC/oidc/callback`` with ``code`` + ``state``.
3. Fortress verifies ``state`` (HMAC + expiry + single-use), exchanges ``code`` for tokens at the IdP, and
   validates the ``id_token`` with the vetted **authlib** library -- signature against the IdP's JWKS, plus
   ``iss`` / ``aud`` / ``exp`` / ``nonce``. An optional allowlist (email / domain / sub) is enforced.
4. On success Fortress mints its normal session; the browser is sent back to where it was going.

``state`` is a signed token built from the same keyed-MAC primitive as the PoW challenge, so no server-side value
storage is needed; single-use is enforced with a presence key. OFF unless ``OIDC_ISSUER`` is set. Optional
dependency: ``authlib`` (``requirements-oidc.txt``). The token crypto is never hand-rolled -- authlib does it.
"""
import asyncio
import base64
import json
import logging
import secrets as _secrets
import time
import urllib.parse

import httpx

from . import stores
from .config import (OIDC, OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET, OIDC_REDIRECT_URL, OIDC_SCOPES,
                     OIDC_PATHS, OIDC_ALLOWED_EMAILS, OIDC_ALLOWED_DOMAINS, OIDC_ALLOWED_SUBS, OIDC_STATE_TTL, SEC)
from .helpers import _h, _h_valid, canon, path_under

log = logging.getLogger("fortress.oidc")
CALLBACK_PATH = SEC + "/oidc/callback"
LOGOUT_PATH = SEC + "/oidc/logout"
_meta_cache = {}          # issuer -> (expiry, metadata dict)
_jwks_cache = {}          # issuer -> (expiry, JsonWebKey set)
_lock = asyncio.Lock()


def enabled():
    return bool(OIDC)


def configured():
    return bool(OIDC)


def required(path):
    """True when this path sits behind SSO. Prefix match on OIDC_PATHS ("/" protects everything)."""
    if not OIDC:
        return False
    c = canon(path)                     # canonical, so //app or /APP can't skip SSO (helpers.path_under)
    return any(path_under(path, p, c) for p in OIDC_PATHS)


def _b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _safe_return_to(path):
    """Prevent open redirects: only a local, single-slash path is allowed; anything else becomes "/"."""
    if (not isinstance(path, str) or not path.startswith("/") or path.startswith("//") or "\\" in path
            or any(ord(c) < 0x20 or ord(c) == 0x7f for c in path)):
        # Control characters too: browsers strip tab/CR/LF from URLs, so "/\t/evil.com" would act as
        # "//evil.com". Not reachable today (the gate refuses such paths and Starlette percent-encodes the
        # Location), but this function must be safe on its own.
        return "/"
    return path[:2048]


def _mk_state(return_to, nonce):
    payload = _b64e(json.dumps({"n": nonce, "rt": _safe_return_to(return_to),
                                "exp": int(time.time()) + OIDC_STATE_TTL}).encode())
    return payload + "." + _h("oidc-state", payload)


def _rd_state(tok):
    payload, _, sig = (tok or "").partition(".")
    if not payload or not sig or not _h_valid(sig, "oidc-state", payload):
        return None
    try:
        d = json.loads(_b64d(payload))
    except Exception:
        return None
    if not isinstance(d, dict) or int(d.get("exp", 0)) < int(time.time()):
        return None
    return d


async def _discovery():
    now = time.time()
    hit = _meta_cache.get(OIDC_ISSUER)
    if hit and hit[0] > now:
        return hit[1]
    url = OIDC_ISSUER + "/.well-known/openid-configuration"
    async with httpx.AsyncClient(timeout=5) as c:
        meta = (await c.get(url)).raise_for_status().json()
    if meta.get("issuer") != OIDC_ISSUER:
        raise ValueError("issuer mismatch in discovery document")
    for k in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        if not isinstance(meta.get(k), str):
            raise ValueError("discovery document missing %s" % k)
    _meta_cache[OIDC_ISSUER] = (now + 3600, meta)
    return meta


# id_token signatures MUST be asymmetric. Pinning the algorithm set makes the classic "alg confusion" attack
# (an HS256 token forged with the IdP's PUBLIC key as the HMAC secret) and the "alg: none" attack impossible,
# regardless of what the JWT library would otherwise accept. No symmetric alg is ever considered.
_ASYM_ALGS = ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512"]
_JWT = None
_jwks_refetch_after = 0.0          # earliest a forced JWKS refetch is allowed (bounds refetch under a bad-token flood)


def _jwt():
    global _JWT
    if _JWT is None:
        from authlib.jose import JsonWebToken
        _JWT = JsonWebToken(_ASYM_ALGS)
    return _JWT


async def _jwkset(force=False):
    from authlib.jose import JsonWebKey
    now = time.time()
    hit = _jwks_cache.get(OIDC_ISSUER)
    if hit and hit[0] > now and not force:
        return hit[1]
    meta = await _discovery()
    async with httpx.AsyncClient(timeout=5) as c:
        raw = (await c.get(meta["jwks_uri"])).raise_for_status().json()
    keyset = JsonWebKey.import_key_set(raw)
    _jwks_cache[OIDC_ISSUER] = (now + 3600, keyset)
    return keyset


async def _decode_id_token(id_token):
    """Validate the id_token signature (asymmetric algs only) + iss/aud/exp. Self-heals IdP signing-key rotation:
    if validation fails and the JWKS cache hasn't been force-refetched very recently, drop it, refetch once and
    retry -- so a key rotation doesn't fail every login until the 1-hour cache expires. The cooldown stops a flood
    of bad tokens from turning into a flood of JWKS fetches."""
    global _jwks_refetch_after
    jwt = _jwt()
    opts = {"iss": {"essential": True, "value": OIDC_ISSUER},
            "aud": {"essential": True, "value": OIDC_CLIENT_ID}}
    try:
        claims = jwt.decode(id_token, await _jwkset(), claims_options=opts)
        claims.validate(leeway=60)
        return claims
    except Exception:
        now = time.time()
        if now < _jwks_refetch_after:
            raise                                   # within cooldown: don't refetch, don't amplify
        _jwks_refetch_after = now + 60
        claims = jwt.decode(id_token, await _jwkset(force=True), claims_options=opts)
        claims.validate(leeway=60)
        return claims


async def authorize_url(return_to):
    """Build the IdP authorization-endpoint URL to redirect an unauthenticated visitor to."""
    meta = await _discovery()
    nonce = _secrets.token_urlsafe(24)
    q = urllib.parse.urlencode({
        "response_type": "code",
        "client_id": OIDC_CLIENT_ID,
        "redirect_uri": OIDC_REDIRECT_URL,
        "scope": OIDC_SCOPES,
        "state": _mk_state(return_to, nonce),
        "nonce": nonce,
    })
    return meta["authorization_endpoint"] + ("&" if "?" in meta["authorization_endpoint"] else "?") + q


def _authorized(claims):
    if not (OIDC_ALLOWED_EMAILS or OIDC_ALLOWED_DOMAINS or OIDC_ALLOWED_SUBS):
        return True                               # no allowlist configured -> trust the IdP's user base
    email = (claims.get("email") or "").lower()
    sub = claims.get("sub") or ""
    dom = email.rsplit("@", 1)[-1] if "@" in email else ""
    verified = claims.get("email_verified", True)
    if email and verified and (email in OIDC_ALLOWED_EMAILS or (dom and dom in OIDC_ALLOWED_DOMAINS)):
        return True
    return bool(sub) and sub in OIDC_ALLOWED_SUBS


async def callback(code, state):
    """Finish the login. Returns (ok, return_to_or_None, reason, claims_or_None)."""
    st = _rd_state(state)
    if not st:
        return False, None, "bad or expired state", None
    if not code:
        return False, None, "no code", None
    # single-use: the nonce may be redeemed exactly once (defuses code/state replay)
    try:
        fresh = await stores.store.add("oidc:n:" + st["n"], OIDC_STATE_TTL + 60)
        if not fresh:
            return False, None, "state already used", None
    except stores.StoreDown:
        return False, None, "store unavailable", None       # fail closed
    try:
        meta = await _discovery()
        async with httpx.AsyncClient(timeout=8) as c:
            tok = (await c.post(meta["token_endpoint"], data={
                "grant_type": "authorization_code", "code": code, "redirect_uri": OIDC_REDIRECT_URL,
                "client_id": OIDC_CLIENT_ID, "client_secret": OIDC_CLIENT_SECRET,
            }, headers={"accept": "application/json"})).raise_for_status().json()
        id_token = tok.get("id_token")
        if not id_token:
            return False, None, "no id_token", None
        claims = await _decode_id_token(id_token)       # asymmetric-only; self-heals JWKS rotation
    except Exception as e:
        log.warning("oidc callback failed (%s)", type(e).__name__)
        return False, None, "token exchange/validation failed", None
    if claims.get("nonce") != st["n"]:
        return False, None, "nonce mismatch", None
    if not _authorized(claims):
        log.warning("oidc: authenticated user not on allowlist (sub=%s)", claims.get("sub"))
        return False, None, "not authorized", None
    return True, st["rt"], "ok", dict(claims)
