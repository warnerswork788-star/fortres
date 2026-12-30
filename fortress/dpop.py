"""DPoP -- Demonstrating Proof-of-Possession (RFC 9449): sender-constrain a session so a stolen cookie is useless.

A bearer cookie is a password: whoever copies it is you. DPoP fixes that by binding the session to a key the
client holds privately. On a protected request the client sends a `DPoP` header -- a short-lived JWT ("proof")
signed by its private key, carrying the HTTP method (`htm`), the request URI (`htu`), a timestamp (`iat`) and a
unique id (`jti`), with its PUBLIC key in the JWT header. Fortress:

  1. verifies the proof's signature with the embedded public key (asymmetric only -- never RSA-with-shared-secret
     confusion, never `none`),
  2. checks `htm`/`htu` match THIS request (a proof can't be replayed to another endpoint),
  3. checks `iat` is fresh (small leeway) and `jti` has not been seen (store-backed replay guard),
  4. computes the JWK thumbprint (`jkt`, RFC 7638) and **binds the session to it**: the first protected request
     sets a signed `zt_dpop` cookie carrying the jkt; every later one must present a proof from the SAME key.

So a stolen `zt_clearance` (+`zt_dpop`) cookie is inert without the private key: each request needs a fresh,
method/URI-bound, non-replayable signature. Enabled per-path via DPOP_PATHS; needs the optional `authlib` dep.
"""
import base64
import hashlib
import json
import logging
import time

from .config import DPOP_PATHS, DPOP_LEEWAY, COOKIE_SECURE, SESSION_TTL
from .helpers import _h, _h_valid, canon, path_under
from .stores import StoreDown

log = logging.getLogger("fortress.dpop")

try:
    import warnings
    # authlib.jose warns at import via authlib.deprecate, which installs a `simplefilter("always", ...)` of its
    # own -- so import that first, then put our "ignore" in FRONT of it, then import jose. Otherwise the warning
    # hits stderr and breaks the "every log line is JSON" guarantee (attack O06).
    from authlib.deprecate import AuthlibDeprecationWarning
    warnings.filterwarnings("ignore", category=AuthlibDeprecationWarning)
    from authlib.jose import JsonWebKey, jwt as _jwt
    _HAVE = True
except ImportError:                 # pragma: no cover - optional dep
    _HAVE = False

_ALLOWED_ALGS = {"ES256", "ES384", "ES512", "EdDSA", "PS256", "PS384", "PS512"}  # asymmetric only; no HS*, no none


class DpopError(Exception):
    pass


def available():
    return _HAVE


def enabled():
    return bool(DPOP_PATHS) and _HAVE


def required(path):
    """True if this path demands a DPoP proof. String-prefix semantics as before (DPOP_PATHS entries are
    prefixes), now compared in canonical form so //api or /API can't skip the proof (helpers.path_under)."""
    if not enabled():
        return False
    c = canon(path)
    return any(path_under(path, p if p.endswith("*") else p + "*", c) for p in DPOP_PATHS)


def _b64url_decode(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jkt_of(jwk):
    """RFC 7638 JWK SHA-256 thumbprint (base64url, no padding). Only the required members, lexically ordered."""
    kty = jwk.get("kty")
    if kty == "EC":
        members = {"crv": jwk["crv"], "kty": "EC", "x": jwk["x"], "y": jwk["y"]}
    elif kty == "OKP":
        members = {"crv": jwk["crv"], "kty": "OKP", "x": jwk["x"]}
    elif kty == "RSA":
        members = {"e": jwk["e"], "kty": "RSA", "n": jwk["n"]}
    else:
        raise DpopError("unsupported key type")
    canon = json.dumps(members, separators=(",", ":"), sort_keys=True).encode("ascii")
    return base64.urlsafe_b64encode(hashlib.sha256(canon).digest()).rstrip(b"=").decode("ascii")


def _htu_matches(claim, method_url):
    # Compare scheme+host+path, ignoring query/fragment and a trailing slash; host case-insensitive.
    def norm(u):
        u = u.split("#", 1)[0].split("?", 1)[0]
        return u.rstrip("/").lower()
    return norm(claim) == norm(method_url)


def request_url(path, host):
    """Reconstruct the absolute request URI (scheme+authority+path) Fortress saw, for the htu check."""
    scheme = "https" if COOKIE_SECURE else "http"
    return "%s://%s%s" % (scheme, host or "", path or "")


async def verify(method, path, headers, store):
    """Verify the DPoP proof on this request and return its jkt. Raises DpopError on any failure. `headers` is a
    mapping of lowercased header name -> value (the gate's `h`)."""
    if not _HAVE:
        raise DpopError("authlib not installed")
    proof = headers.get("dpop")
    if not proof:
        raise DpopError("missing DPoP header")
    try:
        header = json.loads(_b64url_decode(proof.split(".", 1)[0]))
    except Exception as e:   # noqa: BLE001
        raise DpopError("malformed proof header") from e
    if header.get("typ") != "dpop+jwt":
        raise DpopError("wrong typ")
    if header.get("alg") not in _ALLOWED_ALGS:
        raise DpopError("alg not allowed")
    jwk = header.get("jwk")
    if not isinstance(jwk, dict) or "d" in jwk:        # must be a PUBLIC key, never a private one
        raise DpopError("missing/invalid jwk")
    try:
        key = JsonWebKey.import_key(jwk)
        claims = _jwt.decode(proof, key)               # verifies the signature with the embedded public key
    except Exception as e:   # noqa: BLE001
        raise DpopError("bad signature") from e
    if claims.get("htm") != method:                    # exact: HTTP methods are case-sensitive (RFC 9110 9.1)
        raise DpopError("htm mismatch")
    if not _htu_matches(str(claims.get("htu", "")), request_url(path, headers.get("host", ""))):
        raise DpopError("htu mismatch")
    iat = claims.get("iat")
    if not isinstance(iat, (int, float)) or abs(time.time() - iat) > DPOP_LEEWAY:
        raise DpopError("iat out of window")
    jti = claims.get("jti")
    if not isinstance(jti, str) or not jti:
        raise DpopError("missing jti")
    # Replay guard: a proof's jti may be used once within the freshness window. store.add is set-if-absent.
    # Fail CLOSED on a store outage -- without the replay check a captured proof could be reused.
    try:
        fresh = await store.add("dpop:" + hashlib.sha256(jti.encode()).hexdigest()[:32], int(DPOP_LEEWAY) + 1)
    except StoreDown as e:
        raise DpopError("store unavailable (replay check)") from e
    if not fresh:
        raise DpopError("replayed jti")
    return jkt_of(jwk)


def bind_cookie(jkt, sid):
    """Value for the signed zt_dpop cookie that records which key THIS session is bound to. The MAC covers the
    session id, so the cookie is worthless with any other session."""
    return "%s.%s" % (jkt, _h("dpop-bind", sid, jkt))


def bound_jkt(cookie_value, sid):
    """The jkt a valid zt_dpop cookie binds THIS session to, or None if absent, forged, or minted for another
    session."""
    if not cookie_value or "." not in cookie_value:
        return None
    jkt, sig = cookie_value.rsplit(".", 1)
    return jkt if _h_valid(sig, "dpop-bind", sid, jkt) else None


async def check_binding(sid, jkt, cookie_value, store):
    """Enforce that a session is bound to exactly ONE DPoP key. Returns (ok, new_bind_cookie_or_None).

    The binding lives server-side: `dpop:s:<sid>` records THAT the session is bound (claimed with an atomic
    set-if-absent, so two racing first requests can't bind two keys) and `dpop:k:<sid>:<key>` records WHICH key.
    v31 kept it only in the zt_dpop cookie and re-bound whenever that cookie was absent, so a stolen session cookie
    plus the thief's own key passed. The cookie (MAC'd with the session id, so worthless with another session) is
    still issued: it lets the owner's parallel first requests through before the server record is visible, and it
    keeps the owner bound if the store loses the record. Trust on first use remains: a thief who uses a stolen
    session BEFORE its owner does binds first, and the owner is then refused and must sign in again.
    Raises StoreDown if the store can't be consulted -- the caller must then refuse."""
    bound = bound_jkt(cookie_value, sid)
    if bound is not None and bound != jkt:
        return False, None                            # this session's own binding names another key
    kmark = "dpop:k:%s:%s" % (sid, hashlib.sha256(jkt.encode()).hexdigest()[:32])
    if await store.exists(kmark):
        return True, None                             # the key this session is bound to
    if await store.add("dpop:s:" + sid, SESSION_TTL + 60):
        await store.set(kmark, SESSION_TTL + 60)      # first protected request for this session: this key wins
        return True, bind_cookie(jkt, sid)
    # Already bound: to another key (refuse), or to this one by a concurrent first request whose record isn't
    # visible yet (its own binding cookie, or a second look, says so).
    return bool(bound == jkt or await store.exists(kmark)), None
