"""A tiny mock OpenID Connect provider for tests. Serves discovery, JWKS and a token endpoint, and signs
id_tokens with a freshly generated RS256 key. The desired claims are encoded into the `code` the token endpoint
receives (url-encoded: n=nonce, email=, sub=, aud=, exp=offset-seconds), so a test can mint any token -- including
hostile ones (wrong aud, expired, mismatched nonce) -- without the provider needing to remember the auth request.
Run with: uvicorn tests.mock_idp:app ; env MOCK_IDP_ISSUER must be the http://127.0.0.1:PORT it is served at."""
import base64
import json
import os
import time
import urllib.parse

from authlib.jose import JsonWebKey, jwt
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

ISSUER = os.environ["MOCK_IDP_ISSUER"].rstrip("/")
CLIENT_ID = os.environ.get("MOCK_IDP_CLIENT_ID", "fortress-client")
KEY = JsonWebKey.generate_key("RSA", 2048, {"use": "sig", "alg": "RS256", "kid": "test-key-1"}, is_private=True)
# A SECOND key the IdP never publishes in JWKS: tokens signed with it (but labelled kid=test-key-1) must fail
# signature verification at the relying party -- the kid-confusion / wrong-key attack.
KEY2 = JsonWebKey.generate_key("RSA", 2048, {"use": "sig", "alg": "RS256", "kid": "test-key-1"}, is_private=True)
_PUB_PEM = KEY.as_pem(is_private=False)       # the public key, as an attacker would scrape it (for alg-confusion)


async def discovery(_):
    return JSONResponse({"issuer": ISSUER, "authorization_endpoint": ISSUER + "/authorize",
                         "token_endpoint": ISSUER + "/token", "jwks_uri": ISSUER + "/jwks",
                         "response_types_supported": ["code"], "subject_types_supported": ["public"],
                         "id_token_signing_alg_values_supported": ["RS256"]})


async def jwks(_):
    return JSONResponse({"keys": [KEY.as_dict(is_private=False)]})


async def token(request):
    # Parse the urlencoded body directly (avoids a python-multipart dependency for request.form()).
    body = urllib.parse.parse_qs((await request.body()).decode("utf-8", "replace"))
    p = urllib.parse.parse_qs((body.get("code", [""])[0]), keep_blank_values=True)
    g = lambda k, d=None: p.get(k, [d])[0]
    now = int(time.time())
    claims = {"iss": g("iss", ISSUER), "aud": g("aud", CLIENT_ID), "sub": g("sub", "user-1"),
              "email": g("email", "alice@example.com"),
              "email_verified": g("ev", "true") != "false",       # ev=false -> email_verified: false (attack)
              "nonce": g("n", ""), "iat": now, "exp": now + int(g("exp", "300"))}
    if g("auth_time") is not None:
        claims["auth_time"] = int(g("auth_time"))
    # alg/kid are attacker-controllable here so the campaign can probe the relying party's algorithm pinning and
    # key selection. Defaults reproduce the honest RS256/test-key-1 token, so existing tests are unchanged.
    alg, kid = g("alg", "RS256"), g("kid", "test-key-1")
    if alg == "none":
        seg = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()
        idt = "%s.%s." % (seg({"alg": "none", "typ": "JWT", "kid": kid}), seg(claims))
    elif alg == "HS256":                                    # alg-confusion: HMAC keyed with the IdP's PUBLIC key
        idt = jwt.encode({"alg": "HS256", "kid": kid}, claims, _PUB_PEM)
    else:
        signer = KEY2 if g("wrongkey") == "1" else KEY      # wrongkey=1: valid RS256, signed by an unpublished key
        idt = jwt.encode({"alg": alg, "kid": kid}, claims, signer)
    if isinstance(idt, bytes):
        idt = idt.decode("ascii")
    return JSONResponse({"id_token": idt, "token_type": "Bearer", "access_token": "mock-access"})


app = Starlette(routes=[
    Route("/.well-known/openid-configuration", discovery),
    Route("/jwks", jwks),
    Route("/token", token, methods=["POST"]),
])
