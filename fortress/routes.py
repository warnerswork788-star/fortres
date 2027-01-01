"""Fortress: routes. Part of the fortress package; see fortress_app.py for the documentation."""
from __future__ import annotations
import asyncio
import html as _html
import hashlib
import math
import re
import secrets
import time
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from .config import (ALLOW_AUTOMATION, APPEAL_BITS, APPEAL_MAX, ATTACK_SOFT, COOKIE_NAME, COOKIE_SECURE, EDGE,
    FAIL_OPEN, GLOBAL_MINT_SOFT, HEALTH, MAX_CHALLENGE_LEN, MFA_COOKIE_NAME, NOTES_PER_IP_HOUR, POW_BITS, READY, SEC,
    SESSION_TTL, STORE_TIMEOUT, STRIKE_LIMIT, TOTP_TTL, TOTP_TRY_MAX, WEBAUTHN_TTL, WEBAUTHN_TRY_MAX, CLIENT_INTEGRITY, log)
from .observability import (METRICS)
from .stores import (StoreDown, notes, store)
from .networks import (HOSTING_BITS, owner_verdict)
from .helpers import (sliding_incr, BadJSON, _h, _h_valid, _ua_hash, client_addr, client_ip, cookie_value, issue_mfa, issue_session, pow_ok, read_json,
    safe_strike)
from .gateway import (GATE_PAGE)
from .middleware import (Fortress)
from . import totp as _totp
from . import webauthn as _webauthn
from . import oidc as _oidc
from . import policy as _policy
from . import client_integrity as _client_integrity
from .config import OIDC_POST_LOGOUT_URL, ID_COOKIE_NAME, ID_COOKIE_TTL, APPS
from fastapi.responses import RedirectResponse
from fastapi.responses import Response

# redirect_slashes=False: "/x/" -> "/x" redirects are built from the Host header and only widen the surface.
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
app.add_middleware(Fortress)

@app.get(SEC + "/page", response_class=HTMLResponse, include_in_schema=False)
async def check_page(request: Request):
    """The browser-check page, for proxies that show it via an internal redirect (nginx error_page 401)."""
    if not EDGE:
        return JSONResponse({"detail": "Not found."}, status_code=404)
    return HTMLResponse(GATE_PAGE.replace("__N__", request.scope["state"]["nonce"]), status_code=401)

@app.get(HEALTH)
async def healthz():
    """Liveness: the process is up and serving. Deliberately unconditional -- a dependency outage must not make
    an orchestrator kill a healthy pod (that would turn a store blip into an outage). Use READY for routing."""
    return {"ok": True}


_ready_cache = [0.0, True]        # [expiry, last result]; a 1s cache so probe floods can't become store floods


@app.get(READY)
async def readyz():
    """Readiness: can this instance actually serve requests right now? Reports whether the security store is
    reachable, so a load balancer / Kubernetes stops routing to an instance whose store is down (it would fail
    closed with 503s) without killing it. The result is cached for 1 second, so frequent probes (many replicas)
    or a flood do not turn into a store call per request -- READY is exempt from overload shedding by design."""
    now = time.time()
    if now >= _ready_cache[0]:
        try:
            await asyncio.wait_for(store.exists("__readyz__"), STORE_TIMEOUT)
            _ready_cache[1] = True
        except Exception:   # noqa: BLE001 - any store error/timeout means "not ready", never a 500
            _ready_cache[1] = False
        _ready_cache[0] = now + 1.0
    if not _ready_cache[1]:
        return JSONResponse({"ready": False, "store": "unavailable"}, status_code=503)
    return {"ready": True}

@app.get("/robots.txt", response_class=PlainTextResponse)
async def robots():
    return "User-agent: *\nDisallow: /\n"

@app.get(SEC + "/ci.js", include_in_schema=False)
async def client_integrity_js():
    """The browser client-integrity collector (served only when CLIENT_INTEGRITY is on)."""
    if not (EDGE and CLIENT_INTEGRITY):
        return JSONResponse({"detail": "Not found."}, status_code=404)
    return Response(_client_integrity.CHALLENGE_JS, media_type="application/javascript",
                    headers={"Cache-Control": "public, max-age=300"})

@app.post(SEC + "/ci", include_in_schema=False)
async def client_integrity_post(request: Request):
    """Receive the collector's signal blob, score it, and flag the client on a bot verdict. The client is never
    told the verdict (so the response can't be used to tune evasion); it only ever raises friction."""
    if not (EDGE and CLIENT_INTEGRITY):
        return JSONResponse({"detail": "Not found."}, status_code=404)
    try:
        sig = await read_json(request)
    except (BadJSON, ValueError):
        return JSONResponse({"ok": True})          # malformed blob: accept silently, score nothing
    res = await _client_integrity.record(sig, client_ip(request.scope))
    if res["verdict"] == "bot":
        METRICS.inc("fortress_client_integrity_bot_total")
    return JSONResponse({"ok": True})

def _hosting_bits(scope):
    """Extra proof-of-work for visitors from HOSTING_ASNS (cloud and hosting companies, where most bots run)."""
    try:
        return HOSTING_BITS if owner_verdict(client_addr(scope)) == "hosting" else 0
    except Exception:       # noqa: BLE001 - no usable address: no extra work (the gate already judged it)
        return 0


@app.get(SEC + "/challenge")
async def challenge(request: Request):
    ua = request.headers.get("user-agent", "")
    ts, rnd, d = int(time.time()), secrets.token_hex(8), POW_BITS
    try:   # adaptive: harder while the box is under pressure, max +3 bits (8x) so the verify bound stays valid.
        # Two signals, whichever is higher: SOLVED sessions issued (mint flood), and recent strikes (an attack
        # in progress). Both are sliding windows, so the boost can't lapse at the start of each minute, and the
        # mint signal counts only issued sessions, never challenge spam.
        n = await sliding_incr("gm", 60, 0)
        s = await sliding_incr("gs", 60, 0)
        boost = 0
        if n > GLOBAL_MINT_SOFT:
            boost = max(boost, 1 + int(math.log2(n / GLOBAL_MINT_SOFT)))
        if s > ATTACK_SOFT:
            boost = max(boost, 1 + int(math.log2(s / ATTACK_SOFT)))
        d += min(3, boost)
    except StoreDown:
        pass
    if request.scope["state"].get("appeal"):
        d += APPEAL_BITS
    d += _hosting_bits(request.scope)
    return {"challenge": "%d.%s.%d.%s" % (ts, rnd, d, _h("ch", ts, rnd, d, _ua_hash(ua))), "difficulty": d}

@app.post(SEC + "/verify")
async def verify(request: Request):
    ip, ua = client_ip(request.scope), request.headers.get("user-agent", "")
    ch, ok, data = "", False, None
    try:
        data = await read_json(request)
        ch, nonce = data["challenge"], data["nonce"]
        if (not isinstance(ch, str) or isinstance(nonce, bool) or not isinstance(nonce, (str, int))
                or len(ch) > MAX_CHALLENGE_LEN):
            raise ValueError("bad types")
        nonce = str(nonce)[:32]
        ts_s, rnd, d_s, sig = ch.split(".", 3)
        if not (ts_s.isascii() and ts_s.isdigit() and d_s.isascii() and d_s.isdigit()):
            raise ValueError("bad fields")
        d = int(d_s)
        ok = (0 <= time.time() - int(ts_s) <= 120 and POW_BITS <= d <= POW_BITS + 3 + APPEAL_BITS + HOSTING_BITS
              and _h_valid(sig, "ch", ts_s, rnd, d_s, _ua_hash(ua))
              and pow_ok(ch, nonce, d))
    except Exception:
        ok = False
    if not ok:
        await safe_strike(ip, 2, "bad-challenge", SEC + "/verify")
        return JSONResponse({"detail": "Verification failed."}, status_code=403)
    # Browsers driven by automation tools announce it (WebDriver flag, headless build). Stealth tools can hide
    # this, so it only stops off-the-shelf bots; pacing, budgets and bans handle the rest.
    env = data.get("env") if isinstance(data, dict) else None
    if not ALLOW_AUTOMATION and ("headless" in ua.lower() or (
            isinstance(env, dict) and any(env.get(k) is True for k in ("wd", "hl")))):
        log.info("automated browser refused ip=%s", ip)
        return JSONResponse({"detail": "Automated browsers are not allowed."}, status_code=403)
    appeal = request.scope["state"].get("appeal")
    # The extra work is checked here too: a challenge fetched from another address must not lower it.
    if d < POW_BITS + (APPEAL_BITS if appeal else 0) + _hosting_bits(request.scope):
        # Honest work, but this IP was banned after the challenge was issued: ask for the harder one, no strike.
        return JSONResponse({"detail": "Harder verification required.", "retry": True}, status_code=403)
    if appeal:
        try:
            if await sliding_incr("ap:" + ip, 3600) > APPEAL_MAX:
                return JSONResponse({"detail": "Too many requests."}, status_code=429)
        except StoreDown:
            return JSONResponse({"detail": "Service unavailable."}, status_code=503)
    try:
        fresh = await store.add("used:" + ch, 180)   # single-use: no replay
    except StoreDown:                                # replay protection unavailable: never mint blind
        log.error("verify refused: security store unavailable")
        return JSONResponse({"detail": "Service unavailable."}, status_code=503)
    if not fresh:
        await safe_strike(ip, 2, "replayed-challenge", SEC + "/verify")
        return JSONResponse({"detail": "Verification failed."}, status_code=403)
    try:
        await store.incr("gm:%d" % (int(time.time()) // 60), 120)   # count solved, issued sessions only
        if not appeal:                                               # banned IPs get no overload priority
            await store.set("ok:" + ip, 3600)                        # verified recently: kept alive under overload
    except StoreDown:
        pass
    token, csrf = issue_session(ua, ip)
    METRICS.inc("fortress_sessions_total", appeal=str(bool(appeal)).lower())
    resp = JSONResponse({"csrf": csrf})
    resp.set_cookie(COOKIE_NAME, token, max_age=SESSION_TTL, httponly=True,
                    secure=COOKIE_SECURE, samesite="strict", path="/")
    return resp

@app.post(SEC + "/logout")
async def logout(request: Request):
    """Revoke this session server-side until it would have expired, and clear the cookie.
    Not public: the gate requires a valid session AND the CSRF header, so other sites can't log users out."""
    sid = request.scope["state"]["sid"]
    token = cookie_value(request.headers.get("cookie", ""), COOKIE_NAME) or ""
    try:
        ttl = max(1, int(token.split(".", 1)[0]) - int(time.time()) + 1)
    except ValueError:
        ttl = SESSION_TTL
    try:
        await store.set("rev:" + sid, min(ttl, SESSION_TTL + 1))
    except StoreDown:       # can't guarantee the revocation: say so instead of pretending
        return JSONResponse({"detail": "Service unavailable."}, status_code=503)
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(COOKIE_NAME, path="/", secure=COOKIE_SECURE, httponly=True, samesite="strict")
    return resp

@app.post(SEC + "/totp")
async def totp_verify(request: Request):
    """Step up a verified session to MFA by submitting a valid TOTP code. The gate has already required a valid
    session AND the CSRF header to reach here, so only a real same-origin browser gets this far. On success we
    set a short-lived, session-bound MFA cookie; the code is entered once per step-up, not per request."""
    if not _totp.enabled():
        return JSONResponse({"detail": "Not found."}, status_code=404)
    sid = request.scope["state"].get("sid")
    if not sid:                 # no valid clearance: nothing to step up (the gate normally blocks this first)
        return JSONResponse({"detail": "Clearance required."}, status_code=401)
    ip = client_ip(request.scope)
    try:   # cap code attempts per session so a stolen clearance cookie can't brute-force the 6 digits
        if await sliding_incr("tf:" + sid, 300) > TOTP_TRY_MAX:
            await safe_strike(ip, 3, "totp-bruteforce", SEC + "/totp", "s:" + sid)
            return JSONResponse({"detail": "Too many attempts. Wait a few minutes."}, status_code=429)
    except StoreDown:
        return JSONResponse({"detail": "Service unavailable."}, status_code=503)
    try:
        data = await read_json(request)
        code = data.get("code", "")
        if not isinstance(code, str) or len(code) > 16:
            raise ValueError("bad code")
    except Exception:
        return JSONResponse({"detail": "Bad request."}, status_code=400)
    try:
        ok = await _totp.verify(code)
    except StoreDown:           # replay guard unavailable: never accept a code blind
        log.error("TOTP refused: security store unavailable")
        return JSONResponse({"detail": "Service unavailable."}, status_code=503)
    if not ok:
        await safe_strike(ip, 2, "bad-totp", SEC + "/totp", "s:" + sid)
        return JSONResponse({"detail": "Incorrect code."}, status_code=403)
    resp = JSONResponse({"ok": True})
    resp.set_cookie(MFA_COOKIE_NAME, issue_mfa(sid, TOTP_TTL), max_age=TOTP_TTL, httponly=True,
                    secure=COOKIE_SECURE, samesite="strict", path="/")
    return resp

@app.get(SEC + "/webauthn/options")
async def webauthn_options(request: Request):
    """Authentication options for a WebAuthn / passkey step-up (navigator.credentials.get)."""
    if not _webauthn.enabled():
        return JSONResponse({"detail": "Not found."}, status_code=404)
    sid = request.scope["state"].get("sid")
    if not sid:
        return JSONResponse({"detail": "Clearance required."}, status_code=401)
    try:
        body = await _webauthn.options(sid)
    except StoreDown:
        return JSONResponse({"detail": "Service unavailable."}, status_code=503)
    return Response(body, media_type="application/json", headers={"Cache-Control": "no-store"})

@app.post(SEC + "/webauthn/verify")
async def webauthn_verify(request: Request):
    """Step up a verified session to MFA with a WebAuthn assertion. Same session + CSRF gate as TOTP; on success
    the SAME session-bound MFA cookie is issued, so WebAuthn and TOTP are interchangeable strong factors."""
    if not _webauthn.enabled():
        return JSONResponse({"detail": "Not found."}, status_code=404)
    sid = request.scope["state"].get("sid")
    if not sid:
        return JSONResponse({"detail": "Clearance required."}, status_code=401)
    ip = client_ip(request.scope)
    try:   # cap assertion attempts per session (defense in depth; the crypto already resists guessing)
        if await sliding_incr("wf:" + sid, 300) > WEBAUTHN_TRY_MAX:
            await safe_strike(ip, 3, "webauthn-bruteforce", SEC + "/webauthn/verify", "s:" + sid)
            return JSONResponse({"detail": "Too many attempts. Wait a few minutes."}, status_code=429)
    except StoreDown:
        return JSONResponse({"detail": "Service unavailable."}, status_code=503)
    try:
        data = await read_json(request)
    except Exception:
        return JSONResponse({"detail": "Bad request."}, status_code=400)
    try:
        ok = await _webauthn.verify(sid, data)
    except StoreDown:           # replay guard unavailable: never accept blind
        log.error("WebAuthn refused: security store unavailable")
        return JSONResponse({"detail": "Service unavailable."}, status_code=503)
    if not ok:
        await safe_strike(ip, 2, "bad-webauthn", SEC + "/webauthn/verify", "s:" + sid)
        return JSONResponse({"detail": "Verification failed."}, status_code=403)
    resp = JSONResponse({"ok": True})
    resp.set_cookie(MFA_COOKIE_NAME, issue_mfa(sid, WEBAUTHN_TTL), max_age=WEBAUTHN_TTL, httponly=True,
                    secure=COOKIE_SECURE, samesite="strict", path="/")
    return resp

@app.get(SEC + "/webauthn/register-options")
async def webauthn_register_options(request: Request):
    """Registration options so an operator can enroll an authenticator (navigator.credentials.create)."""
    if not _webauthn.configured():
        return JSONResponse({"detail": "Not found."}, status_code=404)
    sid = request.scope["state"].get("sid")
    if not sid:
        return JSONResponse({"detail": "Clearance required."}, status_code=401)
    try:
        body = await _webauthn.register_options(sid)
    except StoreDown:
        return JSONResponse({"detail": "Service unavailable."}, status_code=503)
    return Response(body, media_type="application/json", headers={"Cache-Control": "no-store"})

@app.post(SEC + "/webauthn/register")
async def webauthn_register(request: Request):
    """Verify an attestation and return '<credential_id>:<public_key>' to paste into WEBAUTHN_CREDENTIALS. The
    credential is INERT until the operator adds it there, so this endpoint grants no access by itself."""
    if not _webauthn.configured():
        return JSONResponse({"detail": "Not found."}, status_code=404)
    sid = request.scope["state"].get("sid")
    if not sid:
        return JSONResponse({"detail": "Clearance required."}, status_code=401)
    try:
        data = await read_json(request)
    except Exception:
        return JSONResponse({"detail": "Bad request."}, status_code=400)
    try:
        cred = await _webauthn.register_verify(sid, data)
    except StoreDown:
        return JSONResponse({"detail": "Service unavailable."}, status_code=503)
    if not cred:
        return JSONResponse({"detail": "Registration failed."}, status_code=403)
    return JSONResponse({"credential": cred,
                         "note": "Add this to WEBAUTHN_CREDENTIALS (comma-separated) and restart to trust it."})

@app.get(SEC + "/csrf")
async def csrf_refresh(request: Request):
    """Returning visitors (valid cookie) get their CSRF token back WITHOUT redoing proof-of-work.
    Public on purpose: no cookie is a normal first visit, not an offence. Same-origin read only
    (no CORS headers are ever sent, and forced requests never get a token)."""
    # The gate sets sid only for a valid, NOT revoked, NOT forced session: a logged-out cookie gets nothing.
    if not request.scope["state"].get("sid"):
        return {"csrf": None}
    token = cookie_value(request.headers.get("cookie", ""), COOKIE_NAME) or ""
    return {"csrf": token.split(".", 2)[1] if token.count(".") >= 2 else None}

@app.get(SEC + "/oidc/callback")
async def oidc_callback(request: Request):
    """Return leg of the OIDC login: validate the IdP's response, then mint a normal Fortress session and send the
    visitor back to where they were going. Reachable without a session (they don't have one yet)."""
    if not _oidc.enabled():
        return JSONResponse({"detail": "Not found."}, status_code=404)
    q = request.query_params
    ok, return_to, reason, claims = await _oidc.callback(q.get("code"), q.get("state"))
    if not ok:
        log.info("oidc sign-in refused (%s)", reason)
        return HTMLResponse("<!doctype html><meta charset=utf-8><title>Sign-in failed</title>"
                            "<h1>Sign-in failed</h1><p>Please start again from the application.</p>",
                            status_code=403)
    ip, ua = client_ip(request.scope), request.headers.get("user-agent", "")
    token, _csrf = issue_session(ua, ip)
    resp = RedirectResponse(return_to or "/", status_code=302)
    resp.set_cookie(COOKIE_NAME, token, max_age=SESSION_TTL, httponly=True,
                    secure=COOKIE_SECURE, samesite="lax", path="/")   # lax: cookie survives the IdP round-trip
    # Identity cookie: signed and bound to this exact session. Carries the subject for the policy engine AND for
    # CAE revocation, so it is set whenever OIDC is on (not only when a policy file is loaded).
    if claims:
        sid = hashlib.sha256(token.encode("ascii")).hexdigest()[:16]
        ident = _policy.issue_identity(sid, _policy.identity_from_claims(claims), ID_COOKIE_TTL)
        resp.set_cookie(ID_COOKIE_NAME, ident, max_age=ID_COOKIE_TTL, httponly=True,
                        secure=COOKIE_SECURE, samesite="lax", path="/")
    return resp

@app.get(SEC + "/oidc/logout")
async def oidc_logout(request: Request):
    """Clear the Fortress session cookie and bounce to the configured post-logout URL (or "/")."""
    if not _oidc.enabled():
        return JSONResponse({"detail": "Not found."}, status_code=404)
    resp = RedirectResponse(OIDC_POST_LOGOUT_URL or "/", status_code=302)
    resp.delete_cookie(COOKIE_NAME, path="/", secure=COOKIE_SECURE, samesite="lax")
    resp.delete_cookie(ID_COOKIE_NAME, path="/", secure=COOKIE_SECURE, samesite="lax")
    return resp

@app.post("/api/search")
async def search(request: Request):
    ip = client_ip(request.scope)
    try:
        data = await read_json(request)
        q, trap = data.get("q", ""), data.get("hp_confirm")
        if not isinstance(q, str) or (trap is not None and not isinstance(trap, str)):
            raise BadJSON("bad types")
        q = q[:200]
    except Exception:
        return JSONResponse({"detail": "Bad request."}, status_code=400)
    if trap:  # hidden honey field: humans never fill it
        sid = request.scope["state"].get("sid")
        await safe_strike(ip, STRIKE_LIMIT, "honey-field", "/api/search", "s:" + sid if sid else None)
        return JSONResponse({"detail": "Bad request."}, status_code=400)
    # Real protection lives here: validate, then use parameterized queries only.
    return {"echo": q}

BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")    # "Trojan Source" text-direction spoofing
TEXT_CTRL = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]")   # C0 + C1 controls, Unicode line separators

def clean_text(v):
    """Strict validation: must be a str, 1..200 chars, no control or bidi-override characters."""
    if not isinstance(v, str):
        return None
    v = v.strip()
    return v if 1 <= len(v) <= 200 and not TEXT_CTRL.search(v) and not BIDI.search(v) else None

@app.post("/api/notes")
async def add_note(request: Request):
    try:
        data = await read_json(request)
        text = clean_text(data.get("text"))
    except Exception:
        text = None
    if text is None:
        return JSONResponse({"detail": "Bad request."}, status_code=400)
    try:   # per-IP hourly cap: minting many sessions from one address can't multiply the quota
        if await sliding_incr("nq:" + client_ip(request.scope), 3600) > NOTES_PER_IP_HOUR:
            return JSONResponse({"detail": "Quota reached."}, status_code=429)
    except StoreDown:
        if not FAIL_OPEN:
            return JSONResponse({"detail": "Service unavailable."}, status_code=503)
    result = await notes.add(request.scope["state"]["sid"], text)   # owner comes from the verified session
    if result != "ok":
        return JSONResponse({"detail": "Quota reached."}, status_code=429)
    return {"ok": True}

@app.get("/api/notes")
async def list_notes(request: Request):
    return {"notes": await notes.recent(request.scope["state"]["sid"])}

PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Secure Portal</title>
<style nonce="__N__">body{font-family:system-ui,sans-serif;max-width:32rem;margin:2rem auto;padding:0 1rem}
.hp{position:absolute;left:-9999px}</style></head><body>
<h1>Secure Portal</h1><p id="st">Verifying browser…</p>
<div id="ap" hidden><input id="q" placeholder="Search" maxlength="200">
<input id="hp" class="hp" name="hp_confirm" tabindex="-1" autocomplete="off" aria-hidden="true">
<button id="go">Search</button> <button id="lo">Log out</button><pre id="out"></pre></div>
<script nonce="__N__">
const $=i=>document.getElementById(i);
const lz=b=>{let n=0;for(const x of new Uint8Array(b)){if(x===0){n+=8;continue}return n+Math.clz32(x)-24}return n};
async function solve(c,d){const e=new TextEncoder();
for(let n=0;;n++){if(lz(await crypto.subtle.digest("SHA-256",e.encode(c+":"+n)))>=d)return String(n);}}
let csrf="";
async function start(){
const t=await fetch("/security/csrf");
if(t.ok){const j=await t.json();if(j.csrf){csrf=j.csrf;return;}}   // returning visitor: no proof-of-work
for(let i=0;i<3;i++){                       // retry if the server asks for a harder challenge
const c=await (await fetch("/security/challenge")).json();
const r=await fetch("/security/verify",{method:"POST",headers:{"Content-Type":"application/json"},
body:JSON.stringify({challenge:c.challenge,nonce:await solve(c.challenge,c.difficulty),env:{wd:navigator.webdriver===true,hl:/Headless/.test(navigator.userAgent)}})});
const j=await r.json();if(r.ok){csrf=j.csrf;return;}if(!j.retry)throw 0;}
throw 0;}
start().then(()=>{$("st").textContent="Verified.";$("ap").hidden=false;}).catch(()=>{$("st").textContent="Verification failed.";});
$("lo").onclick=async()=>{await fetch("/security/logout",{method:"POST",
headers:{"Content-Type":"application/json","X-CSRF-Token":csrf},body:"{}"});location.reload();};
$("go").onclick=async()=>{const r=await fetch("/api/search",{method:"POST",
headers:{"Content-Type":"application/json","X-CSRF-Token":csrf},
body:JSON.stringify({q:$("q").value,hp_confirm:$("hp").value})});
$("out").textContent=r.ok?(await r.json()).echo:"Error "+r.status;};
</script></body></html>"""

PAGE = PAGE.replace('"/security/', '"%s/' % SEC)

# The second-factor step-up page (gateway mode): ensure a browser session (proof-of-work if needed, exactly like
# the portal), then take a 6-digit code and POST it to SEC/totp. On success the MFA cookie is set and the page
# reloads, which re-requests the protected path -- now allowed.
TOTP_PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Verification required</title>
<style nonce="__N__">body{font-family:system-ui,sans-serif;max-width:24rem;margin:3rem auto;padding:0 1rem}
input{font-size:1.4rem;letter-spacing:.3em;width:100%;padding:.5rem;box-sizing:border-box}
button{margin-top:1rem;padding:.6rem 1rem}#st{color:#555}</style></head><body>
<h1>Second factor</h1><p id="st">Verifying browser…</p>
<div id="ap" hidden><p>Enter the 6-digit code from your authenticator app.</p>
<input id="code" inputmode="numeric" autocomplete="one-time-code" maxlength="8" placeholder="123456" aria-label="Authentication code">
<button id="go">Verify</button><p id="err" role="alert"></p></div>
<script nonce="__N__">
const $=i=>document.getElementById(i);
const lz=b=>{let n=0;for(const x of new Uint8Array(b)){if(x===0){n+=8;continue}return n+Math.clz32(x)-24}return n};
async function solve(c,d){const e=new TextEncoder();
for(let n=0;;n++){if(lz(await crypto.subtle.digest("SHA-256",e.encode(c+":"+n)))>=d)return String(n);}}
let csrf="";
async function start(){
const t=await fetch("/security/csrf");
if(t.ok){const j=await t.json();if(j.csrf){csrf=j.csrf;return;}}
for(let i=0;i<3;i++){
const c=await (await fetch("/security/challenge")).json();
const r=await fetch("/security/verify",{method:"POST",headers:{"Content-Type":"application/json"},
body:JSON.stringify({challenge:c.challenge,nonce:await solve(c.challenge,c.difficulty),env:{wd:navigator.webdriver===true,hl:/Headless/.test(navigator.userAgent)}})});
const j=await r.json();if(r.ok){csrf=j.csrf;return;}if(!j.retry)throw 0;}
throw 0;}
start().then(()=>{$("st").textContent="";$("ap").hidden=false;$("code").focus();}).catch(()=>{$("st").textContent="Verification failed.";});
$("go").onclick=async()=>{$("err").textContent="";
const r=await fetch("/security/totp",{method:"POST",
headers:{"Content-Type":"application/json","X-CSRF-Token":csrf},body:JSON.stringify({code:$("code").value.trim()})});
if(r.ok){location.reload();}else{const j=await r.json().catch(()=>({}));$("err").textContent=j.detail||("Error "+r.status);}};
</script></body></html>"""

TOTP_PAGE = TOTP_PAGE.replace('"/security/', '"%s/' % SEC)

# WebAuthn / passkey step-up page (gateway mode): ensure a browser session, then run navigator.credentials.get()
# against the server's options and POST the assertion to SEC/webauthn/verify. On success the same MFA cookie is
# set and the page reloads. Browser-only (a real authenticator is required); the test suite drives the endpoints
# directly with a software authenticator.
WEBAUTHN_PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Verification required</title>
<style nonce="__N__">body{font-family:system-ui,sans-serif;max-width:24rem;margin:3rem auto;padding:0 1rem}
button{margin-top:1rem;padding:.6rem 1rem}#st{color:#555}</style></head><body>
<h1>Second factor</h1><p id="st">Verifying browser…</p>
<div id="ap" hidden><p>Use your passkey or security key to continue.</p>
<button id="go">Use passkey</button><p id="err" role="alert"></p></div>
<script nonce="__N__">
const $=i=>document.getElementById(i);
const u2b=s=>{s=s.replace(/-/g,"+").replace(/_/g,"/");s+="=".repeat((4-s.length%4)%4);
const r=atob(s),a=new Uint8Array(r.length);for(let i=0;i<r.length;i++)a[i]=r.charCodeAt(i);return a.buffer;};
const b2u=b=>{let s="";const a=new Uint8Array(b);for(const x of a)s+=String.fromCharCode(x);
return btoa(s).replace(/\\+/g,"-").replace(/\\//g,"_").replace(/=+$/,"");};
const lz=b=>{let n=0;for(const x of new Uint8Array(b)){if(x===0){n+=8;continue}return n+Math.clz32(x)-24}return n};
async function solve(c,d){const e=new TextEncoder();
for(let n=0;;n++){if(lz(await crypto.subtle.digest("SHA-256",e.encode(c+":"+n)))>=d)return String(n);}}
let csrf="";
async function start(){
const t=await fetch("/security/csrf");
if(t.ok){const j=await t.json();if(j.csrf){csrf=j.csrf;return;}}
for(let i=0;i<3;i++){
const c=await (await fetch("/security/challenge")).json();
const r=await fetch("/security/verify",{method:"POST",headers:{"Content-Type":"application/json"},
body:JSON.stringify({challenge:c.challenge,nonce:await solve(c.challenge,c.difficulty),env:{wd:navigator.webdriver===true,hl:/Headless/.test(navigator.userAgent)}})});
const j=await r.json();if(r.ok){csrf=j.csrf;return;}if(!j.retry)throw 0;}
throw 0;}
start().then(()=>{$("st").textContent="";$("ap").hidden=false;}).catch(()=>{$("st").textContent="Verification failed.";});
$("go").onclick=async()=>{$("err").textContent="";try{
const o=await (await fetch("/security/webauthn/options")).json();
o.challenge=u2b(o.challenge);
(o.allowCredentials||[]).forEach(c=>c.id=u2b(c.id));
const a=await navigator.credentials.get({publicKey:o});
const body={id:a.id,rawId:b2u(a.rawId),type:a.type,response:{
authenticatorData:b2u(a.response.authenticatorData),clientDataJSON:b2u(a.response.clientDataJSON),
signature:b2u(a.response.signature),userHandle:a.response.userHandle?b2u(a.response.userHandle):null}};
const r=await fetch("/security/webauthn/verify",{method:"POST",
headers:{"Content-Type":"application/json","X-CSRF-Token":csrf},body:JSON.stringify(body)});
if(r.ok){location.reload();}else{const j=await r.json().catch(()=>({}));$("err").textContent=j.detail||("Error "+r.status);}
}catch(e){$("err").textContent="Could not use your authenticator.";}};
</script></body></html>"""

WEBAUTHN_PAGE = WEBAUTHN_PAGE.replace('"/security/', '"%s/' % SEC)


# ---------------------------------------------------------------- access portal (ZTNA app launcher)
_APPS_PAGE = (
    "<!doctype html><html><head><meta charset=utf-8><title>Your applications</title>"
    "<meta name=viewport content='width=device-width,initial-scale=1'>"
    "<style nonce=\"{nonce}\">body{{font:15px/1.5 system-ui,sans-serif;max-width:46rem;margin:3rem auto;"
    "padding:0 1rem;color:#1a1a1a}}h1{{font-size:1.4rem}}.who{{color:#666;font-size:.9rem;margin-bottom:1.5rem}}"
    "ul{{list-style:none;padding:0}}li{{margin:.5rem 0}}a{{display:block;padding:.9rem 1.1rem;border:1px solid "
    "#ddd;border-radius:10px;text-decoration:none;color:inherit}}a:hover{{border-color:#888;background:#fafafa}}"
    ".n{{font-weight:600;display:block}}.d{{color:#666;font-size:.9rem}}.empty{{color:#888}}</style></head>"
    "<body><h1>Your applications</h1><div class=who>Signed in as {who}</div><ul>{rows}</ul></body></html>"
)
_APP_ROW = '<li><a href="{url}"><span class="n">{name}</span><span class="d">{desc}</span></a></li>'


def _entitled(identity):
    """The apps in the catalog whose access requirement this identity satisfies (same engine as per-route policy)."""
    return [a for a in APPS if _policy._satisfies(identity, a.get("require", {}))]


@app.get(SEC + "/apps", include_in_schema=False)
async def apps(request: Request):
    """Identity-aware access portal: show the signed-in user only the applications their identity is entitled to
    reach. JSON with `Accept: application/json`, else an HTML launcher. 404 when no APPS catalog is configured."""
    if not APPS:
        return JSONResponse({"detail": "Not found."}, status_code=404)
    sid = request.scope["state"].get("sid")
    id_tok = cookie_value(request.headers.get("cookie", ""), ID_COOKIE_NAME) or ""
    identity = _policy.identity_of(id_tok, sid) if sid else None
    entitled = _entitled(identity)
    if "application/json" in request.headers.get("accept", ""):
        who = ({"sub": identity.get("sub"), "email": identity.get("email"),
                "groups": identity.get("groups"), "roles": identity.get("roles")} if identity else None)
        return JSONResponse({"identity": who,
                             "apps": [{"name": a["name"], "url": a["url"], "description": a.get("description", "")}
                                      for a in entitled]}, headers={"Cache-Control": "no-store"})
    rows = "".join(_APP_ROW.format(url=_html.escape(a["url"], quote=True), name=_html.escape(a["name"]),
                                   desc=_html.escape(a.get("description", ""))) for a in entitled) \
        or "<li class=empty>No applications available for your account.</li>"
    who = _html.escape((identity or {}).get("email") or (identity or {}).get("sub") or "anonymous")
    return HTMLResponse(_APPS_PAGE.format(nonce=request.scope["state"].get("nonce", ""), who=who, rows=rows),
                        headers={"Cache-Control": "no-store"})


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return HTMLResponse(PAGE.replace("__N__", request.scope["state"]["nonce"]))
