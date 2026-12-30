"""Browser client-integrity signals (optional, off by default).

A small script served to browsers collects passive automation/headless tells (navigator.webdriver, a software
WebGL renderer, missing plugins+languages, a zero-size outer window, a headless UA token, permission anomalies)
and POSTs them back. Fortress SCORES them server-side and, for a likely-automation verdict, RAISES challenge
friction (a harder PoW) for that client's unauthenticated requests -- never a hard block, so a false positive
only costs a tougher puzzle. This is a deliberately heuristic signal (a determined attacker can forge a clean
blob); it only ever ADDS friction and never removes any other defence, so forging "clean" signals merely avoids
the extra puzzle while every other gate still applies, and forging "bad" signals only hurts the sender.

The verdict is stored presence-only (`ci:bot:<ip>`, TTL CLIENT_INTEGRITY_TTL) so it works with the fail-closed
counter store. Config: CLIENT_INTEGRITY (on/off), CLIENT_INTEGRITY_TTL, CLIENT_INTEGRITY_BOT_SCORE. See
docs/CLIENT_INTEGRITY.md.
"""
from __future__ import annotations

from .config import CLIENT_INTEGRITY_BOT_SCORE, CLIENT_INTEGRITY_TTL, SEC
from .stores import store

# The browser collector. Served at <SEC>/ci.js. Keep it dependency-free and defensive (any probe that throws is
# simply omitted -- a thrown probe must never break the host page).
CHALLENGE_JS = (
    "(function(){try{var n=navigator,s=screen,sig={};"
    "sig.wd=!!n.webdriver;"
    "sig.pl=(n.plugins&&n.plugins.length)||0;"
    "sig.lang=(n.languages&&n.languages.length)||0;"
    "sig.hc=n.hardwareConcurrency||0;"
    "sig.ua=(n.userAgent||'');"
    "sig.plat=(n.platform||'');"
    "sig.ow=(window.outerWidth||0);sig.oh=(window.outerHeight||0);"
    "sig.sw=(s&&s.width)||0;sig.sh=(s&&s.height)||0;"
    "sig.ch=!!window.chrome;"
    "try{var c=document.createElement('canvas'),gl=c.getContext('webgl')||c.getContext('experimental-webgl');"
    "if(gl){var dbg=gl.getExtension('WEBGL_debug_renderer_info');"
    "sig.gl=dbg?String(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL)):'';}else{sig.gl='none';}}catch(e){sig.gl='';}"
    "try{sig.perm=(typeof Notification!=='undefined')?Notification.permission:'';}catch(e){sig.perm='';}"
    "var x=new XMLHttpRequest();x.open('POST','" + SEC + "/ci',true);"
    "x.setRequestHeader('Content-Type','application/json');"
    "x.send(JSON.stringify(sig));}catch(e){}})();"
)


BEACONS = 0                     # signal blobs received since start (selfcheck signal)


def score(sig: dict) -> tuple[int, list[str]]:
    """Pure heuristic scorer: a signal blob -> (suspicion score, reasons). Higher = more bot-like. No I/O, so it
    is fully unit-testable without a browser."""
    pts, why = 0, []

    def add(n, reason):
        nonlocal pts
        pts += n
        why.append(reason)

    ua = str(sig.get("ua", "")).lower()
    gl = str(sig.get("gl", "")).lower()
    if sig.get("wd") is True:
        add(50, "navigator.webdriver")
    if "headless" in ua:
        add(40, "headless UA token")
    if any(t in gl for t in ("swiftshader", "llvmpipe", "software", "mesa offscreen")):
        add(30, "software WebGL renderer")
    if gl == "none":
        add(15, "no WebGL")
    try:
        if int(sig.get("pl", 0)) == 0 and int(sig.get("lang", 0)) == 0:
            add(15, "no plugins and no languages")
    except (TypeError, ValueError):
        pass
    try:
        if int(sig.get("ow", 0)) == 0 or int(sig.get("oh", 0)) == 0:
            add(20, "zero-size outer window")
    except (TypeError, ValueError):
        pass
    if "chrome" in ua and sig.get("ch") is False:
        add(10, "Chrome UA without window.chrome")
    try:
        if int(sig.get("hc", 0)) == 0:
            add(5, "no hardwareConcurrency")
    except (TypeError, ValueError):
        pass
    return pts, why


def verdict(pts: int) -> str:
    """bot | suspect | ok, by the configured bot threshold (suspect is half of it)."""
    if pts >= CLIENT_INTEGRITY_BOT_SCORE:
        return "bot"
    if pts >= CLIENT_INTEGRITY_BOT_SCORE // 2:
        return "suspect"
    return "ok"


def _key(ip: str) -> str:
    return "ci:bot:" + (ip or "?")


async def record(sig: dict, ip: str) -> dict:
    """Score a posted blob and, for a 'bot' verdict, flag the client (presence key, TTL). Returns the server-side
    verdict for logging/metrics (the client is NOT told, so the response can't be used to tune evasion)."""
    global BEACONS
    BEACONS += 1                        # selfcheck: still 0 long after enabling => collector not on your pages
    pts, why = score(sig if isinstance(sig, dict) else {})
    v = verdict(pts)
    if v == "bot":
        await store.set(_key(ip), CLIENT_INTEGRITY_TTL)
    return {"score": pts, "verdict": v, "reasons": why}


async def is_flagged(ip: str) -> bool:
    """True when this client was scored as automation within the TTL. Fail-open on store error (never a 500)."""
    try:
        return await store.exists(_key(ip))
    except Exception:   # noqa: BLE001 - a store blip must not block or crash the request path
        return False
