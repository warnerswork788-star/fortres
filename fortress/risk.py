"""Risk-scored continuous friction budget.

Rather than each bot signal flipping an independent binary trigger, this composes the signals Fortress already
has -- browser client-integrity verdict, JA4<->UA mismatch, hosting/blocked ASN, known-bad threat feed, session
presence, and ROUTE SENSITIVITY -- into one score and a friction tier. The point (per the roadmap): keep reads
cheap and reserve the harder challenges for auth/write/export endpoints, so the same "looks automated" signal
costs almost nothing on a low-risk GET but escalates to an appeal-level PoW on a login or export.

Pure and side-effect-free (so it is fully unit-testable); the middleware calls assess() and maps the tier to the
existing friction mechanism. OFF by default (RISK_SCORING); when off, the individual JA4/client-integrity
triggers behave exactly as before. See docs/RISK.md.
"""
from __future__ import annotations

from .config import RISK_ELEVATED, RISK_HIGH
from .helpers import canon, path_under

# Signal weights (points). Tuned so no single soft signal escalates a low-risk read on its own, but a couple of
# signals -- or any signal on a sensitive route -- do. A known-bad feed hit alone is already high.
_W_BOT = 40          # client-integrity scored this client as automation
_W_JA4 = 30          # browser UA but non-browser TLS fingerprint
_W_HOSTING = 15      # source ASN is a hosting/cloud provider (where most bots run)
_W_FEED = 50         # source network is on a known-bad threat feed
_W_NOSESSION = 10    # unauthenticated
_SENS = {"read": 0, "write": 20, "export": 25, "auth": 25}   # route-sensitivity boost


def route_sensitivity(path, method, auth_paths=(), export_paths=()):
    """Classify a request: 'auth' (login/register/MFA), 'export' (bulk-read), 'write' (mutating method), or
    'read'. Pure -- the caller passes the configured path sets."""
    c = canon(path)                     # canonical, so //login can't dodge the auth boost
    if any(path_under(path, a if a.endswith("*") else a + "*", c) for a in auth_paths if a):
        return "auth"
    if any(path_under(path, e if e.endswith("*") else e + "*", c) for e in export_paths if e):
        return "export"
    if (method or "GET").upper() not in ("GET", "HEAD", "OPTIONS"):
        return "write"
    return "read"


def sensitivity_from_config(path, method):
    """route_sensitivity using the configured auth/export path sets (login/register/MFA = auth)."""
    from .config import LOGIN_PATHS, REGISTER_PATHS, RISK_EXPORT_PATHS, TOTP_PATHS
    auth = tuple(LOGIN_PATHS) + tuple(REGISTER_PATHS) + tuple(TOTP_PATHS)
    return route_sensitivity(path, method, auth, RISK_EXPORT_PATHS)


def assess(*, bot=False, ja4_mismatch=False, hosting=False, feed_bad=False, has_session=False,
           sensitivity="read"):
    """Compose the signals into {score, tier, reasons}. tier: high (appeal-level friction), elevated (challenge),
    low (normal flow), ok. A valid session halves the score (an authenticated caller already cleared the gate)."""
    score, reasons = 0, []

    def add(n, why):
        nonlocal score
        if n:
            score += n
            reasons.append(why)

    add(_W_BOT if bot else 0, "client-integrity:bot")
    add(_W_JA4 if ja4_mismatch else 0, "ja4-ua-mismatch")
    add(_W_HOSTING if hosting else 0, "hosting-asn")
    add(_W_FEED if feed_bad else 0, "threat-feed")
    add(_W_NOSESSION if not has_session else 0, "no-session")
    add(_SENS.get(sensitivity, 0), "sensitivity:" + sensitivity)
    if has_session:
        score //= 2       # an authenticated caller is lower risk even if other signals fire

    tier = "high" if score >= RISK_HIGH else "elevated" if score >= RISK_ELEVATED else \
           "low" if score >= RISK_ELEVATED // 2 else "ok"
    return {"score": score, "tier": tier, "reasons": reasons}
