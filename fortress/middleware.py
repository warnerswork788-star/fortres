"""Fortress: middleware. Part of the fortress package; see fortress_app.py for the documentation."""
from __future__ import annotations
import asyncio
import collections
import hashlib
import hmac
import logging
import re
import secrets
import time
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from starlette.datastructures import MutableHeaders
from urllib.parse import unquote, urlsplit
from .config import (ADMIN_PATH, AI_GATEWAY_PATH, AI_GATEWAY_TOKEN, AUTHZ_PATH, AUTHZ_TOKEN, METER_PATH, METER_TOKEN, SCIM_PATH, ALLOWED_HOSTS, ALLOWED_METHODS, APPEAL_PATHS, AUTH_RATE_MAX, BODY_TIMEOUT, CL_RE,
    COOKIE_NAME, CTRL, FAIL_OPEN, FORCED_RATE_MAX, FORWARD_AUTH, GATEWAY, GATEWAY_MAX_BODY, GATEWAY_METHODS, SHADOW_MODE,
    GATEWAY_SECRET, GLOBAL_RATE_MAX, HEALTH, HONEYPOTS, HONEY_PREFIXES, MAX_BODY, MAX_HEADER_BYTES, MAX_URL_BYTES,
    METRICS_PATH, MULTI_TENANT, NO_DUPLICATES, OVERLOAD_CEILING, OVERLOAD_IP_MAX, PUBLIC, RATE_LIMIT_MAX, RATE_LIMIT_WINDOW, READY, SEC,
    SESSION_NAV_BUDGET, SESSION_NAV_MAX, SESSION_RATE_MAX, SESSION_TTL, SOFT_LIMIT, SOFT_TTL, STRIKE_LIMIT, JA4_UA_CHECK,
    CLIENT_INTEGRITY, RISK_SCORING, AI_SCRAPER_POLICY, AI_SCRAPER_UAS, AI_SCRAPER_RATE, AI_SCRAPER_TARPIT,
    TRUST_UNIX, WS_PER_IP, WS_PER_SESSION, MFA_COOKIE_NAME, ID_COOKIE_NAME, DPOP_COOKIE, log)
from .observability import (METRICS, METRICS_TOKEN, _gauges, record_verdict, security_event, store_down)


def _shadow(verdict, path, method):
    """Audit-only mode: if SHADOW_MODE is on, turn an ACCESS decision (challenge / MFA-SSO step-up / 401 / 403 /
    429) into "log what we'd do, then allow" (return None). Protocol-integrity verdicts (malformed/smuggling 400,
    unavailable 503) are always enforced. No-op when SHADOW_MODE is off or there is no verdict."""
    if not SHADOW_MODE or not verdict:
        return verdict
    code = verdict[0]
    if code in (400, 503):
        return verdict                                  # never pass a malformed request or serve with a dead store
    METRICS.inc("fortress_shadow_allowed_total", verdict=str(code))
    security_event("shadow", logging.INFO, "shadow: would block %s %s", method, path,
                   method=method, path=path, would=str(code))
    return None                                         # allow through (the request reaches the app, logged)
from .stores import (StoreDown, store)
from . import redact as _redact
from .acl import (ACL, ADMIN_NETWORKS, ADMIN_TOKEN, SCIM_TOKEN)
from .feeds import Feeds
from .helpers import (BAN_CACHE, _b, _trusted, cache_ban, canon_views, overlong, check_session, client_addr, client_ip, cookie_value,
    forced_request, hostname, mfa_ok, parse_headers, security_headers, strike, suspicious)
from . import totp as _totp
from . import webauthn as _webauthn
from . import oidc as _oidc
from . import policy as _policy
from . import cae as _cae
from . import dpop as _dpop
from . import scim as _scim
from . import tracing as _tracing
from . import fingerprint as _fingerprint
from . import client_integrity as _client_integrity
from . import risk as _risk
from . import crawlers as _crawlers
from .crawlers import (crawler_claim, verified_crawler)
from . import agents as _agents
from .authz import authz as _authz
from .usage_api import meter as _meter
from .ai_gateway import ai as _ai
from .gateway import (GATE_PAGE, UpstreamBroke, _is_open, verified_value, _ws_open, foreign_ws_origin, gate_page, proxy, ws_relay)
from .admin_api import (_in_nets, admin)
from . import apikeys
from .networks import NET_RATE_MAX, NET_SESSION_MAX, network_of, owner_verdict
from . import tenancy
from . import metering

ENVOY_PREFIX = SEC + "/auth"            # Envoy's ext_authz path_prefix: /.fortress/auth + the visitor's path
# Set by GuardedH11Protocol when it serves a connection; without it the first request logs a slowloris warning.
_protocol = {"guarded": False, "warned": False}
class SlowBody(BaseException):
    """Request body stalled for longer than BODY_TIMEOUT (slow-body / slowloris attack)."""

class TooLarge(BaseException):
    """BaseException on purpose: route-level `except Exception` must not swallow the body-size limit."""

class Fortress:
    def __init__(self, app):
        self.app = app

    async def gate(self, ip, path, method, h, dup, ctx):
        """Return (status, detail[, retry_after]) to reject, or None to allow."""
        forced = forced_request(h)
        now = time.time()
        ua = h.get("user-agent", "")
        # Classify what we FORWARD, not what the ASGI server pre-decoded. The server turns %2f into '/' in `path`
        # before the gate sees it, which splits a `;`-matrix segment that hides an encoded slash -- so a servlet
        # (Tomcat/Jetty) stripping that whole segment from the RAW bytes routes /;x=1%2f.;/admin to /admin while
        # canon(path) sees /%2e/admin. EVERY path-based security decision (policy, SSO, DPoP, step-up, risk,
        # honeypot, MFA-required) therefore classifies the RAW request target via cpath; canon() fully decodes
        # it, so a path without this trick is unchanged. (login/register matching does the same in gateway.py.)
        cpath = ctx["raw"].decode("latin-1", "replace") if ctx.get("raw") else path

        async def S(aw, default):
            """Store call. With FAIL_OPEN only counters/bans are skipped on an outage;
            stateless checks (Host, honeypot, auth, CSRF) are ALWAYS enforced."""
            try:
                return await aw
            except StoreDown:
                if FAIL_OPEN:
                    return default
                raise

        # 0. identity. A valid session cookie is its own identity: its offences, bans and rate limits
        #    belong to it, so people sharing an office/carrier IP can't ban or throttle each other.
        #    A request a hostile page could have forced is NEVER authenticated by the cookie (SameSite=Strict
        #    still sends it from sibling subdomains), so it can't act as the visitor or spend their limits.
        token = None if forced else cookie_value(h.get("cookie", ""), COOKIE_NAME)
        sid = None
        if token and check_session(token, ua, ip, None):
            sid = hashlib.sha256(_b(token)).hexdigest()[:16]
        who = "s:" + sid if sid else ip
        minting = path in (SEC + "/challenge", SEC + "/verify")   # banned IPs mint only via a harder "appeal" PoW

        async def hit(weight, reason):
            if forced:   # forced requests earn a short throttle, never a ban (so hostile pages can't ban visitors)
                n = await S(store.incr("soft:" + ip, SOFT_TTL), 0)
                if n >= SOFT_LIMIT:
                    await S(store.set("tp:" + ip, SOFT_TTL), None)
                log.info("soft hit ip=%s n=%s reason=%s", ip, n, reason)
            else:
                await S(strike(ip, weight, reason, path, who), None)

        # Gateway: everything outside the gate's own endpoints is forwarded to your app.
        upstream = ctx.get("upstream", False)
        open_path = ctx.get("open", False)
        # A TOTP-protected path ALWAYS needs the second factor. It is never treated as open, never reachable with
        # an API key, and never skipped for an allowlisted IP: those are machine/network bypasses, while MFA is a
        # per-person human factor. Forcing open_path off here (and gating the API-key / allowlist shortcuts on
        # `not mfa_path` below) routes the request through the normal session + MFA check, so the requirement
        # can't be dodged by also listing the path as open, under an API key, or from an allowlisted address.
        mfa_path = upstream and ((_totp.enabled() and _totp.required(cpath))
                                 or (_webauthn.enabled() and _webauthn.required(cpath)))
        if mfa_path:
            open_path = False
        nav = method in ("GET", "HEAD") and (h.get("sec-fetch-mode") == "navigate" or (
            "sec-fetch-mode" not in h and "text/html" in h.get("accept", "")))
        body_max = GATEWAY_MAX_BODY if upstream else MAX_BODY

        # 1. stateless checks (no store access)
        if h.get("host") and not hostname(h["host"]):
            return 400, "Bad request."          # not a uri-host[:port]: refused, never forwarded as X-Forwarded-Host
        if ALLOWED_HOSTS and hostname(h.get("host", "")) not in ALLOWED_HOSTS:
            return 400, "Bad request."
        if dup & NO_DUPLICATES or CTRL.search(path):
            # Duplicate Content-Length / Transfer-Encoding is a framing ambiguity: close the connection on reject
            # (see the Transfer-Encoding check below) so no trailing bytes are ever parsed as a second request.
            if dup & {"transfer-encoding", "content-length"}:
                ctx["close"] = True
            return 400, "Bad request."
        te = h.get("transfer-encoding")
        if te is not None and (te.strip().lower() != "chunked" or "content-length" in h):
            # CL+TE together (or a non-chunked TE) is the classic request-smuggling signal. Reject AND close the
            # connection (ctx["close"]): the body framing was ambiguous, so any bytes after it must NOT be parsed
            # as a pipelined next request on this keep-alive connection (RFC 9112 6.1). Fortress is the edge
            # parser and never forwards such a request, so this can't desync the backend; closing also removes
            # the ambiguity entirely if any other proxy is ever placed in front.
            ctx["close"] = True
            return 400, "Bad request."          # CL+TE together is the classic request-smuggling signal
        # Request shape is checked BEFORE any counter moves: a form/text-plain POST that a hostile page can send
        # without CORS (even from browsers with no Sec-Fetch headers) is refused here at zero cost to the visitor.
        if method not in (GATEWAY_METHODS if upstream else ALLOWED_METHODS):
            return 405, "Method not allowed."
        cl = h.get("content-length", "0")
        if not CL_RE.fullmatch(cl):
            return 400, "Bad request."
        if int(cl) > body_max:
            return 413, "Payload too large."
        if (not upstream and method == "POST"
                and h.get("content-type", "").split(";")[0].strip().lower() != "application/json"):
            return 415, "JSON only."
        # Every legitimate state-changing request is same-origin. A cross-site/same-site one is refused BEFORE any
        # counter moves, so a hostile page can neither forge actions (CSRF) nor exhaust the visitor's limiters.
        # Open gateway paths (webhooks, public APIs) are meant for other origins and machine clients.
        if forced and method not in ("GET", "HEAD") and not open_path:
            return 403, "Cross-site request refused."
        # Admin lists: blocked addresses are refused outright; allowlisted ones (your own machines) skip the
        # check, bans and limits but still had to pass every stateless check above.
        # Lists are matched against the exact address: `ip` collapses IPv6 to its /64 (for bans and limits).
        exact = ctx.get("addr") or ip
        acl = await ACL.match(exact)
        if acl == "block":
            return 403, "Access denied."
        if acl != "allow" and Feeds.blocked(exact):   # known-bad networks (BLOCKLIST_URLS); your allowlist wins
            return 403, "Access denied."
        if acl != "allow" and owner_verdict(exact) == "block":     # BLOCK_ASNS
            return 403, "Access denied."
        if acl == "allow" and (upstream or path in PUBLIC) and not mfa_path:
            ctx["allowlisted"] = True
            return None
        # Apps and scripts (API_KEYS): their own identity, limits and bans instead of the browser check. A hostile
        # page can't add this header to a cross-site request without the browser asking your site first (CORS).
        if upstream and apikeys.KEYS and not forced and apikeys.HEADER in h and not mfa_path:
            return await self.api_client(h[apikeys.HEADER], ip, path, h, ctx, now, S)
        # Banned session: always refused. Banned IP without a session: only the appeal paths, so a visitor banned
        # by mistake (e.g. framed by a hostile page in an old browser) can recover by solving a harder PoW.
        if sid and BAN_CACHE.get(who, 0) > now:
            return 403, "Access denied."
        if not sid and BAN_CACHE.get(ip, 0) > now and path not in APPEAL_PATHS and not (upstream and nav):
            return 403, "Access denied."

        # 2. ONE store round trip for everything this request needs
        public = (path in PUBLIC and path not in (HEALTH, READY)) or open_path or (upstream and not sid)
        W = RATE_LIMIT_WINDOW
        b = int(now // W)
        if forced:                      # hostile pages burn only their own small bucket, never the visitor's
            rkey, rmax = "rf", FORCED_RATE_MAX
        elif sid:                       # per-session limits do the real work; this per-IP cap only stops session farms
            rkey, rmax = "ra", RATE_LIMIT_MAX * 10
        else:
            rkey, rmax = "rl", RATE_LIMIT_MAX
        ops, ix = [], {}

        def add(name, op):
            ix[name] = len(ops)
            ops.append(op)

        add("ban_who", ("x", "ban:" + who))
        add("ban_ip", ("x", "ban:" + ip))
        add("tp", ("x", "tp:" + ip))
        add("rl_cur", ("i", "%s:%s:%d" % (rkey, ip, b), 2 * W, 1))
        add("rl_prev", ("g", "%s:%s:%d" % (rkey, ip, b - 1)))
        net = network_of(exact)         # neighbours of this address: many rented addresses, one network
        if net and not sid:
            add("ban_net", ("x", "ban:net:" + net))
            if rkey == "rl":
                add("rn", ("i", "rn:%s:%d" % (net, b), 2 * W, 1))
                add("rn_prev", ("g", "rn:%s:%d" % (net, b - 1)))
        if public:
            add("gl", ("i", "gl:%d" % int(now), 3, 1))
            add("gl_prev", ("g", "gl:%d" % (int(now) - 1)))
            add("ok", ("x", "ok:" + ip))
            if not forced:              # forced traffic can't use up the visitor's overload share
                add("ov", ("i", "ov:%s:%d" % (ip, b), 2 * W, 1))
                add("ov_prev", ("g", "ov:%s:%d" % (ip, b - 1)))
        # Only real verification attempts (same-origin JSON POSTs, which no other site can send) count here.
        # Challenge GETs are free to serve and can be embedded by any page, so they never touch this counter.
        if path == SEC + "/verify" and method == "POST" and not forced:
            add("rs", ("i", "rs:%s:%d" % (ip, int(now // 60)), 120, 1))
            add("rs_prev", ("g", "rs:%s:%d" % (ip, int(now // 60) - 1)))
            if net:
                add("sn", ("i", "sn:%s:%d" % (net, int(now // 60)), 120, 1))
                add("sn_prev", ("g", "sn:%s:%d" % (net, int(now // 60) - 1)))
        if sid and upstream and nav:    # page loads: pace (people read pages) and budget (re-verify)
            add("nv", ("i", "nv:%s:%d" % (sid, int(now // 60)), 120, 1))
            add("nv_prev", ("g", "nv:%s:%d" % (sid, int(now // 60) - 1)))
            add("nb", ("i", "nb:" + sid, SESSION_TTL + 60, 1))
        if sid:                         # per-session cap on EVERY path, public pages included
            add("rt", ("i", "rt:%s:%d" % (sid, int(now // 60)), 120, 1))
            add("rt_prev", ("g", "rt:%s:%d" % (sid, int(now // 60) - 1)))
            add("rev", ("x", "rev:" + sid))         # logged out (revoked) sessions
        vals = await S(store.multi(ops), [False if o[0] == "x" else 0 for o in ops])
        g = lambda name, d=0: vals[ix[name]] if name in ix else d

        if sid and g("rev", False):     # revoked by logout: from here on the request is anonymous
            sid, token, who = None, None, ip
            # The ops above were built for a session (no network ban/limit, a 10x per-IP bucket). Re-fetch the
            # anonymous counters so a logged-out cookie can't skip the network ban, the per-network rate limit or
            # the overload share. One extra round trip, only for the rare revoked cookie.
            rkey, rmax = "rl", RATE_LIMIT_MAX
            public = (path in PUBLIC and path not in (HEALTH, READY)) or open_path or upstream
            ops2, ix2 = [], {}

            def add2(name, op):
                ix2[name] = len(ops2)
                ops2.append(op)
            add2("rl_cur", ("i", "rl:%s:%d" % (ip, b), 2 * W, 1))
            add2("rl_prev", ("g", "rl:%s:%d" % (ip, b - 1)))
            if net:
                add2("ban_net", ("x", "ban:net:" + net))
                add2("rn", ("i", "rn:%s:%d" % (net, b), 2 * W, 1))
                add2("rn_prev", ("g", "rn:%s:%d" % (net, b - 1)))
            if public:
                add2("gl", ("i", "gl:%d" % int(now), 3, 1))
                add2("gl_prev", ("g", "gl:%d" % (int(now) - 1)))
                add2("ok", ("x", "ok:" + ip))
                add2("ov", ("i", "ov:%s:%d" % (ip, b), 2 * W, 1))
                add2("ov_prev", ("g", "ov:%s:%d" % (ip, b - 1)))
            vals2 = await S(store.multi(ops2), [False if o[0] == "x" else 0 for o in ops2])
            base = len(vals)
            vals = vals + vals2
            for k, i in ix2.items():
                ix[k] = base + i          # the anonymous values now win over the session ones

        if sid and g("ban_who", False):
            cache_ban(who)
            return 403, "Access denied."
        # A banned network is treated like a banned address: no new sessions except through the harder appeal.
        if (g("ban_ip", False) or g("ban_net", False)) and (not sid or minting):
            cache_ban(ip)
            if upstream and nav and not sid:
                ctx["appeal"] = True
                return ("challenge",)  # the verification page; its challenge will be the harder appeal one
            if path not in APPEAL_PATHS:
                return 403, "Access denied."
            ctx["appeal"] = True        # challenge/verify will demand APPEAL_BITS more work
        if g("tp", False) and forced:     # throttle applies to forced requests only; the visitor's own traffic is unaffected
            return 429, "Too many requests.", SOFT_TTL

        # JA4<->UA consistency: a browser User-Agent whose TLS fingerprint isn't a browser's (headless Python/Go/
        # curl) gets the HARDER (appeal-level) challenge -- friction, never a block, so a false positive only
        # costs a tougher puzzle. Needs the terminator to pass the client JA4 in JA4_HEADER.
        # Risk-scored friction budget (opt-in): compose the soft signals + route sensitivity into one tier, so a
        # read stays cheap but auth/write/export with bot/JA4/hosting/feed signals escalates to appeal-level PoW.
        if RISK_SCORING and not sid:
            mm = bool(JA4_UA_CHECK and _fingerprint.ja4_ua_mismatch(h, _fingerprint.attested_ja4(h)))
            bot = bool(CLIENT_INTEGRITY and await _client_integrity.is_flagged(ip))
            if mm:
                METRICS.inc("fortress_ja4_ua_mismatch_total")
            if bot:
                METRICS.inc("fortress_client_integrity_bot_total")
            a = _risk.assess(bot=bot, ja4_mismatch=mm, hosting=(owner_verdict(exact) == "hosting"),
                             feed_bad=bool(Feeds.blocked(exact)), has_session=False,
                             sensitivity=_risk.sensitivity_from_config(cpath, method))
            METRICS.inc("fortress_risk_tier_total", tier=a["tier"])
            if a["tier"] == "high":
                ctx["appeal"] = True
        elif not sid:
            if JA4_UA_CHECK and _fingerprint.ja4_ua_mismatch(h, _fingerprint.attested_ja4(h)):
                ctx["appeal"] = True
                METRICS.inc("fortress_ja4_ua_mismatch_total")
            # Browser client-integrity: a client the JS collector scored as automation gets the HARDER
            # (appeal-level) challenge for its unauthenticated requests -- friction, never a block.
            if CLIENT_INTEGRITY and await _client_integrity.is_flagged(ip):
                ctx["appeal"] = True
                METRICS.inc("fortress_client_integrity_bot_total")

        if any(p in HONEYPOTS or p.startswith(HONEY_PREFIXES) for p in canon_views(cpath)):
            await hit(STRIKE_LIMIT, "honeypot")
            return 404, "Not found."

        # sliding-window estimate: no 2x burst at window boundaries
        if g("rl_prev") * (1 - (now % W) / W) + g("rl_cur") > rmax:
            await hit(1, "rate-limit")
            return 429, "Too many requests."
        # Per network: refused, never a strike (the network may be shared with people who did nothing wrong).
        if g("rn_prev") * (1 - (now % W) / W) + g("rn") > NET_RATE_MAX:
            return 429, "Too many requests."

        # fair load shedding: when overloaded, every unknown IP gets a small fixed share instead of
        # everyone being locked out. IPs that completed verification recently keep full service.
        # Sliding estimate here too: a per-second count restarts at zero each second, so a flood would let the
        # first requests of every second through as if there were no overload.
        gl = g("gl_prev") * (1 - now % 1) + g("gl") if public else 0
        if public and gl > GLOBAL_RATE_MAX and not g("ok", False):
            if forced or gl > OVERLOAD_CEILING * GLOBAL_RATE_MAX or g("ov_prev") * (1 - (now % W) / W) + g("ov") > OVERLOAD_IP_MAX:
                return 503, "Busy, retry shortly.", 5

        # Sliding window: with fixed minutes a bot timing the boundary could mint 2x AUTH_RATE_MAX sessions.
        if g("rs_prev") * (1 - (now % 60) / 60) + g("rs") > AUTH_RATE_MAX:
            await hit(1, "auth-rate-limit")
            return 429, "Too many requests."
        if g("sn_prev") * (1 - (now % 60) / 60) + g("sn") > NET_SESSION_MAX:
            return 429, "Too many requests."

        # Defense in depth only. Real protection = validation + parameterized queries.
        if suspicious(path) or suspicious(h.get("x-query", "")):
            await hit(3, "suspicious-pattern")
            return 400, "Bad request."

        # Governed agents (AI crawlers, partner automation, LLM agents): a first-class IDENTITY with a budget, not
        # an anonymous request to block. A valid passport or a registry UA match yields an agent id that policy /
        # logging / metering can see and that is metered against a per-agent daily budget. A recognised, in-budget
        # agent is governed here and skips the block-or-limit scraper handling below; an unknown self-identifying
        # scraper falls through to AI_SCRAPER_POLICY.
        if _agents.enabled() and path not in (HEALTH, READY):
            _agent, _how = _agents.identify(h, ua)
            if _agent:
                ctx["agent"] = _agent
                if await _agents.over_budget(_agent):
                    METRICS.inc("fortress_agent_total", agent=_agent, action="budget")
                    return 429, "Agent budget exceeded.", 3600
                METRICS.inc("fortress_agent_total", agent=_agent, action="ok")

        # AI training / RAG scrapers: a distinct, self-identifying policy class (not verified search, not generic
        # bots). Govern on their own terms -- allow / rate-limit / tarpit / block -- per AI_SCRAPER_POLICY.
        if AI_SCRAPER_POLICY != "off" and not ctx.get("agent") and path not in (HEALTH, READY):
            ai = _crawlers.ai_scraper_claim(ua, AI_SCRAPER_UAS)
            if ai:
                ctx["ai_scraper"] = ai
                if AI_SCRAPER_POLICY == "block":
                    METRICS.inc("fortress_ai_scraper_total", name=ai, action="block")
                    return 403, "Automated AI access not permitted."
                if AI_SCRAPER_POLICY == "limit":
                    if await S(store.incr("ai:%s:%s" % (ai, ip), 60), 0) > AI_SCRAPER_RATE:
                        METRICS.inc("fortress_ai_scraper_total", name=ai, action="limit")
                        return 429, "Rate limit (AI scraper).", 60
                elif AI_SCRAPER_POLICY == "tarpit":
                    METRICS.inc("fortress_ai_scraper_total", name=ai, action="tarpit")
                    await asyncio.sleep(AI_SCRAPER_TARPIT)
                else:   # allow = observe: classified + counted, but still gated (a UA-only pass is spoofable)
                    METRICS.inc("fortress_ai_scraper_total", name=ai, action="allow")

        if path not in PUBLIC and not open_path:
            # Your app's own forms can't send our CSRF header; there, forced requests are refused above instead.
            csrf = h.get("x-csrf-token", "") if method == "POST" and not upstream else None
            if not sid or not check_session(token, ua, ip, csrf):
                if upstream and method in ("GET", "HEAD") and crawler_claim(ua):
                    bot = await verified_crawler(ctx.get("addr"), ua)
                    if bot:             # a real search engine: may read pages, nothing else
                        ctx["crawler"] = bot
                        return None
                if upstream:            # a first visit or an expired session is normal for a website: no strike
                    if nav and _oidc.enabled() and _oidc.required(cpath):
                        try:
                            return ("redirect", await _oidc.authorize_url(path))
                        except Exception:
                            log.warning("oidc: could not build authorize URL")
                            return 503, "Login temporarily unavailable."
                    if nav:
                        return ("challenge",)
                    return 401, "Clearance required."
                await hit(1, "no-clearance")
                return 401, "Clearance required."
            ctx["sid"] = sid
        # Second factor: a valid session alone is not enough for a TOTP-protected app path -- require a valid,
        # session-bound MFA cookie (minted at SEC/totp after a correct code). The gate's own endpoints are never
        # `upstream`, so the step-up page and its verify stay reachable while the app path is held back.
        if sid and upstream:
            _totp_req = _totp.enabled() and _totp.required(cpath)
            _wa_req = _webauthn.enabled() and _webauthn.required(cpath)
            if _totp_req or _wa_req:
                mfa = cookie_value(h.get("cookie", ""), MFA_COOKIE_NAME)
                if not (mfa and mfa_ok(mfa, sid)):
                    # Both factors mint the same session-bound MFA cookie, so either satisfies the gate. Offer the
                    # WebAuthn step-up page when this path requires WebAuthn; otherwise the TOTP page.
                    return ("webauthn",) if _wa_req else ("totp",)
        # Authorization policy (ZTNA): does THIS identity get to reach THIS path+method? Identity comes from the
        # session-bound OIDC identity cookie; an anonymous (or non-SSO) visitor has none and can satisfy only
        # rules that ask for nothing. Runs on app paths once the visitor is past the session/second-factor gates.
        _identity = None
        if sid and upstream and (_policy.enabled() or _cae.enabled()):
            _identity = _policy.identity_of(cookie_value(h.get("cookie", ""), ID_COOKIE_NAME), sid)
        # Continuous Access Evaluation: if the IdP revoked this subject (CAE/SSF fan-out), evict the session NOW
        # -- every instance sees the shared revocation within seconds -- instead of waiting out the cookie TTL.
        if _identity and _cae.enabled() and await _cae.is_revoked(_identity.get("sub"), _identity.get("email")):
            await S(store.set("rev:" + sid, SESSION_TTL + 60), None)   # also kill this session id locally
            return ("challenge",) if nav else (401, "Session revoked; sign in again.")
        # CAE step-up: a high-sensitivity route demands a FRESH identity. If the OIDC identity is older than the
        # freshness budget, force a re-trip to the IdP (which re-reflects current claims / any revocation) -- so a
        # claims change is bounded to CAE_FRESH_SECONDS here, not the cookie TTL.
        if _identity and _cae.enabled() and _cae.needs_stepup(cpath) and not _cae.fresh(_identity):
            METRICS.inc("fortress_cae_stepup_total")
            if nav and _oidc.enabled():
                try:
                    return ("redirect", await _oidc.authorize_url(path))
                except Exception:          # noqa: BLE001 - IdP unreachable: refuse rather than serve stale
                    log.warning("cae step-up: could not build authorize URL")
            return 401, "Re-verification required for this resource."
        # DPoP (RFC 9449) sender-constraint: on a protected path, require a valid proof-of-possession and bind
        # the session to the client's key, so a stolen cookie is useless from another machine.
        if upstream and _dpop.required(cpath):
            try:
                _jkt = await _dpop.verify(method, path, h, store)
            except _dpop.DpopError as e:
                log.info("dpop refused %s %s: %s", method, _redact.text(path), e)
                return 401, "DPoP proof of possession required."
            if sid:
                # One key per session, enforced server-side: a thief can't drop the binding cookie (or bring one
                # minted for another session) to get the stolen session re-bound to their own key.
                try:
                    _ok, _new_bind = await _dpop.check_binding(
                        sid, _jkt, cookie_value(h.get("cookie", ""), DPOP_COOKIE), store)
                except StoreDown:
                    log.error("dpop binding check unavailable: store down -- refusing")
                    return 401, "DPoP proof of possession required."   # fail closed, like the jti replay guard
                if not _ok:
                    log.info("dpop key mismatch on %s %s", method, _redact.text(path))
                    return 401, "DPoP key mismatch; sign in again."
                if _new_bind:
                    ctx["dpop_bind"] = _new_bind              # first protected request: bind on the response
        if upstream and _policy.enabled():
            identity = _identity
            allow, why = _policy.decide(cpath, method, identity)
            if not allow:
                log.info("policy denied %s %s (%s)", method, _redact.text(path), why)
                return 403, "Forbidden."
            if why.startswith("shadow:"):      # a shadow (audit-only) rule would have denied: log + count, allow
                METRICS.inc("fortress_shadow_rule_total", rule=why[len("shadow:rule:"):])
                security_event("shadow", logging.INFO, "shadow rule would block %s %s", method, path,
                               method=method, path=path, rule=why[len("shadow:rule:"):], would="403")
        # One solved challenge must not be shareable across a botnet: cap per session, on every path.
        # Sliding window (like the per-IP limit): no double allowance around a minute boundary.
        if sid and g("rt_prev") * (1 - (now % 60) / 60) + g("rt") > SESSION_RATE_MAX:
            await hit(1, "session-rate-limit")
            return 429, "Too many requests."
        if sid and g("nb") > SESSION_NAV_BUDGET:   # long-running sessions (scrapers) must solve a new check
            await S(store.set("rev:" + sid, SESSION_TTL + 60), None)
            return ("challenge",)
        if sid and g("nv_prev") * (1 - (now % 60) / 60) + g("nv") > SESSION_NAV_MAX:
            await hit(1, "page-rate")
            return 429, "Too many pages too fast. Wait a minute.", 60
        if sid:
            ctx["sid"] = sid            # verified, not revoked, not forced: public routes may rely on it too
        return None

    async def api_client(self, key, ip, path, h, ctx, now, S):
        """A request carrying an API key: judged as that client, not as a browser visitor."""
        name = apikeys.client_name(key)
        cpath = ctx["raw"].decode("latin-1", "replace") if ctx.get("raw") else path   # classify the forwarded target
        if name is None or not apikeys.path_allowed(path, ctx.get("raw")):
            if BAN_CACHE.get(ip, 0) > now:
                return 403, "Access denied."
            await S(strike(ip, 2, "bad-api-key", path), None)     # guessing keys is an offence
            return 401, "Invalid API key."
        who = "k:" + name
        if BAN_CACHE.get(who, 0) > now:
            return 403, "Access denied."
        m = int(now // 60)
        vals = await S(store.multi([("x", "ban:" + who), ("i", "ak:%s:%d" % (name, m), 120, 1),
                                    ("g", "ak:%s:%d" % (name, m - 1))]), [False, 0, 0])
        if vals[0]:
            cache_ban(who)
            return 403, "Access denied."
        if any(p in HONEYPOTS or p.startswith(HONEY_PREFIXES) for p in canon_views(cpath)):
            await S(strike(ip, STRIKE_LIMIT, "honeypot", path, who), None)
            return 404, "Not found."
        if vals[2] * (1 - (now % 60) / 60) + vals[1] > apikeys.RATE_MAX:
            await S(strike(ip, 1, "key-rate-limit", path, who), None)
            return 429, "Too many requests.", 60
        if suspicious(path) or suspicious(h.get("x-query", "")):
            await S(strike(ip, 3, "suspicious-pattern", path, who), None)
            return 400, "Bad request."
        ctx["api_key"] = name
        return None

    async def forward_auth(self, scope, send):
        """Judge the request your proxy describes. 200 = let it through; anything else = your proxy refuses it.
        nginx's auth_request only understands 2xx/401/403, so for nginx every refusal is 401 (show the check page)
        or 403, and the real reason is in X-Fortress-Status."""
        nginx = FORWARD_AUTH == "nginx"

        async def answer(status, detail=None, headers=None, retry=None):
            hdrs = dict(headers or {})
            if retry:
                hdrs["Retry-After"] = str(retry)
            if status != 200:
                hdrs["X-Fortress-Status"] = str(status)
                if nginx and status not in (401, 403):
                    status = 403
            if status == 200 or (nginx and status in (401, 403)):
                await PlainTextResponse("", status_code=status, headers=hdrs)(scope, None, send)
            else:
                await JSONResponse({"detail": detail}, status_code=status, headers=hdrs)(scope, None, send)

        peer = (scope.get("client") or ("",))[0]
        if not (_trusted(peer) if peer else TRUST_UNIX):
            log.error("forward-auth request from %r refused: not in TRUSTED_PROXIES", peer)
            record_verdict(403)
            return await answer(403, "Forbidden.")
        # Envoy (ext_authz) describes the request by itself: same method, path after /.fortress/auth. Any description
        # header is then a client's.
        names = {"nginx": ("x-original-uri", "x-original-url", "x-original-method"), "envoy": (),
                 "traefik": ("x-forwarded-uri", "x-forwarded-method"), "caddy": ("x-forwarded-uri", "x-forwarded-method")}
        mine = set(names[FORWARD_AUTH])
        theirs = {"x-original-uri", "x-original-url", "x-original-method", "x-forwarded-uri", "x-forwarded-method"} - mine
        seen = collections.Counter(k.decode("latin1").lower() for k, _ in scope["headers"])
        hv = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope["headers"]}
        # Another proxy's description, or two copies of one, can only come from a client trying to choose which
        # request gets judged (e.g. claiming an open webhook path while really asking for /admin).
        if any(seen[n] for n in theirs) or any(seen[n] > 1 for n in mine | {"x-forwarded-host"}):
            log.warning("forward-auth: conflicting request description refused")
            record_verdict(400)
            return await answer(400, "Bad request.")
        if nginx:
            method = hv.get("x-original-method", "GET")
            uri, full = hv.get("x-original-uri"), hv.get("x-original-url")
            host = hv.get("host", "")
            if full is not None:
                try:
                    fu = urlsplit(full)
                except ValueError:
                    return await answer(400, "Bad request.")
                furi = (fu.path or "/") + ("?" + fu.query if fu.query else "")
                if uri is not None and uri != furi:
                    return await answer(400, "Bad request.")
                uri, host = furi, fu.netloc or host
        elif FORWARD_AUTH == "envoy":
            raw_auth = (scope.get("raw_path") or b"").decode("latin1")
            if not raw_auth.startswith(ENVOY_PREFIX + "/"):
                return await answer(400, "Bad request.")
            qs_auth = scope.get("query_string", b"").decode("latin1")
            method, uri = scope["method"], raw_auth[len(ENVOY_PREFIX):] + ("?" + qs_auth if qs_auth else "")
            host = hv.get("host", "")
        else:
            method, uri = hv.get("x-forwarded-method", ""), hv.get("x-forwarded-uri")
            host = hv.get("x-forwarded-host") or hv.get("host", "")
        if not uri or not uri.startswith("/") or not re.fullmatch(r"[A-Z]{1,16}", method or "") \
                or CTRL.search(uri) or " " in uri or "#" in uri or overlong(uri) or len(uri) > MAX_URL_BYTES:
            return await answer(400, "Bad request.")
        raw, _, qs = uri.partition("?")
        drop = {"x-original-uri", "x-original-url", "x-original-method", "x-forwarded-uri", "x-forwarded-method",
                "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port", "x-forwarded-prefix", "host"}
        view = dict(scope, method=method, path=unquote(raw), raw_path=raw.encode("latin1"),
                    query_string=qs.encode("latin1"),
                    headers=[(k, v) for k, v in scope["headers"] if k.decode("latin1").lower() not in drop]
                    + [(b"host", host.encode("latin1"))])
        ctx, ip = {"upstream": True}, "unknown"
        try:
            ctx["addr"] = client_addr(view)
            ip = client_ip(view)
            h, dup = parse_headers(view)
            h["x-query"] = qs
            ctx["open"] = _is_open(view["path"], view["raw_path"])
            ctx["raw"] = view["raw_path"]
            if view["path"].startswith(SEC + "/"):
                verdict = (400, "Bad request.")        # the gate's own paths are never "your app"
            else:
                verdict = _shadow(await self.gate(ip, view["path"], method, h, dup, ctx), view["path"], method)
            # Traefik drops Upgrade from the auth request (hop-by-hop), but Sec-WebSocket-Key still marks a handshake
            ws = h.get("upgrade", "").lower() == "websocket" or "sec-websocket-key" in h
            if not verdict and ws and foreign_ws_origin(h, ctx):
                verdict = (403, "Cross-site WebSocket refused.")
        except StoreDown:
            store_down()
            verdict = (503, "Service unavailable.")
        except Exception:
            log.exception("gate error (forward-auth)")
            verdict = (400, "Bad request.")
        record_verdict(verdict[0] if verdict else None)
        if verdict and verdict[0] == "challenge":
            if nginx:
                return await answer(401)
            body = GATE_PAGE.replace("__N__", scope["state"]["nonce"])
            return await HTMLResponse(body, status_code=401)(scope, None, send)
        if verdict and verdict[0] in ("totp", "webauthn"):
            # Forward-auth proxies serve their own page via an internal redirect on 401; in gateway mode we
            # answer with the step-up page so the browser can present the second factor.
            if nginx:
                return await answer(401)
            from .routes import TOTP_PAGE, WEBAUTHN_PAGE
            page = WEBAUTHN_PAGE if verdict[0] == "webauthn" else TOTP_PAGE
            body = page.replace("__N__", scope["state"]["nonce"])
            return await HTMLResponse(body, status_code=401)(scope, None, send)
        if verdict and verdict[0] == "redirect":       # OIDC: send the visitor to the identity provider
            return await RedirectResponse(verdict[1], status_code=302)(scope, None, send)
        if verdict:
            return await answer(verdict[0], verdict[1], retry=verdict[2] if len(verdict) > 2 else None)
        out = {"X-Fortress-Verified": verified_value(ctx)}
        out["X-Fortress-Crawler"] = ctx.get("crawler") or "none"   # always set: no gap for the proxy to fill
        fp = _fingerprint.observe(view)        # JA4H of the original request (reconstructed from the proxy's copy)
        if fp:
            out["X-Fortress-JA4H"] = fp
        if GATEWAY_SECRET:
            out["X-Fortress-Auth"] = GATEWAY_SECRET
        return await answer(200, headers=out)

    async def forward_auth_ws(self, scope, receive, send):
        if (await receive())["type"] != "websocket.connect":
            return
        if "websocket.http.response" not in scope.get("extensions", {}):
            return await send({"type": "websocket.close", "code": 1008})     # refusal: the proxy denies
        scope = dict(scope, type="http", method="GET")
        scope.setdefault("state", {})["nonce"] = secrets.token_urlsafe(16)

        async def as_denial(msg):           # an HTTP answer instead of accepting the WebSocket
            if msg["type"] == "http.response.start":
                await send(dict(msg, type="websocket.http.response.start"))
            elif msg["type"] == "http.response.body":
                await send(dict(msg, type="websocket.http.response.body"))

        await self.forward_auth(scope, as_denial)

    async def websocket(self, scope, receive, send):
        async def deny(code=1008):
            try:
                await send({"type": "websocket.close", "code": code})
            except Exception as e:  # the client already disconnected
                log.debug("websocket close: %s", type(e).__name__)
        if (await receive())["type"] != "websocket.connect":
            return
        raw_path = scope.get("raw_path") or scope["path"].encode("utf-8", "surrogateescape")
        if not raw_path.startswith(b"/") or scope["path"].startswith(SEC + "/") \
                or b"#" in raw_path or b"#" in scope.get("query_string", b"") or overlong(raw_path.decode("latin-1")):
            return await deny()
        _ttok = None
        if MULTI_TENANT:
            _thost = next((v.decode("latin1", "replace") for k, v in scope["headers"] if k == b"host"), "")
            _tenant = tenancy.registry.resolve(_thost) if hostname(_thost) else None   # same strict Host parse
            if _tenant is None:
                return await deny()
            _ttok = tenancy.use(_tenant)
        try:
            ctx, ip = {"upstream": True}, "unknown"
            try:
                ctx["addr"] = client_addr(scope)
                ip = client_ip(scope)
                h, dup = parse_headers(scope)
                h["x-query"] = scope.get("query_string", b"").decode("latin1")
                ctx["open"] = _is_open(scope["path"], raw_path)
                ctx["raw"] = raw_path
                verdict = _shadow(await self.gate(ip, scope["path"], "GET", h, dup, ctx), scope["path"], "GET")
            except StoreDown:
                store_down()
                verdict = (503, "Service unavailable.")
            except Exception:
                log.exception("gate error (websocket)")
                verdict = (400, "Bad request.")
            record_verdict(verdict[0] if verdict else None)
            if verdict or ctx.get("crawler"):
                return await deny()
            if foreign_ws_origin(h, ctx):
                log.info("websocket from foreign origin refused ip=%s", ip)
                return await deny()
            sid = ctx.get("sid")
            keys = ["ip:" + ip] + (["s:" + sid] if sid else [])
            if _ws_open["ip:" + ip] >= WS_PER_IP or (sid and _ws_open["s:" + sid] >= WS_PER_SESSION):
                return await deny(1013)
            deadline = time.time() + SESSION_TTL
            if sid:
                try:
                    deadline = int((cookie_value(h.get("cookie", ""), COOKIE_NAME) or "0").split(".", 1)[0])
                except ValueError:
                    return await deny()
            for k in keys:
                _ws_open[k] += 1
            try:
                await ws_relay(scope, receive, send, ctx, ip, sid, deadline, deny)
            finally:
                for k in keys:
                    _ws_open[k] -= 1
                    if _ws_open[k] <= 0:
                        del _ws_open[k]
        finally:
            if _ttok is not None:
                tenancy.reset(_ttok)

    async def __call__(self, scope, receive, send):
        kind = scope["type"]
        if kind == "websocket":
            if GATEWAY:                     # forwarded to your app through the same gate as pages
                return await self.websocket(scope, receive, send)
            if FORWARD_AUTH and scope["path"] == SEC + "/auth":
                # Some proxies (Caddy) ask about a WebSocket with the Upgrade headers still on: answer over HTTP.
                return await self.forward_auth_ws(scope, receive, send)
            await send({"type": "websocket.close", "code": 1008})   # the built-in app has none: never bypass
            return
        if kind != "http":                  # lifespan
            return await self.app(scope, receive, send)

        nonce = secrets.token_urlsafe(16)
        scope.setdefault("state", {})["nonce"] = nonce
        started = False

        async def send_w(msg):
            nonlocal started
            if msg["type"] == "http.response.start":
                started = True
                if not scope["state"].get("proxied"):   # your app's responses keep their own policy (see proxy)
                    headers = MutableHeaders(scope=msg)
                    for k, v in security_headers(nonce).items():
                        headers[k] = v
            await send(msg)

        async def reject(status, detail, retry=None, close=False):
            hdrs = {}
            if retry:
                hdrs["Retry-After"] = str(retry)
            if close:                 # framing-ambiguous request: tell uvicorn to close so no leftover is pipelined
                hdrs["Connection"] = "close"
            try:
                await JSONResponse({"detail": detail}, status_code=status, headers=hdrs or None)(scope, receive, send_w)
            except Exception:       # the server already answered/closed a malformed connection: nothing to send,
                log.debug("client connection already closed")   # and no traceback per request (log flooding)

        if not _protocol["guarded"] and not _protocol["warned"]:
            _protocol["warned"] = True
            log.warning("Not running with --http fortress_app:GuardedH11Protocol: no protection against "
                        "slow/idle connection floods (slowloris). See README.")
        # Oversized request heads: refused before any parsing or store work. The HTTP parser only enforces its
        # own limit while data is still arriving, so one large burst could otherwise get through.
        if len(scope.get("raw_path") or b"") + len(scope.get("query_string", b"")) > MAX_URL_BYTES:
            return await reject(414, "URI too long.")
        if sum(len(k) + len(v) + 4 for k, v in scope["headers"]) > MAX_HEADER_BYTES:
            return await reject(431, "Request headers too large.")
        raw_path = scope.get("raw_path") or scope["path"].encode("utf-8", "surrogateescape")
        if not raw_path.startswith(b"/"):       # absolute-form or '*' targets: never routed or forwarded
            return await reject(400, "Bad request.")
        if b"#" in raw_path or b"#" in scope.get("query_string", b"") or overlong(raw_path.decode("latin-1")):
            # (Overlong UTF-8 escapes are refused here too: see helpers.overlong.) A raw '#' is not allowed in a request target (RFC 9112 3.2) and no browser sends one, but common
            # backends (gunicorn, Node url.parse/Express) cut the path there: '/admin#x' was routed to /admin while
            # every path rule here saw '/admin#x' (a policy / step-up bypass until v32).
            return await reject(400, "Bad request.")
        if METRICS_TOKEN and scope["path"] == METRICS_PATH and scope["method"] == "GET":
            auth = next((v for k, v in scope["headers"] if k.lower() == b"authorization"), b"")
            if hmac.compare_digest(auth, ("Bearer " + METRICS_TOKEN).encode()):
                return await PlainTextResponse(METRICS.render(_gauges()), headers={"Cache-Control": "no-store"},
                                               media_type="text/plain; version=0.0.4")(scope, receive, send_w)
            # wrong or missing token: an ordinary request, judged by the gate like any other (strikes, bans)
        if AUTHZ_TOKEN and scope["path"] == AUTHZ_PATH and scope["method"] == "POST":
            auth = next((v for k, v in scope["headers"] if k.lower() == b"authorization"), b"")
            if hmac.compare_digest(auth, ("Bearer " + AUTHZ_TOKEN).encode()):
                return await _authz(scope, receive, send_w)
            # wrong or missing token: an ordinary request, judged by the gate like any other
        if METER_TOKEN and scope["path"] == METER_PATH and scope["method"] == "POST":
            auth = next((v for k, v in scope["headers"] if k.lower() == b"authorization"), b"")
            if hmac.compare_digest(auth, ("Bearer " + METER_TOKEN).encode()):
                return await _meter(scope, receive, send_w)
            # wrong or missing token: an ordinary request, judged by the gate like any other
        if AI_GATEWAY_TOKEN and scope["path"] == AI_GATEWAY_PATH and scope["method"] == "POST":
            auth = next((v for k, v in scope["headers"] if k.lower() == b"authorization"), b"")
            if hmac.compare_digest(auth, ("Bearer " + AI_GATEWAY_TOKEN).encode()):
                return await _ai(scope, receive, send_w)
            # wrong or missing token: an ordinary request, judged by the gate like any other
        if ADMIN_TOKEN and scope["path"].startswith(ADMIN_PATH):
            auth = next((v for k, v in scope["headers"] if k.lower() == b"authorization"), b"")
            if hmac.compare_digest(auth, ("Bearer " + ADMIN_TOKEN).encode()):
                try:   # the exact address decides ADMIN_NETWORKS (client_ip collapses IPv6 to its /64)
                    who_ip, who_addr = client_ip(scope), client_addr(scope)
                except Exception:   # noqa: BLE001 - no usable address: not an admin
                    who_ip, who_addr = "unknown", ""
                if not _in_nets(who_addr, ADMIN_NETWORKS):
                    log.error("admin request with the right token from %s refused: not in ADMIN_NETWORKS", who_ip)
                    return await reject(403, "Forbidden.")
                return await admin(scope, receive, send_w, who_ip)
        if SCIM_TOKEN and scope["path"].startswith(SCIM_PATH):
            auth = next((v for k, v in scope["headers"] if k.lower() == b"authorization"), b"")
            if hmac.compare_digest(auth, ("Bearer " + SCIM_TOKEN).encode()):
                try:
                    who_ip, who_addr = client_ip(scope), client_addr(scope)
                except Exception:   # noqa: BLE001
                    who_ip, who_addr = "unknown", ""
                if not _in_nets(who_addr, ADMIN_NETWORKS):
                    log.error("SCIM request with the right token from %s refused: not in ADMIN_NETWORKS", who_ip)
                    return await reject(403, "Forbidden.")
                return await _scim.handle(scope, receive, send_w, who_ip)
            # wrong/missing token: fall through to the normal gate (strikes/bans)
        if FORWARD_AUTH:
            if scope["path"] == SEC + "/auth" or (FORWARD_AUTH == "envoy" and (scope.get("raw_path") or b"")
                                                   .startswith(ENVOY_PREFIX.encode() + b"/")):
                return await self.forward_auth(scope, send_w)
            if not scope["path"].startswith(SEC + "/"):
                return await reject(404, "Not found.")     # your proxy serves your app; Fortress only judges
        # Multi-tenant routing: resolve THIS request's tenant from its Host and bind it for the whole request, so
        # every store key and signature below is namespaced + keyed to that tenant. An unknown host is refused
        # here, before any gate work runs. Off (single-tenant): no binding and nothing below changes.
        _ttok = None
        if MULTI_TENANT:
            _thost = next((v.decode("latin1", "replace") for k, v in scope["headers"] if k == b"host"), "")
            _tenant = tenancy.registry.resolve(_thost) if hostname(_thost) else None   # same strict Host parse
            if _tenant is None:
                return await reject(404, "Unknown host.")
            _ttok = tenancy.use(_tenant)
        try:
            ctx = {}
            if GATEWAY:
                p = scope["path"]
                ctx["upstream"] = not p.startswith(SEC + "/")
                ctx["open"] = ctx["upstream"] and _is_open(p, raw_path)
                ctx["raw"] = raw_path
            ip = "unknown"
            _otel_t0 = time.time_ns()           # start of the OTel gate-decision span
            try:      # identity + header parsing inside the guard too: a parsing bug must never skip the gate
                ctx["addr"] = client_addr(scope)
                ip = client_ip(scope)
                h, dup = parse_headers(scope)
                h["x-query"] = scope.get("query_string", b"").decode("latin1")  # overwrites any client-sent copy
                verdict = _shadow(await self.gate(ip, scope["path"], scope["method"], h, dup, ctx),
                                  scope["path"], scope["method"])
            except StoreDown:
                store_down()
                verdict = (503, "Service unavailable.")  # reached only when FAIL_OPEN is off
            except Exception:                   # a bug or malformed input must NEVER skip the gate
                log.exception("gate error")
                verdict = (400, "Bad request.")
            record_verdict(verdict[0] if verdict else None)
            _tracing.record(scope, scope["method"], scope["path"], verdict, ctx, _otel_t0)   # OTel (no-op if off)
            if verdict and verdict[0] == "challenge":
                return await gate_page(scope, send_w)
            if verdict and verdict[0] in ("totp", "webauthn"):
                from .routes import TOTP_PAGE, WEBAUTHN_PAGE
                page = WEBAUTHN_PAGE if verdict[0] == "webauthn" else TOTP_PAGE
                body = page.replace("__N__", scope["state"]["nonce"])
                return await HTMLResponse(body, status_code=401)(scope, receive, send_w)
            if verdict and verdict[0] == "redirect":       # OIDC: send the visitor to the identity provider
                return await RedirectResponse(verdict[1], status_code=302)(scope, receive, send_w)
            if verdict:
                return await reject(*verdict, close=ctx.get("close", False))
            scope["state"]["sid"] = ctx.get("sid")     # set only by the gate, never from client input
            scope["state"]["appeal"] = bool(ctx.get("appeal"))

            # Per-tenant metering + quota (multi-tenant only). Count this admitted request for the bound tenant
            # and, if its plan sets a daily cap, refuse once the cap is passed -- for that tenant alone, until the
            # day rolls over. count_request fails open (a store outage returns 0), so metering never takes the
            # gate down; single-tenant, current() is None and this whole block is skipped.
            if MULTI_TENANT and ctx.get("upstream") and tenancy.current() is not None:
                _n = await metering.count_request()
                _q = metering.quota_day()
                if _q and _n > _q:
                    return await reject(429, "This tenant has reached its request quota. Try again later.", 3600)

            total = 0
            body_done = False

            async def limited_receive():
                nonlocal total, body_done
                if body_done:      # body fully read: later receive() calls just wait for disconnect, untimed
                    return await receive()
                try:   # a client that declares a body and then stalls must not hold a worker forever
                    msg = await asyncio.wait_for(receive(), BODY_TIMEOUT)
                except asyncio.TimeoutError:
                    raise SlowBody from None
                if msg["type"] == "http.request":
                    total += len(msg.get("body", b""))
                    if total > (GATEWAY_MAX_BODY if ctx.get("upstream") else MAX_BODY):
                        raise TooLarge
                    body_done = not msg.get("more_body", False)
                else:
                    body_done = True
                return msg

            try:
                if ctx.get("upstream"):
                    await proxy(scope, limited_receive, send_w, reject, ctx)
                else:
                    await self.app(scope, limited_receive, send_w)
            except UpstreamBroke:
                log.warning("upstream connection failed mid-response")
            except TooLarge:
                if not started:
                    await reject(413, "Payload too large.")
            except SlowBody:
                log.warning("slow request body from %s", ip)
                if not started:
                    await reject(408, "Request timeout.")
            except Exception:
                log.exception("unhandled error")
                if not started:
                    await reject(500, "Internal error.")
        finally:
            if _ttok is not None:
                tenancy.reset(_ttok)
