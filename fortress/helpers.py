"""Fortress: helpers. Part of the fortress package; see fortress_app.py for the documentation."""
from __future__ import annotations
import functools
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import posixpath
import re
import unicodedata
import secrets
import time
from urllib.parse import unquote, unquote_plus, urlsplit
from .config import (ALLOWED_HOSTS, BAN_TTL, BIND_IP, CLOUDFLARE, COOKIE_SECURE, SECRET, SECRETS, SESSION_TTL,
    STRIKE_LIMIT, STRIKE_TTL, TRUSTED, TRUST_CLOUDFLARE, TRUST_UNIX, log)
from .observability import (ALERTS, METRICS, gauge, security_event)
from .stores import (StoreDown, store)
from . import tenancy

def _b(x):
    """Lossless text->bytes. 'ignore' would silently drop lone surrogates and let two different
    inputs produce the same bytes (and so the same MAC)."""
    return str(x).encode("utf-8", "surrogatepass")

def _mac(key, *parts):
    """HMAC over a length-prefixed encoding (length in BYTES), so field boundaries can never be shifted."""
    msg = b"".join(b"%d:%s" % (len(_b(x)), _b(x)) for x in parts)
    return hmac.new(key, msg, hashlib.sha256).hexdigest()

def _h(*parts):
    """Sign with the PRIMARY key. In multi-tenant mode that is the active tenant's own newest key, so every
    cookie / session / challenge is cryptographically bound to its tenant; unbound (single-tenant) it is the
    process SECRET (== SECRETS[0]). What we issue is always signed with the newest key."""
    ks = tenancy.secrets()
    return _mac(ks[0] if ks else SECRET, *parts)

def _h_all(*parts):
    """The MAC of `parts` under EVERY key on the active keyring, primary first. For store keys derived from a MAC
    (lookups, not verification): something written before a key rotation must still be found after it."""
    return [_mac(key, *parts) for key in (tenancy.secrets() or SECRETS)]

def _h_valid(sig, *parts):
    """True if `sig` matches the MAC of `parts` under any key on the active verification keyring. In multi-tenant
    mode that is the active tenant's keyring (primary + retired) ONLY -- a token minted for another tenant can
    never verify here, even if its stored key somehow collided. Unbound it is the process keyring (SECRETS).
    Lets a cookie or PoW challenge signed before a key rotation keep verifying until it expires. Constant-time
    per compare; every key is tried (no early return) so the number of keys, not which one matched, is all the
    timing can reveal -- and that is not secret."""
    ok = False
    for key in (tenancy.secrets() or SECRETS):
        if hmac.compare_digest(_b(sig), _b(_mac(key, *parts))):
            ok = True
    return ok

def _eq(a, b):
    """Constant-time compare that never raises on non-ASCII input."""
    return hmac.compare_digest(_b(a), _b(b))

def _ua_hash(ua):
    return hashlib.sha256(_b(ua)).hexdigest()[:16]

def _trusted(ip):
    # `ip` may be a normalised IPv6 /64 (client_ip collapses IPv6 to its prefix), so handle the CIDR form the
    # way _in does. Otherwise strike()'s guard against banning our own proxy silently fails for an IPv6 proxy:
    # ip_address() can't parse "2001:db8::/64", _trusted returns False, and the proxy's whole /64 gets banned.
    return _in(ip, TRUSTED)

def normalize_ip(raw):
    """Validate; map IPv4-in-IPv6 to IPv4; collapse IPv6 to its /64 so one host
    can't dodge bans and rate limits by rotating addresses inside its prefix."""
    try:
        a = ipaddress.ip_address(raw)
    except ValueError:
        return None
    if a.version == 6:
        if a.ipv4_mapped:
            return str(a.ipv4_mapped)
        return str(ipaddress.ip_network("%s/64" % a, strict=False))
    return str(a)

_warned_noxff = False

def client_ip(scope):
    return normalize_ip(client_addr(scope)) or "unknown"

def client_addr(scope):
    """The client's address as sent (not collapsed to a /64), or '' when there is none."""
    c = scope.get("client")
    peer = c[0] if c else ""
    peer_trusted = _trusted(peer) if peer else TRUST_UNIX   # unix-socket peers have no address
    chosen = peer
    if peer_trusted:
        global _warned_noxff
        if not _warned_noxff and not any(k == b"x-forwarded-for" for k, _ in scope["headers"]):
            _warned_noxff = True
            log.error("trusted proxy %r sent no X-Forwarded-For: clients can't be told apart. Fix the proxy.", peer)
        # Several X-Forwarded-For lines are one comma-separated list (RFC 9110 5.3), in order.
        xff = ",".join(v.decode("latin1") for k, v in scope["headers"] if k == b"x-forwarded-for")
        hops = [x.strip() for x in xff.split(",") if x.strip()]
        for hop in reversed(hops):          # rightmost entry not added by our proxies
            if not _trusted(hop):
                if normalize_ip(hop):
                    chosen = hop
                break
        # A host that puts Cloudflare in front (Render does) appends Cloudflare's edge address, shared by
        # thousands of visitors: banning it would lock them all out. When - and only when - the hop our
        # proxy saw IS a Cloudflare edge, use the one address Cloudflare itself sets (CF-Connecting-IP;
        # Cloudflare overwrites any client-sent copy). Never read from XFF: a Cloudflare Worker can forward
        # any XFF it likes. A direct client can't fake a Cloudflare TCP source, so it can't reach this path.
        if TRUST_CLOUDFLARE and chosen != peer and _in(chosen, CLOUDFLARE):
            cf = [v.decode("latin1").strip() for k, v in scope["headers"] if k == b"cf-connecting-ip"]
            if len(cf) == 1 and normalize_ip(cf[0]):
                chosen = cf[0]      # may itself be a Cloudflare address: Worker traffic, bannable like any other
        _diag(peer, hops, chosen, scope)
    return chosen

def _in(ip, nets):
    """Is this address (or normalised IPv6 /64) inside one of `nets`?"""
    try:
        if "/" in ip:
            net = ipaddress.ip_network(ip, strict=False)
            return any(net.version == n.version and net.subnet_of(n) for n in nets)
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return any(a in n for n in nets)

_diag_done = False

def _diag(peer, hops, chosen, scope):
    """Log once how client addresses arrive, so a deployment can confirm its proxy settings."""
    global _diag_done
    if _diag_done:
        return
    _diag_done = True
    kinds = ["trusted" if _trusted(x) else "cloudflare" if _in(x, CLOUDFLARE) else "other" for x in hops[-4:]]
    has_cf = any(k == b"cf-connecting-ip" for k, _ in scope["headers"])
    log.warning("client-ip check: last X-Forwarded-For hops=%s cf-connecting-ip=%s chosen=%s",
                kinds, "present" if has_cf else "absent",
                "cloudflare-edge" if _in(chosen, CLOUDFLARE) else "visitor")
    if _in(chosen, CLOUDFLARE):
        log.error("client IP resolves to a Cloudflare edge: visitors share bans and limits. "
                  "Set TRUST_CLOUDFLARE=true." if not TRUST_CLOUDFLARE else
                  "Cloudflare hop without a usable CF-Connecting-IP header: visitors share bans and limits.")

def parse_headers(scope):
    h, dup = {}, set()
    for k, v in scope["headers"]:
        k, v = k.decode("latin1").lower(), v.decode("latin1")
        if k == "cookie" and k in h:
            h[k] += "; " + v
        elif k in h:
            dup.add(k)
        else:
            h[k] = v
    return h, dup

_HOST_RE = re.compile(r"(\[[0-9a-f:.]+\]|[a-z0-9._~-]+)(?::([0-9]{1,5}))?")


def hostname(value):
    """The host of a Host header value: lower-cased, trailing dot dropped ("example.com." is the same host) -- or ""
    when the value is not a syntactically valid uri-host[:port] (RFC 9110 7.2, RFC 3986 3.2.2). Until v32 this took
    everything before the FIRST ':' and ignored the rest, so "Host: app.example:@evil.example" passed ALLOWED_HOSTS
    and reached the app verbatim as X-Forwarded-Host; a password-reset link built from it points at evil.example."""
    m = _HOST_RE.fullmatch(value.lower())
    if not m or (m.group(2) is not None and int(m.group(2)) > 65535):
        return ""
    return m.group(1).rstrip(".")

def canon(path):
    """Canonical form for trap/login matching: decode to a fixed point, drop ;matrix params per segment, collapse // . ..
    and case. Servlet containers (Tomcat, Jetty) strip ';params' before routing, so /login;x=y reaches the app
    as /login; dropping them here keeps is_login/honeypot matching from being dodged with a ';' suffix. This only
    affects what Fortress classifies on, never what is forwarded (the raw path is proxied unchanged)."""
    i = path.find("://")                # absolute-URI / authority-form request target (GET http://host/p): real
    if i > 0 and path[0].isalpha() and all(c.isalnum() or c in "+-." for c in path[:i]):
        rest = path[i + 3:]             # servers route on the PATH, not the authority -- strip scheme://authority
        slash = rest.find("/")          # so trap/login matching can't be dodged by hiding the path behind a host
        path = rest[slash:] if slash != -1 else "/"
    for _ in range(8):                  # decode to a FIXED POINT (cap 8): a backend that percent-decodes N times
        dec = _decode_step(path)        # would otherwise see traversal that a fixed 2-pass decode leaves encoded
        if dec == path:                 # (e.g. %25252e%25252e -> .. on the 3rd pass), dodging trap/login matching
            break
        path = dec
    path = path.split("#", 1)[0]        # a backend that meets '#' routes on what precedes it (raw '#' is refused)
    path = path.replace("\\", "/")      # servlet/Windows backends treat '\' as '/': fold it so /a\..\admin,
    #                                     matched here as a single opaque segment, can't dodge trap/login checks
    path = "/".join(seg.split(";", 1)[0] for seg in path.split("/"))
    path = posixpath.normpath("/" + path.lstrip("/"))
    path = "/".join(_win_name(seg) for seg in path.split("/"))
    path = posixpath.normpath("/" + path.lstrip("/"))
    for _ in range(3):                  # lower-casing can leave a non-NFKC form: settle both (idempotent canon)
        low = unicodedata.normalize("NFKC", path.lower())
        if low == path:
            break
        path = low
    return path.rstrip("/") or "/"


# Old IIS decoded overlong UTF-8 for '.', '/' and '\'; map those escapes to the plain ones before decoding.
_OVERLONG = re.compile(r"%(c0%ae|e0%80%ae|c0%af|e0%80%af|c1%9c|e0%81%9c)", re.I)
_OVERLONG_TO = {"c0%ae": "%2e", "e0%80%ae": "%2e", "c0%af": "%2f", "e0%80%af": "%2f", "c1%9c": "%5c", "e0%81%9c": "%5c"}
_ADS = re.compile(r"::\$data$", re.I)


def overlong(raw):
    """True when a RAW (still percent-encoded) path carries an overlong UTF-8 escape for '.', '/' or '\\'. No valid
    encoder produces one (RFC 3629), the HTTP server decodes it to U+FFFD before any rule sees the path, and old IIS
    decoded it to a real '.'/'/': refuse it rather than guess."""
    return bool(_OVERLONG.search(raw))


def _decode_step(path):
    """One decoding round for canon(): overlong escapes folded, percent-decoded, then NFKC (full-width and other
    compatibility forms -- '\uff41dmin' -- become ASCII). Classification only: what is forwarded never changes."""
    path = _OVERLONG.sub(lambda m: _OVERLONG_TO[m.group(1).lower()], path)
    return unicodedata.normalize("NFKC", unquote(path))


def _win_name(seg):
    """Windows/IIS name aliasing: trailing dots and spaces are not part of a name, and '::$DATA' names the default
    stream, so 'admin.', 'admin ' and 'admin::$DATA' all open 'admin' there."""
    while True:
        new = _ADS.sub("", seg).rstrip(". ")
        if new == seg:
            return seg
        seg = new


@functools.lru_cache(maxsize=4096)
def canon_rule(rule):
    """canon() of a CONFIGURED rule path (a small, fixed set), cached so matching many rules per request is cheap.
    Never call this on request paths: those are attacker-chosen and unbounded."""
    return canon(rule or "/")


def canon_servlet(path):
    """The servlet (Tomcat/Jetty) reading of a path: ';' matrix params are stripped from the RAW path BEFORE
    percent-decoding, so a segment hiding an encoded slash (/;x=1%2f%u002e;/admin) is dropped WHOLE and the path
    collapses to /admin. canon() itself stays faithful to proxies that keep ';' literal and decode %2f into real
    segments (nginx, Go net/http), so it still matches what they route; protection combines BOTH readings."""
    return canon("/".join(seg.split(";", 1)[0] for seg in path.split("/")))


def canon_views(path):
    """Both backend readings of a request path -- the decode-first canon() (nginx/Go) and, only when a ';' is
    present, the strip-first servlet canon. Protection matchers test membership against every reading so neither a
    matrix-stripping servlet nor a literal-';' proxy can route a request under a rule the gate did not apply."""
    c = canon(path)
    if ";" not in path:
        return (c,)
    cs = canon_servlet(path)
    return (c, cs) if cs != c else (c,)


def path_under(path, rule, canonical=None):
    """Does a protection RULE cover this request path? Both sides are compared in canonical form, so //, /./, ../,
    case, ;params, percent-encoding and absolute-URI targets can't move a request out from under a rule while the
    proxy/app in front of the upstream still routes it there (nginx merges slashes, Tomcat resolves dot-segments,
    IIS ignores case). Use this for every matcher that decides whether a protection APPLIES -- policy, SSO, DPoP,
    step-up, risk. (Matchers that EXEMPT a path, GATEWAY_OPEN_PATHS and API_KEY_PATHS, go the other way: they only
    accept a plain raw path, so canonicalisation can never widen what is exempt.)

    Prefix semantics: by default a segment-boundary prefix ('/app' covers '/app' and '/app/x', not '/apple'); a
    trailing '*' makes it a string prefix ('/api*' also covers '/apiv2'). '/' covers everything. Pass
    `canonical=canon(path)` when matching many rules against one request."""
    star = rule.endswith("*")
    r = rule[:-1] if star else rule
    rc = canon_rule(r)
    if rc == "/":
        return True

    def _hit(c):
        if star and not r.endswith("/"):
            return c.startswith(rc)
        return c == rc or c.startswith(rc + "/")
    if _hit(canonical if canonical is not None else canon(path)):
        return True
    # a ';'-matrix path a servlet would strip-then-route may reach the rule even when the decode-first canon does not
    return ";" in path and _hit(canon_servlet(path))

SUBRESOURCE = {"image", "script", "style", "iframe", "frame", "embed", "object", "audio", "video",
               "track", "font", "manifest", "worker", "sharedworker", "serviceworker", "report", "xslt"}

def forced_request(h):
    """True when a hostile page could have made the visitor's browser send this request.
    Origin decides, never the 'user activation' flag: a cross-site link the visitor was tricked into
    clicking carries Sec-Fetch-User: ?1 yet is still attacker-chosen. Only same-origin requests and
    direct visits (typed URL, bookmark: Sec-Fetch-Site 'none') count as the visitor's own.
    Forced requests are never authenticated, never banned, and never touch the visitor's own
    counters, so a hostile page can neither act as the visitor nor lock them out.
    A scanner that fakes 'forced' just gets a small, unauthenticated, throttled bucket."""
    site = h.get("sec-fetch-site", "")
    if site in ("cross-site", "same-site"):
        return True
    if site in ("same-origin", "none"):
        return False
    if h.get("sec-fetch-dest", "") in SUBRESOURCE:
        return True
    # Older browsers send no Sec-Fetch headers: an Origin/Referer naming another host is just as telling.
    # (A page can suppress Referer, so this narrows the gap rather than closing it; see SECURITY NOTES.)
    own = {hostname(h.get("host", "")).strip("[]")} | {x.strip("[]") for x in ALLOWED_HOSTS}
    for name in ("origin", "referer"):
        v = h.get(name)
        if v is None:
            continue
        if v.strip().lower() == "null":           # sandboxed iframe / opaque origin
            return True
        try:
            other = (urlsplit(v.strip()).hostname or "").rstrip(".")
        except ValueError:
            return True
        if other not in own:      # also accepts your public names when a proxy rewrites Host
            return True
    return h.get("accept", "").startswith("image/")

BAN_CACHE = {}   # ip -> expiry; lets banned IPs be rejected with zero store work
gauge("fortress_banned_cached", "Banned addresses/sessions this instance currently remembers.",
      lambda: sum(1 for e in list(BAN_CACHE.values()) if e > time.time()))

def cache_ban(ip):
    now = time.time()
    if len(BAN_CACHE) > 100000:
        for k in [k for k, v in BAN_CACHE.items() if v <= now]:
            del BAN_CACHE[k]
        if len(BAN_CACHE) > 100000:      # still full of live entries: drop the cache (the store keeps the bans)
            BAN_CACHE.clear()
    BAN_CACHE[ip] = now + 30

def pow_ok(ch, nonce, bits):
    """SHA-256(challenge:nonce) must start with `bits` zero bits."""
    dg = hashlib.sha256(("%s:%s" % (ch, nonce)).encode()).digest()
    return int.from_bytes(dg, "big") >> (256 - bits) == 0

_warned_unknown = False

async def strike(ip, weight, reason, path, who=None):
    """Record an offence against `who` (a verified session id, else the IP).
    A banned session also costs its IP 5 strikes, so re-minting sessions can't dodge an IP ban."""
    global _warned_unknown
    who = who or ip
    # No client address, or the address of our own proxy (misconfigured XFF): one ban would hit every visitor.
    if who == "unknown" or _trusted(who):
        if not _warned_unknown:
            _warned_unknown = True
            log.error("offence from %r not counted: no real client address. Check TRUST_UNIX_SOCKET, "
                      "TRUSTED_PROXIES and that the proxy sets X-Forwarded-For.", who)
        return
    n = await store.incr("st:" + who, STRIKE_TTL, weight)
    METRICS.inc("fortress_strikes_total", reason=reason)
    try:    # global strike rate per minute: feeds adaptive proof-of-work (harder while an attack is underway)
        await store.incr("gs:%d" % (int(time.time()) // 60), 120, weight)
    except StoreDown:
        pass
    security_event("strike", logging.WARNING, "strike who=%s weight=%s total=%s reason=%s path=%.80r",
                   who, weight, n, reason, path, who=who, ip=ip, weight=weight, total=n, reason=reason,
                   path=path[:200])
    if n >= STRIKE_LIMIT:
        await store.set("ban:" + who, BAN_TTL)
        cache_ban(who)
        METRICS.inc("fortress_bans_total", kind="session" if who != ip else "address")
        security_event("ban", logging.ERROR, "temporary ban who=%s ttl=%ss", who, BAN_TTL, who=who, ip=ip,
                       ttl=BAN_TTL, reason=reason)
        ALERTS.notify("ban", "%s banned for %d min (last offence: %s on %s)"
                      % ("session from " + ip if who != ip else ip, BAN_TTL // 60, reason, path[:80]),
                      ip=ip, reason=reason, path=path[:200], ttl_seconds=BAN_TTL)
        if who != ip:
            await strike(ip, 5, "session-banned", path)
        else:
            await _net_strike(ip)


async def _net_strike(ip):
    """Count banned addresses per network; NET_BAN_AFTER of them within BAN_TTL ban the network (see networks.py).
    Never a network holding one of your proxies, or a private one (your own machines)."""
    from .networks import NET_BAN_AFTER, network_of
    net = network_of(ip)
    if not NET_BAN_AFTER or net is None:
        return
    n = ipaddress.ip_network(net)
    if not n.network_address.is_global or any(n.overlaps(t) for t in TRUSTED if t.version == n.version):
        return
    if await store.incr("pb:" + net, BAN_TTL) >= NET_BAN_AFTER:
        await store.set("ban:net:" + net, BAN_TTL)
        METRICS.inc("fortress_bans_total", kind="network")
        security_event("ban", logging.ERROR, "network ban net=%s ttl=%ss", net, BAN_TTL, who="net:" + net,
                       ttl=BAN_TTL, reason="network")
        ALERTS.notify("ban", "network %s banned for %d min: %d of its addresses were banned"
                      % (net, BAN_TTL // 60, NET_BAN_AFTER), net=net, ttl_seconds=BAN_TTL)

class SlidingCount:
    """In-process sliding-window counter (one per connection): this period plus the unexpired share of the last,
    so a burst timed around the clock boundary can't count twice the limit."""
    __slots__ = ("period", "window", "n", "prev")

    def __init__(self, period):
        self.period, self.window, self.n, self.prev = period, None, 0, 0

    def hit(self, now):
        w = int(now // self.period)
        if w != self.window:
            self.prev = self.n if self.window is not None and w == self.window + 1 else 0
            self.window, self.n = w, 0
        self.n += 1
        return self.prev * (1 - (now % self.period) / self.period) + self.n


async def sliding_incr(prefix, period, amount=1):
    """Count an event per `period` seconds as a sliding window: this period plus the unexpired share of the last.
    A fixed window restarts at zero on the clock boundary, so timing requests around it gets twice the limit.
    One store round trip. Raises StoreDown like the store does."""
    now = time.time()
    w = int(now // period)
    cur, prev = await store.multi([("i", "%s:%d" % (prefix, w), 2 * period, amount),
                                   ("g", "%s:%d" % (prefix, w - 1))])
    return prev * (1 - (now % period) / period) + cur


async def safe_strike(*a, **k):
    """Strike from a route handler: a store outage must not turn into an unhandled 500."""
    try:
        await strike(*a, **k)
    except StoreDown:
        log.error("strike not recorded: security store unavailable")

class BadJSON(ValueError):
    pass

def _json_int(s):
    # Old Pythons (< 3.11 without the int-digits limit) parse huge integers in quadratic time.
    if len(s) > 20:
        raise BadJSON("integer too long")
    return int(s)

def _json_const(s):
    raise BadJSON("NaN/Infinity not allowed")

def _json_float(s):
    # parse_constant only catches the literal tokens NaN/Infinity; an overflowing exponent (1e999) parses to inf
    # through the default float(), which the "no NaN/Infinity" guarantee is meant to forbid.
    f = float(s)
    if not math.isfinite(f):
        raise BadJSON("non-finite number not allowed")
    return f

async def read_json(request):
    """Strict JSON body: must be an object; bounded integers; no NaN/Infinity (literal or via overflow)."""
    data = json.loads(await request.body(), parse_int=_json_int, parse_constant=_json_const,
                      parse_float=_json_float)
    if not isinstance(data, dict):
        raise BadJSON("object expected")
    return data

SUSPICIOUS = ("../", "..\\", "%2e%2e", "<script", "javascript:", "union select",
              "' or 1=1", "; cat ", "| sh", "${jndi")

def suspicious(text):
    t = unquote_plus(unquote_plus(text)).lower()
    return any(s in t for s in SUSPICIOUS)

def _sess_sig(ua, ip, body):
    """Sign a session body with the primary key (used when issuing)."""
    return _h("sess", _ua_hash(ua), ip if BIND_IP else "-", body)

def _sess_valid(sig, ua, ip, body):
    """Verify a session signature against the whole keyring (primary + retired), so a cookie issued before a
    key rotation still verifies until it expires."""
    return _h_valid(sig, "sess", _ua_hash(ua), ip if BIND_IP else "-", body)

def issue_session(ua, ip):
    csrf = secrets.token_urlsafe(24)
    body = "%d.%s" % (int(time.time()) + SESSION_TTL, csrf)
    return "%s.%s" % (body, _sess_sig(ua, ip, body)), csrf

def issue_mfa(sid, ttl):
    """A short-lived second-factor token bound to one session. Signed over the session id, so it is useless with
    any other session (a stolen MFA cookie can't be paired with a different clearance cookie)."""
    exp = int(time.time()) + ttl
    return "%d.%s" % (exp, _h("mfa", sid, exp))

def mfa_ok(token, sid):
    """True when `token` is a valid, unexpired MFA token for this exact session."""
    try:
        exp_s, sig = (token or "").split(".", 1)
        if len(exp_s) > 20 or not exp_s.isascii() or not exp_s.isdigit() or int(exp_s) < time.time():
            return False
        return _h_valid(sig, "mfa", sid, exp_s)
    except Exception:
        return False

def check_session(token, ua, ip, csrf_header):
    try:
        exp_s, csrf, sig = (token or "").split(".", 2)
        # Cap the digit count before int(): old Pythons (< 3.11 without the int-digits limit) parse a huge digit
        # string in quadratic time, and a cookie is attacker-controlled. Same guard as _json_int. A real expiry
        # is ~10 digits; 20 is ample.
        if len(exp_s) > 20 or not exp_s.isascii() or not exp_s.isdigit() or int(exp_s) < time.time():
            return False
        if not _sess_valid(sig, ua, ip, "%s.%s" % (exp_s, csrf)):
            return False
        return csrf_header is None or (bool(csrf) and _eq(csrf, csrf_header))
    except Exception:
        return False

def cookie_value(cookie_header, name):
    for part in cookie_header.split(";"):
        part = part.strip()
        if part.startswith(name + "="):
            return part[len(name) + 1:]
    return None

def security_headers(nonce):
    hdrs = {
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Cache-Control": "no-store",
        "Content-Security-Policy": (
            "default-src 'none'; script-src 'nonce-%s'; style-src 'nonce-%s'; "
            "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'" % (nonce, nonce)
        ),
    }
    if COOKIE_SECURE:
        hdrs["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    return hdrs
