"""Fortress: request-target canonicalization and protection-rule matching -- the decode-to-fixed-point canon(),
the servlet strip-first reading, and path_under() rule membership. Pure functions (no module globals, no store,
no tenancy): classification only, never changing what is forwarded. Where the recent servlet/proxy-diff
bypasses lived, so it carries the locked diff-fuzz corpus and the cross-server parity matrices behind it.
Re-exported from fortress/helpers.py, so `from fortress.helpers import canon, path_under, ...` is unchanged."""
from __future__ import annotations
import functools
import posixpath
import re
import unicodedata
from urllib.parse import unquote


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
