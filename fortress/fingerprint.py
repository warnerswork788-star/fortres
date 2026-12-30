"""Fortress: JA4H request fingerprinting. Part of the fortress package; see fortress_app.py.

Computes a JA4H fingerprint (the FoxIO open standard) of each forwarded request and passes it to your app as
`X-Fortress-JA4H`, and logs/metrics it. A JA4H summarises the *shape* of an HTTP request -- method, version,
whether a cookie and referer are present, how many headers there are, the Accept-Language, the ordered header
names, and the cookie field names -- independently of the values. Automation tools (curl, python-requests, Go's
net/http, headless frameworks) each emit a characteristic shape that differs from a real browser's, so the
fingerprint is a strong signal for correlation, SIEM rules and threat-intel feeds even when the User-Agent is
spoofed.

Fortress does not ban on the fingerprint by default: UA-vs-shape heuristics cause false positives on unusual but
legitimate clients, and the right place to act on a fingerprint is your app, a WAF, or a SIEM that can weigh it
against everything else. Fortress computes it, exposes it, and -- as a mild, false-positive-safe signal -- counts
requests whose shape is inconsistent with a mainstream browser they claim to be, so you can alert on a spike.

Format:  ja4h_a _ ja4h_b _ ja4h_c _ ja4h_d
  a = method[2] + version[2] + (cookie? c:n) + (referer? r:n) + header-count[2] + accept-language[4 or 0000]
  b = first 12 hex of SHA-256 of the header names, in order, excluding cookie and referer
  c = first 12 hex of SHA-256 of the cookie field names, sorted (000000000000 if no cookie)
  d = first 12 hex of SHA-256 of the cookie "name=value" fields, sorted (000000000000 if no cookie)
"""
from __future__ import annotations
import hashlib
import hmac

from .config import JA4_ATTEST_KEY, JA4_HEADER
from .observability import METRICS

_ZERO = "000000000000"
# Tokens that only ever appear in a real browser's User-Agent for a mainstream engine.
_BROWSER_UA = ("mozilla/",)
_BROWSER_HINT = ("chrome/", "firefox/", "safari/", "edg/", "edge/", "opr/", "gecko")


def _sha12(text):
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:12]


def ja4h(scope):
    """The JA4H fingerprint string for an ASGI request scope."""
    method = scope.get("method", "")
    http_version = scope.get("http_version", "1.1")
    ver = {"1.0": "10", "1.1": "11", "2": "20", "2.0": "20", "3": "30", "3.0": "30"}.get(http_version, "11")
    names, cookie_hdr, has_cookie, has_referer, lang = [], "", False, False, "0000"
    for k, v in scope.get("headers", []):
        name = k.decode("latin1").lower()
        if name == "cookie":
            has_cookie = True
            cookie_hdr = v.decode("latin1")
            continue
        if name == "referer":
            has_referer = True
            continue
        names.append(name)
        if name == "accept-language":
            # Keep only safe characters: this ends up in an HTTP header value we set, so a raw byte from the
            # client's Accept-Language (NUL, CR, LF, anything) must never pass through. JA4H uses the first four.
            safe = [ch for ch in v.decode("latin1").lower() if ch.isascii() and (ch.isalnum() or ch == "-")]
            lang = ("".join(safe[:4]) + "0000")[:4]
    count = min(len(names) + has_cookie + has_referer, 99)
    # Method is attacker-controlled in a raw scope too: restrict to ASCII letters (real methods are GET/POST/...).
    meth = "".join(ch for ch in method[:2].lower() if ch.isascii() and ch.isalpha()) or "xx"
    a = "%s%s%s%s%02d%s" % (meth, ver, "c" if has_cookie else "n",
                            "r" if has_referer else "n", count, lang)
    b = _sha12(",".join(names))
    if has_cookie:
        fields = [p.strip() for p in cookie_hdr.split(";") if p.strip()]
        cnames = sorted(f.split("=", 1)[0].strip() for f in fields)
        c = _sha12(",".join(cnames))
        d = _sha12(",".join(sorted(fields)))
    else:
        c = d = _ZERO
    return "%s_%s_%s_%s" % (a, b, c, d)


def _claims_browser(h):
    ua = h.get("user-agent", "").lower()
    return ua.startswith(_BROWSER_UA) and any(t in ua for t in _BROWSER_HINT)


def _ja4_browser_tls(ja4):
    """Does a client's JA4 (TLS) fingerprint look like a mainstream browser's TLS stack? Returns True/False, or
    None when the value can't be parsed (then we make no claim). JA4 'a' segment is e.g. 't13d1516h2':
    transport, TLS version (13/12/11/10), SNI, #ciphers, #extensions, first ALPN (last 2 chars). Mainstream
    browsers negotiate TLS 1.2/1.3 AND ALPN 'h2'; a Python/Go/curl TLS stack wearing a browser User-Agent does
    not. Deliberately coarse -- only the two signals that are stable across browser versions."""
    a = (ja4 or "").split("_", 1)[0].strip().lower()
    if len(a) < 10 or a[0] not in ("t", "q"):
        return None
    ver, alpn = a[1:3], a[-2:]
    if ver not in ("10", "11", "12", "13"):
        return None
    return ver in ("12", "13") and alpn == "h2"


ATTEST_FAILURES = 0          # JA4 headers present but unsigned/forged (selfcheck signal)


def attested_ja4(h):
    """The client's JA4 (TLS) fingerprint from JA4_HEADER -- but only if it can be trusted.

    With JA4_ATTEST_KEY set, the header value must be '<ja4>|<hex HMAC-SHA256(key, ja4)>'; a missing or wrong
    signature returns "" (the JA4 is ignored), so a client who can inject the header cannot forge a browser-like
    JA4 to dodge the JA4<->UA check. Without an attest key, the header is trusted as-is (the terminator sets it
    and strips client-supplied copies). Returns the bare JA4 string, or "" when absent/untrusted."""
    raw = h.get(JA4_HEADER, "") if JA4_HEADER else ""
    if not raw or not JA4_ATTEST_KEY:
        return raw
    ja4, sep, sig = raw.rpartition("|")
    if sep and hmac.compare_digest(
            hmac.new(JA4_ATTEST_KEY.encode(), ja4.encode("utf-8", "replace"), hashlib.sha256).hexdigest(),
            sig.strip().lower()):
        return ja4
    global ATTEST_FAILURES
    ATTEST_FAILURES += 1                                 # selfcheck: a rising count => terminator isn't signing
    METRICS.inc("fortress_ja4_attest_fail_total")      # present but unsigned/forged -> not trusted
    return ""


def ja4_ua_mismatch(h, ja4):
    """True only when the request claims a mainstream browser (User-Agent) BUT its JA4 TLS fingerprint is clearly
    not a browser's (parseable and non-browser). Conservative: an absent/unparseable JA4 is never a mismatch, so
    this adds friction to spoofed headless clients without taxing real users."""
    if not _claims_browser(h):
        return False
    return _ja4_browser_tls(ja4) is False


def browser_inconsistent(h):
    """True when the request claims a mainstream browser (User-Agent) but is missing header fields every such
    browser sends on a normal request -- a cheap tell for an off-the-shelf tool wearing a browser's User-Agent.
    Deliberately conservative (never the basis for a ban here): only flags a claimed browser with NO Accept
    header or NO Accept-Language, which real Chrome/Firefox/Safari/Edge always send."""
    if not _claims_browser(h):
        return False
    return not h.get("accept") or not h.get("accept-language")


def _first(scope, want):
    """First value of a header from a raw ASGI scope, lower-cased, '' if absent."""
    for k, v in scope.get("headers", []):
        if k.decode("latin1").lower() == want:
            return v.decode("latin1").strip().lower()
    return ""


def observe(scope):
    """Compute the fingerprint, record a metric, and return it for forwarding. Never raises."""
    try:
        h = {"user-agent": _first(scope, "user-agent"), "accept": _first(scope, "accept"),
             "accept-language": _first(scope, "accept-language")}
        fp = ja4h(scope)
        METRICS.inc("fortress_fingerprint_total",
                    browser="claimed" if _claims_browser(h) else "other",
                    shape="inconsistent" if browser_inconsistent(h) else "ok")
        return fp
    except Exception:       # noqa: BLE001 - fingerprinting is best-effort; never break a request over it
        return ""
