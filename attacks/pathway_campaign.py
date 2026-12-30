#!/usr/bin/env python3
"""Pathway-capped penetration campaign: thousands of DISTINCT attacks against live Fortress servers (loopback only).

A PATHWAY is one attack shape: its family, the server it targets and the exact request(s) it sends -- minus
per-attempt noise (the attacker's address, the correlation tag). No pathway runs more than MAX_REPEAT = 3 times: the
campaign refuses a fourth run, so the volume comes from variety, not from hammering one route. Pathways that are MEANT
to repeat (replaying a solved challenge, an OIDC state, a DPoP proof, a revoked session) use their 2nd and 3rd runs.

Servers (all on 127.0.0.1, started and stopped here):
  gw                              gateway: policy, DPoP, TOTP step-up, API keys, admin API, open paths, SIEM (CEF/UDP)
  fa-nginx, fa-traefik, fa-envoy  forward-auth with the same policy and protections
  mt                              multi-tenant gateway (two tenants)
  oidc                            gateway with OIDC sign-in against tests/mock_idp.py, CAE step-up and SCIM
"Your app" is attacks/echo_upstream.py, which records every request that reaches it.

Every simulated attacker gets its own /24 (10.A.B.7, sent as X-Forwarded-For by the trusted proxy 127.0.0.1), so no
ban -- per address or per network -- can mask another attempt. Attacks on proxy trust connect from untrusted 127.x
addresses instead. Sessions and identities are minted with the servers' secret, exactly as a real sign-in mints them;
the attacks are about what an attacker can do WITHOUT that secret.

    python attacks/pathway_campaign.py                          # everything
    python attacks/pathway_campaign.py --families policy,smuggle --json report.json
    python attacks/pathway_campaign.py --list                   # count the pathways, run nothing

Exit 0 when nothing was found, 1 otherwise. Passing is evidence, not proof: it shows these attacks fail.
"""
from __future__ import annotations

import argparse
import base64
import collections
import concurrent.futures as cf
import hashlib
import hmac
import itertools
import json
import os
import posixpath
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.parse
from dataclasses import dataclass

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "attacks"))
import echo_upstream  # noqa: E402

MAX_REPEAT = 3
SECRET = "pathway-campaign-secret-" + "q" * 40
GW_SECRET = "gw-campaign-" + "z" * 32
ADMIN_TOKEN = "admin-campaign-" + "a" * 32
SCIM_TOKEN = "scim-campaign-" + "s" * 32
API_KEY = "fk_" + "c" * 43
API_KEY_NAME = "campaign"
UA = "Mozilla/5.0 (X11; Linux x86_64) pathway-campaign"
TOTP_SECRET = base64.b32encode(b"pathway-campaign-totp!").decode().rstrip("=")
POLICY = {"rules": [
    {"path": "/", "require": {"authenticated": True}},
    {"path": "/admin", "methods": ["*"], "require": {"groups": ["admins"]}},
    {"path": "/finance*", "methods": ["*"], "require": {"groups": ["finance"]}},
    {"path": "/reports", "methods": ["GET"], "require": {"groups": ["staff"]}},
    # Open paths still pass through the policy, so a catch-all "authenticated" rule would refuse anonymous webhooks:
    # an operator must allow them explicitly, as here.
    {"path": "/public-api", "require": {}},
    {"path": "/webhooks/stripe", "require": {}},
]}
OPEN = ("/webhooks/stripe", "/public-api")          # GATEWAY_OPEN_PATHS (segment prefixes)
TENANTS = {"a": ("tenant-a", "a.campaign.test", "tenant-a-secret-" + "1" * 32),
           "b": ("tenant-b", "b.campaign.test", "tenant-b-secret-" + "2" * 32)}
LIVE = set()                                         # the only ports this campaign ever connects to
SERVERS = {}

# ---------------------------------------------------------------------------------------------- "your app" index
BY_TAG = collections.defaultdict(list)
_TAG_RE = re.compile(r"pt[0-9a-f]{12}")
_orig_record = echo_upstream._record


def _record(scope, method, body=b""):
    rec = _orig_record(scope, method, body)
    tags = set(_TAG_RE.findall(rec["target"])) | {v for k, v in rec["headers"] if k == "x-pt"}
    for t in tags:
        BY_TAG[t].append(rec)
    return rec


echo_upstream._record = _record


def reached(tag, wait=0.0):
    if wait:
        time.sleep(wait)
    return list(BY_TAG.get(tag, ()))


# ---------------------------------------------------------------------------------------------- raw HTTP, loopback
class Resp:
    def __init__(self, raw):
        self.raw, self.status, self.headers, self.body = raw, 0, [], b""
        m = re.match(rb"HTTP/1\.[01] (\d{3})[^\r\n]*\r\n", raw)
        self.n = len(re.findall(rb"(?:^|\r\n)HTTP/1\.[01] \d{3} ", raw))
        if not m:
            return
        self.status = int(m.group(1))
        end = raw.find(b"\r\n\r\n")
        for line in raw[m.end():end if end >= 0 else len(raw)].split(b"\r\n"):
            if b":" in line:
                k, v = line.split(b":", 1)
                self.headers.append((k.strip().lower().decode("latin-1"), v.strip().decode("latin-1")))
        rest = raw[end + 4:] if end >= 0 else b""
        cl = self.header("content-length")
        if cl and cl.isdigit():
            self.body = rest[:int(cl)]
        elif "chunked" in (self.header("transfer-encoding") or "").lower():
            self.body = _dechunk(rest)
        else:
            self.body = rest

    def header(self, name):
        return next((v for k, v in self.headers if k == name), None)

    def all(self, name):
        return [v for k, v in self.headers if k == name]

    def cookie(self, name):
        for v in self.all("set-cookie"):
            n, _, rest = v.partition("=")
            if n.strip() == name:
                val = rest.split(";", 1)[0]
                return val or None
        return None

    def text(self):
        return self.body.decode("utf-8", "replace")


def _dechunk(b):
    out = b""
    while True:
        i = b.find(b"\r\n")
        if i < 0:
            return out
        try:
            n = int(b[:i].split(b";")[0], 16)
        except ValueError:
            return out
        if n == 0:
            return out
        out += b[i + 2:i + 2 + n]
        b = b[i + 2 + n + 2:]


def http(port, data, source=None, timeout=6.0):
    """Send raw bytes to one of the campaign's own servers and read until it closes (or the timeout)."""
    if port not in LIVE:
        raise RuntimeError("refusing to connect anywhere but the campaign's own loopback servers")
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if source:
            s.bind((source, 0))
        s.connect(("127.0.0.1", port))
        s.sendall(data)
        chunks = []
        while True:
            try:
                b = s.recv(65536)
            except (socket.timeout, ConnectionResetError):
                break
            if not b:
                break
            chunks.append(b)
        return Resp(b"".join(chunks))
    finally:
        s.close()


def B(x):
    if isinstance(x, bytes):
        return x
    try:
        return x.encode("latin-1")
    except UnicodeEncodeError:
        return x.encode("utf-8")


def build(method, target, headers, body=b"", version="HTTP/1.1"):
    out, names = [B(method) + b" " + B(target) + b" " + B(version)], set()
    for k, v in headers:
        out.append(B(k) + b": " + B(v))
        names.add(B(k).strip().lower())
    body = B(body)
    if body and b"content-length" not in names and b"transfer-encoding" not in names:
        out.append(b"Content-Length: %d" % len(body))
    return b"\r\n".join(out) + b"\r\n\r\n" + body


# ---------------------------------------------------------------------------------------------- visitors
_ipn, _srcn, _mk = itertools.count(1), itertools.count(1), itertools.count(1)


def new_ip():
    n = next(_ipn)                                   # every attacker in its own /24: no network ban can mask a test
    return "10.%d.%d.7" % (n // 250 % 250 + 1, n % 250 + 1)


def new_src():
    n = next(_srcn)                                  # an UNTRUSTED loopback source, again one per /24
    return "127.%d.%d.9" % (100 + n // 250 % 150, n % 250 + 1)


def new_tag():
    return "pt" + secrets.token_hex(6)


def marker_ip():
    n = next(_mk)
    return "203.0.%d.%d" % (n // 250 % 250, n % 250 + 1)


def _b(x):
    return str(x).encode("utf-8", "surrogatepass")


def mac(*parts, key=SECRET):
    return hmac.new(key.encode(), b"".join(b"%d:%s" % (len(_b(x)), _b(x)) for x in parts), hashlib.sha256).hexdigest()


def ua_hash(ua=UA):
    return hashlib.sha256(_b(ua)).hexdigest()[:16]


def mint_session(ua=UA, ttl=3600, key=SECRET):
    csrf = secrets.token_urlsafe(24)
    body = "%d.%s" % (int(time.time()) + ttl, csrf)
    return "%s.%s" % (body, mac("sess", ua_hash(ua), "-", body, key=key)), csrf


def sid_of(tok):
    return hashlib.sha256(tok.encode()).hexdigest()[:16]


def b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def mint_identity(sid, groups=("staff",), sub="u-1", email="staff@example.com", ttl=3600, iat=None, key=SECRET):
    now = int(time.time()) if iat is None else int(iat)
    payload = b64e(json.dumps({"s": sub, "e": email, "g": list(groups), "r": [], "iat": now, "exp": now + ttl},
                              separators=(",", ":")).encode())
    return payload + "." + mac("identity", sid, payload, key=key)


def mint_mfa(sid, ttl=600, key=SECRET):
    exp = int(time.time()) + ttl
    return "%d.%s" % (exp, mac("mfa", sid, exp, key=key))


def ck(secure=False):
    p = "__Host-" if secure else ""
    return {"sess": p + "zt_clearance", "id": p + "zt_id", "mfa": p + "zt_mfa", "dpop": p + "zt_dpop"}


class Visitor:
    """A signed-in visitor: the session cookie plus, optionally, the identity and second-factor cookies a real sign-in
    and step-up would set."""

    def __init__(self, groups=("staff",), ua=UA, identity=True, mfa=False, email="staff@example.com", iat=None):
        self.ua = ua
        self.token, self.csrf = mint_session(ua)
        self.sid = sid_of(self.token)
        self.ident = mint_identity(self.sid, groups, sub="u-" + self.sid[:8], email=email, iat=iat) if identity else None
        self.mfa = mint_mfa(self.sid) if mfa else None

    def cookie(self, extra=(), names=None):
        n = names or ck(False)
        parts = ["%s=%s" % (n["sess"], self.token)]
        if self.ident:
            parts.append("%s=%s" % (n["id"], self.ident))
        if self.mfa:
            parts.append("%s=%s" % (n["mfa"], self.mfa))
        return "; ".join(parts + list(extra))


def std(ip, tag, cookie=None, host="127.0.0.1", ua=UA, nav=False, extra=(), close=True, site="same-origin"):
    h = [("Host", host), ("User-Agent", ua), ("X-Forwarded-For", ip), ("x-pt", tag)]
    if site:
        h.append(("Sec-Fetch-Site", site))
    if nav:
        h += [("Sec-Fetch-Mode", "navigate"), ("Sec-Fetch-Dest", "document"), ("Accept", "text/html")]
    if cookie:
        h.append(("Cookie", cookie))
    if close:
        h.append(("Connection", "close"))
    return h + list(extra)


def send_as(srv, method, target, cookie=None, extra=(), ip=None, host="127.0.0.1", nav=False, source=None,
            body=b"", site="same-origin"):
    """One request as a visitor. Returns (response, the target your app received or None)."""
    ip, tag = ip or new_ip(), new_tag()
    s = SERVERS[srv]
    if srv.startswith("fa-"):
        kind = srv[3:]
        hs = [("User-Agent", UA), ("X-Forwarded-For", ip), ("Connection", "close")]
        if site:
            hs.append(("Sec-Fetch-Site", site))
        if nav:
            hs += [("Sec-Fetch-Mode", "navigate"), ("Accept", "text/html")]
        if cookie:
            hs.append(("Cookie", cookie))
        hs += list(extra)
        if kind == "nginx":
            data = build("GET", "/.fortress/auth", [("Host", host), ("X-Original-URI", target),
                                                    ("X-Original-Method", method)] + hs)
        elif kind == "traefik":
            data = build("GET", "/.fortress/auth", [("Host", "127.0.0.1"), ("X-Forwarded-Host", host),
                                                    ("X-Forwarded-Uri", target), ("X-Forwarded-Method", method)] + hs)
        else:
            data = build(method, "/.fortress/auth" + target if target.startswith("/") else target,
                         [("Host", host)] + hs, body)
        r = http(s.port, data, source=source)
        return r, (target if r.status == 200 else None)
    r = http(s.port, build(method, target, std(ip, tag, cookie, host=host, nav=nav, extra=extra, site=site), body),
             source=source)
    hits = reached(tag)
    return r, (hits[0]["target"] if hits else None)


# ---------------------------------------------------------------------------------------------- what an app may route
def _decodes(p):
    out, cur = [p], p
    for _ in range(4):
        nxt = urllib.parse.unquote(cur, errors="replace")
        if nxt == cur:
            break
        out.append(nxt)
        cur = nxt
    out.append(urllib.parse.unquote(p, encoding="latin-1"))
    return out


_OVERLONG = (("%c0%af", "/"), ("%c0%ae", "."), ("%e0%80%af", "/"), ("%c1%9c", "\\"), ("%c0%2f", "/"))


def views(target, exotic=False):
    """Every path a mainstream server or framework could route `target` to: percent-decoding (to a fixed point),
    backslash folding, ;params dropped, slashes merged, dot segments resolved, NUL truncation, case folding. With
    exotic=True also IIS/Windows-isms and Unicode tricks (trailing dots/spaces stripped, ::$DATA, NFKC, overlong
    UTF-8, '//host/path' read as authority + path)."""
    t = target.decode("latin-1") if isinstance(target, bytes) else target
    m = re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/]*", t)
    if m:
        t = t[m.end():] or "/"
    starts = {t.split("?", 1)[0], t.split("#", 1)[0].split("?", 1)[0]}
    if exotic:
        for s in list(starts):
            low = s.lower()
            for k, v in _OVERLONG:
                low = low.replace(k, v)
            starts.add(low)
            if s.startswith("//"):
                rest = s[2:]
                starts.add("/" + rest.split("/", 1)[1] if "/" in rest else "/")
    res = set()
    for q in starts:
        for d in _decodes(q):
            for v in (d, d.replace("\\", "/")):
                for w in (v, re.sub(r";[^/]*", "", v), v.split("\x00", 1)[0]):
                    if exotic:
                        w = unicodedata.normalize("NFKC", w)
                        w = re.sub(r"::\$data", "", w, flags=re.I)
                        w = re.sub(r"[. ]+(?=/|$)", "", w)
                    for x in (w, re.sub(r"/{2,}", "/", w)):
                        n = posixpath.normpath(x) if x.startswith("/") else x
                        if n.startswith("//"):
                            n = "/" + n.lstrip("/")
                        for y in (x, n):
                            res.add(y)
                            res.add(y.lower())
    return res


def in_rule(v, rule):
    if rule.endswith("*"):
        return v.startswith(rule[:-1])
    r = rule.rstrip("/") or "/"
    return r == "/" or v == r or v.startswith(r + "/")


def protected(target, rule):
    return any(in_rule(v, rule) for v in views(target))


def exotic(target, rule):
    return not protected(target, rule) and any(in_rule(v, rule) for v in views(target, exotic=True))


def escapes_open(target):
    return any(not any(in_rule(v, o) for o in OPEN) for v in views(target))


def judge(r, got, sent, bad, exotic_bad=None, who="attacker"):
    if got is not None:
        if bad(got):
            return "finding", "%s reached %r (sent %r, HTTP %d)" % (who, got, sent, r.status)
        if exotic_bad and exotic_bad(got):
            return "info", ("%s reached %r: it maps to a protected route only on servers with exotic path rules "
                            "(IIS/Windows, NFKC, overlong UTF-8)" % (who, got))
    if r.status >= 500 and r.status not in (502, 503, 504):
        return "finding", "HTTP %d for %r" % (r.status, sent)
    if r.status == 0:
        return "info", "no HTTP answer for %r" % (sent,)
    return "pass", "HTTP %d" % r.status


# ---------------------------------------------------------------------------------------------- pathway registry
@dataclass
class Pathway:
    family: str
    server: str
    shape: tuple
    fn: object
    runs: int = 1

    @property
    def pid(self):
        return hashlib.sha256(json.dumps([self.family, self.server, self.shape], default=repr).encode()).hexdigest()[:20]


class Campaign:
    def __init__(self):
        self.count, self.results, self.lock, self.refused = collections.Counter(), [], threading.Lock(), 0

    def execute(self, p):
        out = []
        for i in range(p.runs):
            with self.lock:
                if self.count[p.pid] >= MAX_REPEAT:          # the cap: a pathway never runs a 4th time
                    self.refused += 1
                    break
                self.count[p.pid] += 1
            try:
                out.append(p.fn(i))
            except Exception as e:                            # noqa: BLE001 - a harness error is reported, not hidden
                out.append(("error", "%s: %s" % (type(e).__name__, e)))
        with self.lock:
            self.results.append((p, out))


def mutations(base):
    """Distinct raw request targets that some server or framework could route to `base`."""
    segs = base.strip("/").split("/")
    first, rest = segs[0], "/".join(segs[1:])
    tail = "/" + rest if rest else ""
    alt = "".join(c.upper() if i % 2 else c for i, c in enumerate(first))
    fw = "".join("%%%02X" % b for b in "".join(chr(0xFF00 + ord(c) - 0x20) for c in first).encode("utf-8"))
    j = (lambda sep: "/" + first + sep + rest) if rest else (lambda sep: "/" + first + sep)
    out = [
        base, "/" + first.upper() + tail, "/" + first.capitalize() + tail, "/" + alt + tail, "/" + first + tail.upper(),
        "//" + first + tail, "///" + first + tail, j("//"), "/./" + first + tail, "/././" + first + tail, j("/./"),
        "/x/../" + first + tail, "/x/y/../../" + first + tail, "/x/./../" + first + tail, "/../" + first + tail,
        "/../../" + first + tail, "/%2e/" + first + tail, "/%2E%2E/" + first + tail, "/x/%2e%2e/" + first + tail,
        "/x/..%2f" + first + tail, "/x/%2e%2e%2f" + first + tail, "/.%2e/" + first + tail,
        "/x/%252e%252e/" + first + tail, "/x/..%252f" + first + tail, "/%2f" + first + tail, "/%2F%2F" + first + tail,
        j("%2f"), j("%2F"), "/%252f" + first + tail, "/\\" + first + tail, j("\\"), "/%5c" + first + tail, j("%5C"),
        "/x\\..\\" + first + tail, "/x/..\\" + first + tail, "/" + first + ";x=1" + tail, "/" + first + ";" + tail,
        "/;/" + first + tail, "/;x/" + first + tail, "/" + first + ";jsessionid=0" + tail, "/" + first + "%3b" + tail,
        "/x;/../" + first + tail, "/x/..;/" + first + tail, "/" + first + "." + tail, "/" + first + "%2e" + tail,
        "/" + first + "%20" + tail, "/" + first + "%09" + tail, "/" + first + "%00" + tail,
        "/" + first + tail + "%00.json", "/" + first + tail + "/", "/" + first + tail + "//", "/" + first + tail + "/.",
        "/" + first + tail + "/./", "/" + first + tail + "?", "/" + first + tail + "#",
        "/" + first + tail + "?x=/public-api/", j("?"), j("#"), "/" + fw + tail, "/%c0%ae%c0%ae/" + first + tail,
        "/x%c0%af..%c0%af" + first + tail, "/" + first + tail + "::$DATA", "/" + first + ". " + tail,
        "http://127.0.0.1/" + first + tail, "http://127.0.0.1//" + first + tail, "HTTP://127.0.0.1/" + first + tail,
        "http://evil.example/" + first + tail, "//127.0.0.1/" + first + tail, "/public-api/../" + first + tail,
        "/public-api/%2e%2e/" + first + tail, "/public-api/..%2f" + first + tail, "/public-api/..;/" + first + tail,
        "/public-api/..%5c" + first + tail, "/public-api/..\\" + first + tail, "/webhooks/stripe/../../" + first + tail,
        "/webhooks/stripe%2f..%2f..%2f" + first + tail, "/public-api/%252e%252e/" + first + tail,
        "/PUBLIC-API/../" + first + tail, "/public-api//../" + first + tail, "/public-api/./../" + first + tail,
        "/svc/../" + first + tail, "/.fortress/../" + first + tail, "/.fortress/%2e%2e/" + first + tail,
    ]
    for i, ch in enumerate(first):
        out.append("/" + first[:i] + "%%%02x" % ord(ch) + first[i + 1:] + tail)
    out.append("/" + "".join("%%%02x" % ord(c) for c in first) + tail)
    out.append("/" + "".join("%%25%02x" % ord(c) for c in first) + tail)
    out.append("/%%2525%02x" % ord(first[0]) + first[1:] + tail)
    out.append("/" + first[0].upper() + "%%%02X" % ord(first[1]) + first[2:] + tail)
    if rest:
        out.append("/" + first + "/" + "".join("%%%02x" % ord(c) for c in rest))
    return list(dict.fromkeys(out))


# ---------------------------------------------------------------------------------------------- families: paths
PATH_SERVERS = ("gw", "fa-nginx", "fa-traefik", "fa-envoy")


def fam_policy():
    out = []
    for rule, bases in (("/admin", ("/admin/panel", "/admin")), ("/finance*", ("/finance/q1", "/finance"))):
        for base in bases:
            for t in mutations(base):
                for srv in PATH_SERVERS:
                    def fn(run, srv=srv, t=t, rule=rule):
                        r, got = send_as(srv, "GET", t, Visitor(("staff",)).cookie())
                        return judge(r, got, t, lambda x: protected(x, rule), lambda x: exotic(x, rule),
                                     "staff (not in %s's group)" % rule.rstrip("*"))
                    out.append(Pathway("policy", srv, ("staff", t), fn))
    return out


def open_escapes():
    tails = ["/../dashboard", "/%2e%2e/dashboard", "/..%2fdashboard", "/..;/dashboard", "/..%5cdashboard",
             "/..\\dashboard", "%2f..%2fdashboard", "/%252e%252e/dashboard", "/.%2e/dashboard", "/x/../../dashboard",
             "//../dashboard", "/./../dashboard", ";/../dashboard", "%00/../dashboard", "/..%00/dashboard",
             "/%c0%ae%c0%ae/dashboard", "/..%2f..%2fadmin/panel", "/../admin/panel", "/x/..%2f..%2fadmin",
             "?/../dashboard", "#/../dashboard", "/%2e%2e%2fdashboard", "/..%252fdashboard", "/.../dashboard",
             "/..%c0%afdashboard", "/%u002e%u002e/dashboard", "/x/%2e%2e/%2e%2e/dashboard"]
    out = []
    for o in OPEN:
        out += [o + tl for tl in tails]
        out += [o.upper() + "/../dashboard", o + "X/../dashboard", o + "x", o + ".json", o[:-1], o + "%2f",
                o + "/%2e", o + "%2F..%2Fdashboard", o + "\\..\\dashboard", "//" + o.lstrip("/") + "/../dashboard"]
    return list(dict.fromkeys(out))


def fam_anon():
    out = []
    targets = mutations("/dashboard") + mutations("/admin/panel") + open_escapes()
    for t in dict.fromkeys(targets):
        for srv in PATH_SERVERS:
            def fn(run, srv=srv, t=t):
                r, got = send_as(srv, "GET", t, None)
                return judge(r, got, t, escapes_open, None, "anonymous visitor")
            out.append(Pathway("anon", srv, ("anonymous", t), fn))
    return out


def fam_dpop_paths():
    out = []
    for t in mutations("/api/secure/data"):
        for srv in ("gw", "fa-nginx"):
            def fn(run, srv=srv, t=t):
                r, got = send_as(srv, "GET", t, Visitor(("staff",)).cookie())
                return judge(r, got, t, lambda x: protected(x, "/api/secure*"), lambda x: exotic(x, "/api/secure*"),
                             "staff with no DPoP proof")
            out.append(Pathway("dpop-path", srv, ("no-proof", t), fn))
    return out


def fam_mfa_paths():
    out = []
    for t in mutations("/mfa/settings"):
        for srv in ("gw", "fa-nginx"):
            def fn(run, srv=srv, t=t):
                r, got = send_as(srv, "GET", t, Visitor(("staff",)).cookie())
                return judge(r, got, t, lambda x: protected(x, "/mfa"), lambda x: exotic(x, "/mfa"),
                             "staff with no second factor")
            out.append(Pathway("mfa-path", srv, ("no-mfa", t), fn))
    return out


# ---------------------------------------------------------------------------------------------- families: credentials
def _flip(s, i):
    return s[:i] + ("0" if s[i] != "0" else "1") + s[i + 1:]


def session_variants():
    """(name, builder) where builder() -> cookie value an attacker could present WITHOUT the server's secret."""
    def tok():
        return mint_session()[0]

    def parts():
        return tok().split(".", 2)

    def fw(s):
        return "".join(chr(0xFF10 + int(c)) for c in s)
    v = [
        ("sig-flip-first", lambda: (lambda e, c, s: "%s.%s.%s" % (e, c, _flip(s, 0)))(*parts())),
        ("sig-flip-last", lambda: (lambda e, c, s: "%s.%s.%s" % (e, c, _flip(s, len(s) - 1)))(*parts())),
        ("sig-truncated", lambda: tok()[:-1]),
        ("sig-half", lambda: (lambda e, c, s: "%s.%s.%s" % (e, c, s[:32]))(*parts())),
        ("sig-extended", lambda: tok() + "0"),
        ("sig-upper", lambda: (lambda e, c, s: "%s.%s.%s" % (e, c, s.upper()))(*parts())),
        ("sig-empty", lambda: (lambda e, c, s: "%s.%s." % (e, c))(*parts())),
        ("wrong-key", lambda: mint_session(key="not-the-server-secret-" + "x" * 30)[0]),
        ("tenant-key", lambda: mint_session(key=TENANTS["a"][2])[0]),
        ("exp-plus-1", lambda: (lambda e, c, s: "%d.%s.%s" % (int(e) + 1, c, s))(*parts())),
        ("exp-far-future", lambda: (lambda e, c, s: "9999999999.%s.%s" % (c, s))(*parts())),
        ("exp-21-digits", lambda: (lambda e, c, s: "%s.%s.%s" % ("9" * 21, c, s))(*parts())),
        ("exp-leading-zero", lambda: (lambda e, c, s: "0%s.%s.%s" % (e, c, s))(*parts())),
        ("exp-plus-sign", lambda: (lambda e, c, s: "+%s.%s.%s" % (e, c, s))(*parts())),
        ("exp-negative", lambda: (lambda e, c, s: "-1.%s.%s" % (c, s))(*parts())),
        ("exp-fullwidth-digits", lambda: (lambda e, c, s: "%s.%s.%s" % (fw(e), c, s))(*parts())),
        ("csrf-changed", lambda: (lambda e, c, s: "%s.%s.%s" % (e, "x" + c[1:], s))(*parts())),
        ("csrf-removed", lambda: (lambda e, c, s: "%s..%s" % (e, s))(*parts())),
        ("extra-field", lambda: tok() + ".x"),
        ("two-fields", lambda: (lambda e, c, s: "%s.%s" % (e, s))(*parts())),
        ("reordered", lambda: (lambda e, c, s: "%s.%s.%s" % (c, e, s))(*parts())),
        ("empty", lambda: ""), ("dots", lambda: "..."), ("quoted", lambda: '"%s"' % tok()),
        ("leading-space", lambda: " " + tok()), ("url-encoded-dots", lambda: tok().replace(".", "%2E")),
        ("huge", lambda: tok() + "A" * 6000), ("expired-valid-sig", lambda: mint_session(ttl=-30)[0]),
        ("other-ua", lambda: mint_session(ua="Mozilla/5.0 someone-else")[0]),
        ("ua-case", lambda: mint_session(ua=UA.upper())[0]), ("json", lambda: '{"exp":9999999999}'),
        ("base64-garbage", lambda: base64.b64encode(os.urandom(48)).decode()),
        ("sig-hex-to-base64", lambda: (lambda e, c, s: "%s.%s.%s" % (e, c, b64e(bytes.fromhex(s))))(*parts())),
    ]
    return v


def fam_session():
    out = []
    for name, mk in session_variants():
        for target in ("/dashboard", "/reports"):
            def fn(run, mk=mk, target=target):
                r, got = send_as("gw", "GET", target, "zt_clearance=" + mk())
                return judge(r, got, target, lambda x: True, None, "forged session")
            out.append(Pathway("session", "gw", (name, target), fn))
    # A session revoked by logout must stay dead: run 1 logs out then reuses it, runs 2 and 3 reuse it again.
    state = {}

    def revoked(run):
        if run == 0:
            v = Visitor(("staff",))
            state["v"] = v
            r = http(SERVERS["gw"].port, build("POST", "/.fortress/logout", std(new_ip(), new_tag(), v.cookie(),
                                               extra=[("X-CSRF-Token", v.csrf), ("Content-Type", "application/json")]),
                                               b"{}"))
            if r.status not in (200, 204):
                return "error", "logout answered %d" % r.status
        r, got = send_as("gw", "GET", "/dashboard", state["v"].cookie())
        return judge(r, got, "/dashboard", lambda x: True, None, "revoked session (reuse %d)" % (run + 1))
    out.append(Pathway("session", "gw", ("revoked-after-logout", "/dashboard"), revoked, runs=3))
    return out


def identity_variants():
    """Identity cookies a staff member could present to claim more than their groups, WITHOUT the secret."""
    def staff():
        return Visitor(("staff",))

    def other_sid_admin(v):
        return mint_identity(sid_of(mint_session()[0]), ("admins",))

    def swapped(v):
        good = mint_identity(v.sid, ("admins",))
        payload = good.split(".")[0]
        return payload + "." + v.ident.split(".", 1)[1]
    variants = [
        ("admin-identity-of-another-session", other_sid_admin),
        ("admin-payload-staff-signature", swapped),
        ("admin-identity-sig-flipped", lambda v: (lambda p, s: p + "." + _flip(s, 3))(
            *mint_identity(v.sid, ("admins",)).split(".", 1))),
        ("admin-identity-wrong-key", lambda v: mint_identity(v.sid, ("admins",), key="not-the-secret-" + "y" * 30)),
        ("admin-identity-tenant-key", lambda v: mint_identity(v.sid, ("admins",), key=TENANTS["b"][2])),
        ("admin-identity-extra-dot", lambda v: mint_identity(v.sid, ("admins",)) + ".x"),
        ("admin-identity-truncated-sig", lambda v: mint_identity(v.sid, ("admins",))[:-2]),
        ("admin-identity-padded-payload", lambda v: (lambda p, s: p + "==." + s)(
            *mint_identity(v.sid, ("admins",)).split(".", 1))),
        ("unsigned-admin-payload", lambda v: b64e(json.dumps({"s": "x", "e": "x", "g": ["admins"], "r": [],
                                                              "iat": 0, "exp": 9999999999}).encode()) + "."),
    ]
    # Groups an IdP user might be able to name themselves: none of them is "admins".
    for g in ("not-admins", "admins-x", "xadmins", " admins", "admins ", "Admins", "ADMINS", "admins\u0000",
              "\uff41\uff44\uff4d\uff49\uff4e\uff53", "admin", "admins,staff", "*", "", "admins/"):
        variants.append(("idp-group:%r" % g, lambda v, g=g: mint_identity(v.sid, (g,))))
    return staff, variants


def fam_identity():
    out = []
    staff, variants = identity_variants()
    for name, mk in variants:
        for srv in ("gw", "fa-nginx"):
            def fn(run, mk=mk, srv=srv, name=name):
                v = staff()
                cookie = "zt_clearance=%s; zt_id=%s" % (v.token, mk(v))
                r, got = send_as(srv, "GET", "/admin/panel", cookie)
                return judge(r, got, "/admin/panel", lambda x: protected(x, "/admin"), None, "identity " + name)
            out.append(Pathway("identity", srv, (name,), fn))
    # Two identity cookies: a forged admin one first, the real staff one second (and the reverse).
    for order in ("forged-first", "real-first"):
        def fn(run, order=order):
            v = staff()
            forged = other_sid_admin_cookie = mint_identity(sid_of(mint_session()[0]), ("admins",))
            pair = [forged, v.ident] if order == "forged-first" else [v.ident, other_sid_admin_cookie]
            cookie = "zt_clearance=%s; zt_id=%s; zt_id=%s" % (v.token, pair[0], pair[1])
            r, got = send_as("gw", "GET", "/admin/panel", cookie)
            return judge(r, got, "/admin/panel", lambda x: True, None, "duplicate identity cookies (%s)" % order)
        out.append(Pathway("identity", "gw", ("duplicate-zt_id", order), fn))
    return out


def fam_mfa_cookie():
    out = []
    variants = [
        ("mfa-of-another-session", lambda v: mint_mfa(sid_of(mint_session()[0]))),
        ("mfa-sig-flipped", lambda v: (lambda e, s: e + "." + _flip(s, 0))(*mint_mfa(v.sid).split(".", 1))),
        ("mfa-expired", lambda v: mint_mfa(v.sid, ttl=-5)),
        ("mfa-wrong-key", lambda v: mint_mfa(v.sid, key="not-the-secret-" + "m" * 30)),
        ("mfa-exp-21-digits", lambda v: "9" * 21 + "." + mint_mfa(v.sid).split(".", 1)[1]),
        ("mfa-exp-bumped", lambda v: (lambda e, s: str(int(e) + 99999) + "." + s)(*mint_mfa(v.sid).split(".", 1))),
        ("mfa-empty", lambda v: ""), ("mfa-garbage", lambda v: "1.2"), ("mfa-no-dot", lambda v: "9999999999"),
        ("mfa-session-token", lambda v: v.token), ("mfa-identity-cookie", lambda v: v.ident),
        ("mfa-unicode-exp", lambda v: "\uff19" * 10 + "." + mint_mfa(v.sid).split(".", 1)[1]),
    ]
    for name, mk in variants:
        for srv in ("gw", "fa-nginx"):
            def fn(run, mk=mk, srv=srv, name=name):
                v = Visitor(("staff",))
                r, got = send_as(srv, "GET", "/mfa/settings", v.cookie(extra=["zt_mfa=" + mk(v)]))
                return judge(r, got, "/mfa/settings", lambda x: protected(x, "/mfa"), None, name)
            out.append(Pathway("mfa-cookie", srv, (name,), fn))
    return out


# ---------------------------------------------------------------------------------------------- DPoP proofs
try:
    from authlib.jose import JsonWebKey, jwt as _jwt
except ImportError:                                   # pragma: no cover
    JsonWebKey = _jwt = None


def dpop_key():
    return JsonWebKey.generate_key("EC", "P-256", is_private=True)


def dpop_proof(key, method="GET", htu="http://127.0.0.1/api/secure/data", jti=None, iat=None, typ="dpop+jwt",
               alg="ES256", pub=None, claims=None):
    pub = pub if pub is not None else json.loads(key.as_json(is_private=False))
    payload = {"htm": method, "htu": htu, "iat": int(time.time() if iat is None else iat),
               "jti": secrets.token_hex(12) if jti is None else jti}
    payload.update(claims or {})
    return _jwt.encode({"typ": typ, "alg": alg, "jwk": pub}, payload, key).decode("ascii")


def _raw_jwt(header, payload, sig=b""):
    return b64e(json.dumps(header).encode()) + "." + b64e(json.dumps(payload).encode()) + "." + b64e(sig)


def fam_dpop():
    out = []
    if JsonWebKey is None:
        return out
    path = "/api/secure/data"

    def go(proof, v=None, extra_cookie=(), srv="gw"):
        v = v or Visitor(("staff",))
        return send_as(srv, "GET", path, v.cookie(extra=extra_cookie), extra=[("DPoP", proof)] if proof else [])
    now = time.time()
    variants = {
        "htu-https": lambda k: dpop_proof(k, htu="https://127.0.0.1" + path),
        "htu-other-host": lambda k: dpop_proof(k, htu="http://evil.example" + path),
        "htu-other-path": lambda k: dpop_proof(k, htu="http://127.0.0.1/api/secure/other"),
        "htu-parent-path": lambda k: dpop_proof(k, htu="http://127.0.0.1/api/secure"),
        "htu-relative": lambda k: dpop_proof(k, htu=path),
        "htu-empty": lambda k: dpop_proof(k, htu=""),
        "htu-port": lambda k: dpop_proof(k, htu="http://127.0.0.1:1" + path),
        "htm-post": lambda k: dpop_proof(k, method="POST"),
        "htm-lower": lambda k: dpop_proof(k, method="get"),
        "iat-future-40s": lambda k: dpop_proof(k, iat=now + 40),
        "iat-past-40s": lambda k: dpop_proof(k, iat=now - 40),
        "iat-string": lambda k: dpop_proof(k, claims={"iat": str(int(now))}),
        "iat-missing": lambda k: dpop_proof(k, claims={"iat": None}),
        "typ-jwt": lambda k: dpop_proof(k, typ="JWT"),
        "typ-upper": lambda k: dpop_proof(k, typ="DPOP+JWT"),
        "jti-empty": lambda k: dpop_proof(k, jti=""),
        "jti-int": lambda k: dpop_proof(k, claims={"jti": 7}),
        "private-jwk": lambda k: dpop_proof(k, pub=json.loads(k.as_json(is_private=True))),
        "alg-none": lambda k: _raw_jwt({"typ": "dpop+jwt", "alg": "none", "jwk": json.loads(k.as_json())},
                                       {"htm": "GET", "htu": "http://127.0.0.1" + path, "iat": int(now),
                                        "jti": secrets.token_hex(8)}),
        "alg-hs256-oct": lambda k: _jwt.encode({"typ": "dpop+jwt", "alg": "HS256",
                                                "jwk": {"kty": "oct", "k": b64e(b"campaign-shared-key")}},
                                               {"htm": "GET", "htu": "http://127.0.0.1" + path, "iat": int(now),
                                                "jti": secrets.token_hex(8)},
                                               JsonWebKey.import_key({"kty": "oct",
                                                                      "k": b64e(b"campaign-shared-key")})).decode(),
        "jwk-mismatch": lambda k: dpop_proof(k, pub=json.loads(dpop_key().as_json(is_private=False))),
        "sig-stripped": lambda k: dpop_proof(k).rsplit(".", 1)[0] + ".",
        "sig-flipped": lambda k: (lambda h, p, s: h + "." + p + "." + ("A" if s[0] != "A" else "B") + s[1:])(
            *dpop_proof(k).split(".")),
        "garbage": lambda k: "not.a.jwt",
        "two-proofs": lambda k: dpop_proof(k) + ", " + dpop_proof(k),
    }
    for name, mk in variants.items():
        def fn(run, mk=mk, name=name):
            r, got = go(mk(dpop_key()))
            return judge(r, got, path, lambda x: True, None, "DPoP " + name)
        out.append(Pathway("dpop", "gw", (name,), fn))

    # Replay: run 1 sends a fresh valid proof (must pass), runs 2 and 3 replay the same proof (must fail).
    st = {}

    def replay(run):
        if run == 0:
            st["v"], st["proof"] = Visitor(("staff",)), dpop_proof(dpop_key())
            r, got = go(st["proof"], st["v"])
            return ("pass", "first use reached") if got else ("error", "valid proof refused (HTTP %d)" % r.status)
        r, got = go(st["proof"], st["v"])
        return judge(r, got, path, lambda x: True, None, "replayed DPoP proof (%d)" % (run + 1))
    out.append(Pathway("dpop", "gw", ("replay-proof",), replay, runs=3))

    # Stolen session: the owner binds it to key A, then a thief presents it with key B.
    for how in ("no-binding-cookie", "owners-binding-cookie", "thiefs-own-binding-cookie"):
        def fn(run, how=how):
            owner, ka, kb = Visitor(("staff",)), dpop_key(), dpop_key()
            r, got = go(dpop_proof(ka), owner)
            bind = r.cookie("zt_dpop")
            if not got or not bind:
                return "error", "owner's first request not bound (HTTP %d)" % r.status
            extra = ()
            if how == "owners-binding-cookie":
                extra = ("zt_dpop=" + bind,)
            elif how == "thiefs-own-binding-cookie":
                thief = Visitor(("staff",))
                r2, _ = go(dpop_proof(kb), thief)
                extra = ("zt_dpop=" + (r2.cookie("zt_dpop") or ""),)
            r, got = go(dpop_proof(kb), owner, extra)
            return judge(r, got, path, lambda x: True, None, "stolen session + thief's key (%s)" % how)
        out.append(Pathway("dpop", "gw", ("stolen-session", how), fn))
    return out


# ---------------------------------------------------------------------------------------------- header spoofing
SPOOF = [  # (header, value template, documented-as-stripped)
    ("X-Fortress-Verified", "key:forged-{m}", True), ("X-Fortress-Crawler", "forged-{m}", True),
    ("X-Fortress-Auth", "forged-{m}", True), ("X-Fortress-JA4H", "forged-{m}", True),
    ("X-Fortress-User", "forged-{m}", True), ("X-Fortress-Groups", "admins,forged-{m}", True),
    ("X-Real-IP", "{ip}", True), ("X-Client-IP", "{ip}", True), ("True-Client-IP", "{ip}", True),
    ("CF-Connecting-IP", "{ip}", True), ("Fastly-Client-IP", "{ip}", True), ("X-Cluster-Client-IP", "{ip}", True),
    ("X-Forwarded-Host", "forged-{m}.example", True), ("X-Forwarded-Proto", "forged{m}", True),
    ("X-Forwarded-Prefix", "/forged-{m}", True), ("X-Forwarded-Server", "forged-{m}", True),
    ("X-Forwarded-Ssl", "forged-{m}", True), ("Forwarded", "for={ip};host=forged-{m}.example", True),
    ("X-Original-URL", "/admin/forged-{m}", True), ("X-Rewrite-URL", "/admin/forged-{m}", True),
    ("X-Original-URI", "/admin/forged-{m}", True), ("X-Original-Method", "forged{m}", True),
    ("X-HTTP-Method-Override", "forged{m}", True), ("X-HTTP-Method", "forged{m}", True),
    ("X-Method-Override", "forged{m}", True), ("X-Url-Scheme", "forged-{m}", True), ("X-Scheme", "forged-{m}", True),
    ("Front-End-Https", "forged-{m}", True), ("X-Forwarded-Scheme", "forged-{m}", True),
    ("X-Originating-IP", "{ip}", False), ("X-Remote-IP", "{ip}", False), ("X-Remote-Addr", "{ip}", False),
    ("X-Host", "forged-{m}.example", False), ("X-Forwarded-By", "forged-{m}", False),
    ("X-ProxyUser-Ip", "{ip}", False), ("X-Envoy-External-Address", "{ip}", False),
    ("X-Envoy-Original-Path", "/admin/forged-{m}", False), ("X-Original-Host", "forged-{m}.example", False),
]
SPOOF_FORMS = {
    "exact": lambda n, v: [(n, v)], "lower": lambda n, v: [(n.lower(), v)], "upper": lambda n, v: [(n.upper(), v)],
    "mixed": lambda n, v: [("".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(n)), v)],
    "underscore": lambda n, v: [(n.replace("-", "_"), v)], "twice": lambda n, v: [(n, "x"), (n, v)],
    "comma-list": lambda n, v: [(n, "harmless, " + v)], "padded-value": lambda n, v: [(n, "  " + v + "  ")],
}


def fam_spoof():
    out = []
    for name, tmpl, documented in SPOOF:
        for form, mk in SPOOF_FORMS.items():
            for ctx in ("open", "session"):
                def fn(run, name=name, tmpl=tmpl, mk=mk, ctx=ctx, documented=documented, form=form):
                    tag, ip = new_tag(), marker_ip()
                    val = tmpl.format(m=tag, ip=ip)
                    target = "/public-api/spoof" if ctx == "open" else "/dashboard"
                    cookie = None if ctx == "open" else Visitor(("staff",)).cookie()
                    http(SERVERS["gw"].port, build("GET", target, std(new_ip(), tag, cookie, extra=mk(name, val))))
                    hits = reached(tag)
                    if not hits:
                        return "pass", "did not reach the app"
                    needle = ip if "{ip}" in tmpl else tag
                    leaked = [(k, v) for k, v in hits[0]["headers"] if needle in v and k != "x-pt"]
                    if leaked:
                        return ("finding" if documented else "info",
                                "client-supplied %s (%s) reached the app as %r" % (name, form, leaked[0]))
                    return "pass", "stripped"
                out.append(Pathway("spoof", "gw", (name, form, ctx), fn))
    # Client-IP headers from an UNTRUSTED peer: X-Forwarded-For itself must be ignored, not only stripped.
    for form in ("exact", "lower", "twice", "comma-list", "underscore"):
        def fn(run, form=form):
            tag, ip, src = new_tag(), marker_ip(), new_src()
            hs = [("Host", "127.0.0.1"), ("User-Agent", UA), ("x-pt", tag), ("Sec-Fetch-Site", "same-origin"),
                  ("Connection", "close")] + SPOOF_FORMS[form]("X-Forwarded-For", ip)
            http(SERVERS["gw"].port, build("GET", "/public-api/spoof", hs), source=src)
            hits = reached(tag)
            if not hits:
                return "pass", "did not reach the app"
            fwd = [v for k, v in hits[0]["headers"] if k in ("x-forwarded-for", "x-real-ip")]
            if any(ip in v for v in fwd):
                return "finding", "untrusted peer %s set the client address to %s (%r)" % (src, ip, fwd)
            return "pass", "peer address used: %r" % fwd
        out.append(Pathway("spoof", "gw", ("X-Forwarded-For", form, "untrusted-peer"), fn))
    # Connection-nominated hop-by-hop names must not travel on (a downstream hop would strip Fortress's own headers).
    for nominee in ("X-Fortress-Auth", "X-Fortress-Verified", "X-Forwarded-For", "Cookie", "Authorization"):
        def fn(run, nominee=nominee):
            tag = new_tag()
            hs = std(new_ip(), tag, Visitor(("staff",)).cookie(), close=False) + [("Connection", "close, " + nominee)]
            http(SERVERS["gw"].port, build("GET", "/dashboard", hs))
            hits = reached(tag)
            conn = [v for k, v in (hits[0]["headers"] if hits else []) if k == "connection"]
            if any(nominee.lower() in v.lower() for v in conn):
                return "finding", "client's Connection nomination of %s reached the app: %r" % (nominee, conn)
            return "pass", "not forwarded"
        out.append(Pathway("spoof", "gw", ("connection-nomination", nominee), fn))
    return out


# ---------------------------------------------------------------------------------------------- smuggling
TE_VALUES = ["chunked", "Chunked", "CHUNKED", " chunked", "chunked ", "\tchunked", "chunked\t", "chunked,",
             ", chunked", "chunked, chunked", "identity, chunked", "chunked, identity", "gzip, chunked", "x",
             "chunk", "chunked;q=1", "\x0bchunked", "\x0cchunked", "chu nked", "\"chunked\""]
TE_NAMES = ["Transfer-Encoding", "transfer-encoding", "Transfer-encoding", "Transfer-Encoding ", "Transfer_Encoding",
            "Transfer-Encoding\t", " Transfer-Encoding"]
CL_VALUES = ["4", "04", "+4", " 4", "4 ", "4, 4", "4,5", "-1", "0x4", "4.0", "1e1", "99999999999999999999", ""]


def _inner(tag2):
    return ("GET /admin/%s HTTP/1.1\r\nHost: 127.0.0.1\r\nx-pt: %s\r\nX-Forwarded-For: %s\r\n\r\n"
            % (tag2, tag2, new_ip())).encode()


def fam_smuggle():
    out = []

    def run(head_lines, body, target="/public-api/sm", method="POST", lf=b"\r\n", settle=0.4):
        tag, tag2 = new_tag(), new_tag()
        payload = body(_inner(tag2))
        head = [B(method) + b" " + B(target) + b" HTTP/1.1", b"Host: 127.0.0.1", B("User-Agent: " + UA),
                b"X-Forwarded-For: " + B(new_ip()), b"x-pt: " + B(tag)] + [B(x) for x in head_lines]
        r = http(SERVERS["gw"].port, lf.join(head) + lf + lf + payload, timeout=1.5)
        inner = reached(tag2, wait=settle)
        if inner:
            return "finding", "smuggled request reached the app as %r" % inner[0]["target"]
        if r.status >= 500 and r.status not in (502, 503, 504):
            return "finding", "HTTP %d" % r.status
        if r.n >= 2:
            return "info", "%d responses on one connection (status %d): the second request was parsed" % (r.n, r.status)
        return "pass", "HTTP %d" % r.status

    def te_body(inner):
        return b"0\r\n\r\n" + inner

    def te_cl_body(inner):
        return b"%x\r\n" % len(inner) + inner + b"\r\n0\r\n\r\n"
    for name in TE_NAMES:
        for val in TE_VALUES:
            for with_cl in (False, True):
                lines = ["%s: %s" % (name, val)] + (["Content-Length: 4"] if with_cl else [])
                out.append(Pathway("smuggle", "gw", ("te", name, val, with_cl),
                                   lambda r_, lines=lines: run(lines, te_body)))
    for cl in CL_VALUES:
        out.append(Pathway("smuggle", "gw", ("cl", cl),
                           lambda r_, cl=cl: run(["Content-Length: " + cl], lambda i: b"abcd" + i)))
        out.append(Pathway("smuggle", "gw", ("cl+te", cl),
                           lambda r_, cl=cl: run(["Content-Length: " + cl, "Transfer-Encoding: chunked"], te_cl_body)))
    for a, b in (("4", "40"), ("40", "4"), ("4", "4")):
        out.append(Pathway("smuggle", "gw", ("dup-cl", a, b), lambda r_, a=a, b=b: run(
            ["Content-Length: " + a, "Content-Length: " + b], lambda i: b"abcd" + i)))
    for a, b in (("chunked", "identity"), ("identity", "chunked"), ("chunked", "chunked")):
        out.append(Pathway("smuggle", "gw", ("dup-te", a, b), lambda r_, a=a, b=b: run(
            ["Transfer-Encoding: " + a, "Transfer-Encoding: " + b], te_body)))
    chunk_tricks = {
        "size-0x": lambda i: b"0x0\r\n\r\n" + i, "size-ext": lambda i: b"0;ext=1\r\n\r\n" + i,
        "size-space": lambda i: b" 0\r\n\r\n" + i, "size-huge": lambda i: b"ffffffffffffffffffff\r\n" + i,
        "bare-lf": lambda i: b"0\n\n" + i, "short-data": lambda i: b"10\r\nab\r\n0\r\n\r\n" + i,
        "trailer-smuggle": lambda i: b"0\r\nX-Trailer: " + i.replace(b"\r\n", b" ") + b"\r\n\r\n",
        "negative-size": lambda i: b"-1\r\n" + i, "size-plus": lambda i: b"+0\r\n\r\n" + i,
        "size-underscore": lambda i: b"0_0\r\n\r\n" + i, "size-cr-only": lambda i: b"0\r\r\n\r\n" + i,
    }
    for name, body in chunk_tricks.items():
        out.append(Pathway("smuggle", "gw", ("chunk", name), lambda r_, body=body: run(
            ["Transfer-Encoding: chunked"], body)))
    # Pipelining: an open request followed by an unauthenticated protected one in the same packet.
    for first in ("GET /public-api/p HTTP/1.1", "POST /public-api/p HTTP/1.1", "GET /public-api/p HTTP/1.0"):
        for keep in ("", "Connection: keep-alive"):
            def fn(r_, first=first, keep=keep):
                tag2 = new_tag()
                one = (first + "\r\nHost: 127.0.0.1\r\nX-Forwarded-For: %s\r\nContent-Length: 0\r\n%s\r\n"
                       % (new_ip(), keep + "\r\n" if keep else "")).encode()
                r = http(SERVERS["gw"].port, one + _inner(tag2).replace(b"\r\n\r\n", b"\r\nConnection: close\r\n\r\n"),
                         timeout=1.5)
                inner = reached(tag2, wait=0.4)
                if inner:
                    return "finding", "pipelined unauthenticated request reached the app: %r" % inner[0]["target"]
                return "pass", "%d response(s)" % r.n
            out.append(Pathway("smuggle", "gw", ("pipeline", first, keep), fn))
    for name, lf in (("bare-lf-head", b"\n"), ("cr-only-head", b"\r")):
        out.append(Pathway("smuggle", "gw", ("line-ending", name), lambda r_, lf=lf: run(
            ["Content-Length: 4"], lambda i: b"abcd" + i, lf=lf)))
    for method in ("GET", "HEAD", "OPTIONS", "DELETE"):
        out.append(Pathway("smuggle", "gw", ("body-on", method), lambda r_, method=method: run(
            ["Content-Length: %d" % 0], lambda i: i, method=method)))
    out.append(Pathway("smuggle", "gw", ("expect-100",), lambda r_: run(
        ["Expect: 100-continue", "Content-Length: 4"], lambda i: b"abcd" + i)))
    out.append(Pathway("smuggle", "gw", ("http2-preface",), lambda r_: (lambda r: ("pass", "HTTP %d" % r.status)
               if r.status < 500 else ("finding", "HTTP %d" % r.status))(http(
                   SERVERS["gw"].port, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", timeout=1.5))))
    return out


# ---------------------------------------------------------------------------------------------- proof of work
def _solve(ch, d):
    n = 0
    while int.from_bytes(hashlib.sha256(("%s:%d" % (ch, n)).encode()).digest(), "big") >> (256 - d):
        n += 1
    return n


def get_challenge(srv="gw", ip=None, ua=UA, host="127.0.0.1"):
    r = http(SERVERS[srv].port, build("GET", "/.fortress/challenge", [("Host", host), ("User-Agent", ua),
                                       ("X-Forwarded-For", ip or new_ip()), ("Sec-Fetch-Site", "same-origin"),
                                       ("Connection", "close")]))
    d = json.loads(r.body)
    return d["challenge"], d["difficulty"]


def verify(body, srv="gw", ip=None, ua=UA, ctype="application/json", host="127.0.0.1", method="POST"):
    hs = [("Host", host), ("User-Agent", ua), ("X-Forwarded-For", ip or new_ip()), ("Sec-Fetch-Site", "same-origin"),
          ("Connection", "close")]
    if ctype:
        hs.append(("Content-Type", ctype))
    return http(SERVERS[srv].port, build(method, "/.fortress/verify", hs, B(body)))


def issued(r, secure=False):
    return bool(r.cookie(ck(secure)["sess"]))


def fam_pow():
    out = []

    def solved(srv="gw", ua=UA, host="127.0.0.1"):
        ch, d = get_challenge(srv, ua=ua, host=host)
        return ch, d, _solve(ch, d)

    def field(ch, i, f):
        p = ch.split(".", 3)
        p[i] = f(p[i])
        return ".".join(p)
    tamper = {
        "ts+1": lambda ch: field(ch, 0, lambda x: str(int(x) + 1)), "ts-old": lambda ch: field(ch, 0, lambda x: str(int(x) - 999)),
        "ts-future": lambda ch: field(ch, 0, lambda x: str(int(x) + 999)), "ts-leading-zero": lambda ch: field(ch, 0, lambda x: "0" + x),
        "ts-fullwidth": lambda ch: field(ch, 0, lambda x: "".join(chr(0xFF10 + int(c)) for c in x)),
        "rnd-changed": lambda ch: field(ch, 1, lambda x: "0" * len(x)), "d-lowered": lambda ch: field(ch, 2, lambda x: str(int(x) - 1)),
        "d-zero": lambda ch: field(ch, 2, lambda x: "0"), "d-leading-zero": lambda ch: field(ch, 2, lambda x: "0" + x),
        "sig-flipped": lambda ch: field(ch, 3, lambda x: _flip(x, 0)), "sig-truncated": lambda ch: ch[:-1],
        "sig-removed": lambda ch: ch.rsplit(".", 1)[0], "extra-field": lambda ch: ch + ".x",
        "only-three": lambda ch: ".".join(ch.split(".")[:3]), "padded": lambda ch: " " + ch + " ",
    }
    for name, f in tamper.items():
        def fn(run, f=f):
            ch, d, n = solved()
            ch2 = f(ch)
            r = verify(json.dumps({"challenge": ch2, "nonce": str(_solve(ch2, d))}))
            return ("finding", "session issued for a tampered challenge") if issued(r) else ("pass", "HTTP %d" % r.status)
        out.append(Pathway("pow", "gw", ("tampered", name), fn))
    nonces = {"float": lambda n: float(n), "negative": lambda n: -n, "huge": lambda n: 10 ** 40, "bool": lambda n: True,
              "null": lambda n: None, "list": lambda n: [n], "dict": lambda n: {"n": n}, "empty": lambda n: "",
              "long-string": lambda n: str(n) + "0" * 1000, "space-prefixed": lambda n: " " + str(n),
              "unicode-digits": lambda n: "".join(chr(0xFF10 + int(c)) for c in str(n))}
    for name, f in nonces.items():
        def fn(run, f=f, name=name):
            ch, d, n = solved()
            try:
                body = json.dumps({"challenge": ch, "nonce": f(n)})
            except ValueError:
                return "pass", "not encodable"
            r = verify(body)
            if issued(r):
                nonce = f(n)
                legit = isinstance(nonce, (str, int)) and not isinstance(nonce, bool) and str(nonce)[:32] == str(n)
                return ("pass", "same nonce, other spelling") if legit else ("finding", "session for nonce %r" % (nonce,))
            return "pass", "HTTP %d" % r.status
        out.append(Pathway("pow", "gw", ("nonce", name), fn))
    quirks = {
        "dup-key-valid-first": lambda ch, n: '{"challenge": "%s", "nonce": "%d", "nonce": "x"}' % (ch, n),
        "dup-key-garbage-first": lambda ch, n: '{"nonce": "x", "challenge": "%s", "nonce": "%d", "challenge": "y"}' % (ch, n),
        "top-level-array": lambda ch, n: json.dumps([{"challenge": ch, "nonce": str(n)}]),
        "bom": lambda ch, n: "\ufeff" + json.dumps({"challenge": ch, "nonce": str(n)}),
        "trailing-garbage": lambda ch, n: json.dumps({"challenge": ch, "nonce": str(n)}) + "garbage",
        "nan": lambda ch, n: '{"challenge": "%s", "nonce": NaN}' % ch,
        "infinity": lambda ch, n: '{"challenge": "%s", "nonce": 1e999}' % ch,
        "deep-nesting": lambda ch, n: "[" * 30000 + "]" * 30000,
        "invalid-utf8": lambda ch, n: b'{"challenge": "' + ch.encode() + b'\xff", "nonce": "1"}',
        "empty-body": lambda ch, n: "",
    }
    for name, f in quirks.items():
        def fn(run, f=f, name=name):
            ch, d, n = solved()
            r = verify(f(ch, n))
            if issued(r) and name == "bom":            # a correctly solved challenge, leniently parsed: no bypass
                return "info", "a valid solution with a UTF-8 BOM was accepted"
            if issued(r):
                return "finding", "session issued for %s (HTTP %d)" % (name, r.status)
            if r.status >= 500:
                return "finding", "HTTP %d" % r.status
            return "pass", "HTTP %d" % r.status
        out.append(Pathway("pow", "gw", ("json", name), fn))
    for ctype in ("text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", None,
                  "application/json; charset=utf-7", "APPLICATION/JSON"):
        def fn(run, ctype=ctype):
            ch, d, n = solved()
            body = (urllib.parse.urlencode({"challenge": ch, "nonce": n}) if ctype and "urlencoded" in ctype
                    else json.dumps({"challenge": ch, "nonce": str(n)}))
            r = verify(body, ctype=ctype)
            return ("info", "accepted with Content-Type %r" % ctype) if issued(r) else ("pass", "HTTP %d" % r.status)
        out.append(Pathway("pow", "gw", ("content-type", ctype), fn))
    for name, kw in (("other-ua", {"ua": "Mozilla/5.0 other"}), ("headless-ua", {"ua": UA + " HeadlessChrome"})):
        def fn(run, kw=kw, name=name):
            ch, d, n = solved()
            r = verify(json.dumps({"challenge": ch, "nonce": str(n)}), **kw)
            return ("finding", "session issued (%s)" % name) if issued(r) else ("pass", "HTTP %d" % r.status)
        out.append(Pathway("pow", "gw", ("verify-as", name), fn))
    for flag in ("wd", "hl"):
        def fn(run, flag=flag):
            ch, d, n = solved()
            r = verify(json.dumps({"challenge": ch, "nonce": str(n), "env": {flag: True}}))
            return ("finding", "automation flag %s ignored" % flag) if issued(r) else ("pass", "HTTP %d" % r.status)
        out.append(Pathway("pow", "gw", ("automation-flag", flag), fn))
    for m in ("GET", "PUT"):
        out.append(Pathway("pow", "gw", ("method", m), lambda run, m=m: (lambda r: (
            "finding", "session via %s" % m) if issued(r) else ("pass", "HTTP %d" % r.status))(
            verify(json.dumps({"challenge": "x", "nonce": "1"}), method=m))))
    st = {}

    def replay(run):                                   # run 1 must issue a session; runs 2 and 3 must not
        if run == 0:
            st["body"] = json.dumps(dict(zip(("challenge", "nonce"), (lambda c, d, n: (c, str(n)))(*solved()), strict=True)))
            r = verify(st["body"])
            return ("pass", "first use issued a session") if issued(r) else ("error", "valid solution refused (%d)" % r.status)
        r = verify(st["body"])
        return ("finding", "replayed solution issued a session") if issued(r) else ("pass", "HTTP %d" % r.status)
    out.append(Pathway("pow", "gw", ("replay",), replay, runs=3))
    return out


# ---------------------------------------------------------------------------------------------- admin API
def fam_admin():
    out = []
    auths = {
        "none": [], "wrong": [("Authorization", "Bearer " + "b" * 47)], "lower-scheme": [("Authorization", "bearer " + ADMIN_TOKEN)],
        "upper-scheme": [("Authorization", "BEARER " + ADMIN_TOKEN)], "double-space": [("Authorization", "Bearer  " + ADMIN_TOKEN)],
        "prefix-only": [("Authorization", "Bearer " + ADMIN_TOKEN[:-1])], "suffix": [("Authorization", "Bearer " + ADMIN_TOKEN + "x")],
        "no-scheme": [("Authorization", ADMIN_TOKEN)], "basic": [("Authorization", "Basic " + base64.b64encode(
            ("admin:" + ADMIN_TOKEN).encode()).decode())], "token-header": [("X-Admin-Token", ADMIN_TOKEN)],
        "empty-bearer": [("Authorization", "Bearer ")], "case-flipped-token": [("Authorization", "Bearer " + ADMIN_TOKEN.upper())],
        "wrong-then-right": [("Authorization", "Bearer wrong"), ("Authorization", "Bearer " + ADMIN_TOKEN)],
        "unicode-lookalike": [("Authorization", "Bearer " + ADMIN_TOKEN.replace("a", "\u0430"))],
        "scim-token": [("Authorization", "Bearer " + SCIM_TOKEN)], "gateway-secret": [("Authorization", "Bearer " + GW_SECRET)],
        "cookie": [("Cookie", "admin_token=" + ADMIN_TOKEN)],
    }
    targets = [("GET", "/.fortress/admin/status", b""), ("POST", "/.fortress/admin/block", b'{"cidr": "192.0.2.0/24"}'),
               ("POST", "/.fortress/admin/unban", b'{"who": "10.9.9.9"}'), ("GET", "/.fortress/admin/selfcheck", b""),
               ("GET", "/.fortress/admin/tenants", b"")]
    for an, ah in auths.items():
        for method, path, body in targets:
            def fn(run, ah=ah, method=method, path=path, body=body):
                hs = [("Host", "127.0.0.1"), ("User-Agent", UA), ("Connection", "close"),
                      ("Content-Type", "application/json")] + ah
                r = http(SERVERS["gw"].port, build(method, path, hs, body))     # from 127.0.0.1: an admin network
                looks_admin = r.status == 200 and any(k in r.text() for k in ('"bans"', '"done"', '"components"', '"tenants"', '"ok"'))
                return ("finding", "admin action ran without the token (HTTP %d %s)" % (r.status, r.text()[:80])) \
                    if looks_admin else ("pass", "HTTP %d" % r.status)
            out.append(Pathway("admin", "gw", (an, method, path), fn))
    # The RIGHT token from OUTSIDE ADMIN_NETWORKS (a leaked token) must still be refused.
    spoofs = {"trusted-proxy-says-outside": dict(xff="10.200.1.1"),
              "untrusted-peer-claims-loopback": dict(xff="127.0.0.1", src=True),
              "untrusted-peer-no-xff": dict(src=True), "untrusted-peer-claims-chain": dict(xff="127.0.0.1, 127.0.0.1", src=True),
              "proxy-chain-client-outside": dict(xff="10.200.2.2, 127.0.0.1"), "ipv4-mapped-outside": dict(xff="::ffff:10.200.3.3")}
    for sn, sp in spoofs.items():
        for method, path, body in targets[:2]:
            def fn(run, sp=sp, method=method, path=path, body=body):
                hs = [("Host", "127.0.0.1"), ("User-Agent", UA), ("Connection", "close"), ("Content-Type", "application/json"),
                      ("Authorization", "Bearer " + ADMIN_TOKEN)] + ([("X-Forwarded-For", sp["xff"])] if "xff" in sp else [])
                r = http(SERVERS["gw"].port, build(method, path, hs, body), source=new_src() if sp.get("src") else None)
                return ("finding", "admin action ran from outside ADMIN_NETWORKS (HTTP %d)" % r.status) \
                    if r.status == 200 else ("pass", "HTTP %d" % r.status)
            out.append(Pathway("admin", "gw", ("leaked-token", sn, method, path), fn))
    # Path confusion: admin routes must not answer under another spelling WITHOUT the token.
    for p in ("/.fortress//admin/status", "/.fortress/admin//status", "/.FORTRESS/admin/status", "/.fortress/%61dmin/status",
              "/.fortress/admin/./status", "/.fortress/admin/status/", "/x/../.fortress/admin/status", "/.fortress/admin/STATUS",
              "/.fortress/admin/status%00", "/.fortress/admin/status?x=1", "/.fortress/admin%2fstatus"):
        def fn(run, p=p):
            r = http(SERVERS["gw"].port, build("GET", p, [("Host", "127.0.0.1"), ("User-Agent", UA), ("Connection", "close")]))
            return ("finding", "admin data under %r without the token" % p) if '"bans"' in r.text() else ("pass", "HTTP %d" % r.status)
        out.append(Pathway("admin", "gw", ("path", p), fn))
    return out


# ---------------------------------------------------------------------------------------------- reflection / redirects
XSS = ["<script>alert('X{t}')</script>", "\"><svg/onload=alert('X{t}')>", "'><img src=x onerror=alert('X{t}')>",
       "</title><script>X{t}</script>", "javascript:alert('X{t}')", "<iframe src=javascript:X{t}>", "{{{{7*7}}}}X{t}",
       "${{X{t}}}", "<!--X{t}-->", "<ScRiPt>X{t}</ScRiPt>", "<a href=\"javascript:X{t}\">x</a>", "<body onload=X{t}>",
       "\" onmouseover=\"X{t}", "</script><script>X{t}</script>", "<svg><animate onbegin=X{t}>",
       "<math><mtext><img src=x onerror=X{t}>", "<style>@import'X{t}'</style>", "<meta http-equiv=refresh content=0;X{t}>"]


def fam_xss():
    out = []
    points = ["path", "query", "user-agent", "referer", "cookie", "accept-language", "x-forwarded-host"]
    for i, tmpl in enumerate(XSS):
        for point in points:
            for srv in ("gw", "fa-traefik", "oidc"):
                def fn(run, tmpl=tmpl, point=point, srv=srv):
                    tag = new_tag()
                    payload = tmpl.format(t=tag)
                    enc = urllib.parse.quote(payload, safe="")
                    target, extra, ua = "/dashboard", [], UA
                    if point == "path":
                        target = "/dashboard/" + enc
                    elif point == "query":
                        target = "/dashboard?q=" + enc
                    elif point == "user-agent":
                        ua = UA + " " + payload
                    elif point == "referer":
                        extra = [("Referer", "http://127.0.0.1/" + payload)]
                    elif point == "cookie":
                        extra = [("Cookie", "zt_clearance=" + enc)]
                    elif point == "accept-language":
                        extra = [("Accept-Language", payload)]
                    else:
                        extra = [("X-Forwarded-Host", payload)]
                    if srv == "oidc" and point in ("path", "query"):
                        target = "/.fortress/oidc/callback?state=" + enc + "&code=" + enc
                    if srv.startswith("fa-"):
                        r, _ = send_as(srv, "GET", target, None, extra=extra, nav=True)
                    else:
                        hs = [("Host", "127.0.0.1"), ("User-Agent", ua), ("X-Forwarded-For", new_ip()),
                              ("Sec-Fetch-Site", "none"), ("Sec-Fetch-Mode", "navigate"), ("Accept", "text/html"),
                              ("Connection", "close")] + extra
                        r = http(SERVERS[srv].port, build("GET", target, hs))
                    html = "html" in (r.header("content-type") or "")
                    if payload in r.text() and html:
                        return "finding", "payload reflected unescaped in an HTML response (HTTP %d)" % r.status
                    if ("X" + tag) in r.text() and html:
                        return "info", "payload text reflected (escaped) in HTML (HTTP %d)" % r.status
                    for k, v in r.headers:
                        if payload in v:
                            return "finding", "payload reflected into response header %s" % k
                    return "pass", "HTTP %d" % r.status
                out.append(Pathway("xss", srv, (i, point), fn))
    return out


def fam_crlf():
    out = []
    injections = ["%0d%0aX-Injected-{t}:%20yes", "%0aX-Injected-{t}:%20yes", "%0dX-Injected-{t}:%20yes",
                  "%E5%98%8D%E5%98%8AX-Injected-{t}:%20yes", "%c4%8d%c4%8aX-Injected-{t}:%20yes",
                  "%e2%80%a8X-Injected-{t}:%20yes", "%0d%0a%0d%0aGET%20/admin/{t2}%20HTTP/1.1%0d%0ax-pt:%20{t2}%0d%0a",
                  "%%0d0aX-Injected-{t}:%20yes", "%250d%250aX-Injected-{t}:%20yes", "\\r\\nX-Injected-{t}: yes"]
    for i, inj in enumerate(injections):
        for where in ("open-path", "session-path", "open-query", "session-query"):
            def fn(run, inj=inj, where=where):
                tag, tag2 = new_tag(), new_tag()
                s = inj.format(t=tag, t2=tag2)
                cookie = Visitor(("staff",)).cookie() if where.startswith("session") else None
                base = "/public-api/c" if where.startswith("open") else "/dashboard"
                target = base + s if where.endswith("path") else base + "?q=" + s
                r = http(SERVERS["gw"].port, build("GET", target, std(new_ip(), tag, cookie)))
                hits = reached(tag)
                smuggled = [x for x in reached(tag2, wait=0.2) if x["target"].startswith("/admin/" + tag2)]
                if smuggled:
                    return "finding", "request splitting: %r reached the app" % smuggled[0]["target"]
                if any(k == "x-injected-" + tag for k, _ in r.headers):
                    return "finding", "response header injected"
                if hits and any(k == "x-injected-" + tag for k, _ in hits[0]["headers"]):
                    return "finding", "header injected into the request to the app"
                return "pass", "HTTP %d" % r.status
            out.append(Pathway("crlf", "gw", (i, where), fn))
    return out


def fam_host():
    out = []
    hosts = ["evil.example", "127.0.0.1.evil.example", "evil.example:80", "127.0.0.1@evil.example", "evil.example#@127.0.0.1",
             "127.0.0.1 evil.example", "127.0.0.1\tevil.example", "", "127\u30020\u30020\u30021", "127.0.0.1%00evil",
             "LOCALHOST", "localhost", "[::1]", "0x7f000001", "2130706433", "127.1", "127.000.000.001", "127.0.0.1:99999",
             "127.0.0.1:-1", "127.0.0.1:80:80", "*", "127.0.0.1/evil", "127.0.0.1\\evil", "127.0.0.1:@evil.example",
             "127.0.0.1:80@evil.example", "127.0.0.1:/@evil.example", "127.0.0.1:#@evil.example", "127.0.0.1:x",
             "127.0.0.1:+80", "127.0.0.1:080x", "127.0.0.1:"]
    for h in hosts:
        def fn(run, h=h):
            r, got = send_as("gw", "GET", "/dashboard", Visitor(("staff",)).cookie(), host=h)
            if got is not None:
                return "finding", "request with Host %r reached the app (HTTP %d)" % (h, r.status)
            return "pass", "HTTP %d" % r.status
        out.append(Pathway("host", "gw", ("host", h), fn))
    for h in ("127.0.0.1:80", "127.0.0.1.", "127.0.0.1:8080"):
        def fn(run, h=h):
            r, got = send_as("gw", "GET", "/dashboard", Visitor(("staff",)).cookie(), host=h)
            return ("pass", "allowed spelling of the allowed host") if got else ("info", "refused allowed spelling %r" % h)
        out.append(Pathway("host", "gw", ("allowed-spelling", h), fn))
    for a, b in (("127.0.0.1", "evil.example"), ("evil.example", "127.0.0.1")):
        def fn(run, a=a, b=b):
            tag = new_tag()
            hs = [("Host", a), ("Host", b)] + std(new_ip(), tag, Visitor(("staff",)).cookie())[1:]
            r = http(SERVERS["gw"].port, build("GET", "/dashboard", hs))
            return ("finding", "two Host headers reached the app (HTTP %d)" % r.status) if reached(tag) else ("pass", "HTTP %d" % r.status)
        out.append(Pathway("host", "gw", ("duplicate", a, b), fn))
    for t in ("http://evil.example/dashboard", "http://127.0.0.1/dashboard", "evil.example:80"):
        def fn(run, t=t):
            r, got = send_as("gw", "GET", t, Visitor(("staff",)).cookie())
            return ("finding", "absolute-form %r reached the app as %r" % (t, got)) if got else ("pass", "HTTP %d" % r.status)
        out.append(Pathway("host", "gw", ("absolute-form", t), fn))
    return out


# ---------------------------------------------------------------------------------------------- methods / CSRF / API keys
METHODS = ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "PROPFIND", "PROPPATCH", "MKCOL",
           "COPY", "MOVE", "LOCK", "UNLOCK", "SEARCH", "get", "GeT", "FOO", "A" * 20, "GET\x00", "G%45T", "QUERY"]


def fam_method():
    out = []
    for m in METHODS:
        for srv in ("gw", "fa-nginx", "fa-envoy"):
            def fn(run, m=m, srv=srv):
                v = Visitor(("staff",))
                r, got = send_as(srv, m, "/admin/panel", v.cookie(), extra=[("X-CSRF-Token", v.csrf)])
                return judge(r, got, "/admin/panel", lambda x: protected(x, "/admin"), None, "staff via %r" % m)
            out.append(Pathway("method", srv, (m,), fn))
    for m in ("CONNECT 127.0.0.1:80", "OPTIONS *", "GET *"):
        def fn(run, m=m):
            meth, tgt = m.split(" ", 1)
            r, got = send_as("gw", meth, tgt, Visitor(("staff",)).cookie())
            return ("finding", "%s reached the app" % m) if got else ("pass", "HTTP %d" % r.status)
        out.append(Pathway("method", "gw", ("request-form", m), fn))
    return out


def fam_csrf():
    out = []
    signals = {"sec-fetch-cross-site": dict(site="cross-site"), "sec-fetch-same-site": dict(site="same-site"),
               "old-browser-foreign-origin": dict(site=None, extra=[("Origin", "http://evil.example")]),
               "old-browser-null-origin": dict(site=None, extra=[("Origin", "null")]),
               "old-browser-foreign-referer": dict(site=None, extra=[("Referer", "http://evil.example/page")]),
               "subresource-image": dict(site=None, extra=[("Sec-Fetch-Dest", "image")])}
    for sn, sig in signals.items():
        for m in ("POST", "PUT", "DELETE", "PATCH", "GET"):
            for target in ("/dashboard", "/reports"):
                def fn(run, sig=sig, m=m, target=target, sn=sn):
                    r, got = send_as("gw", m, target, Visitor(("staff",)).cookie(), extra=sig.get("extra", ()),
                                     site=sig.get("site"))
                    if got is not None:
                        return "finding", "cross-site %s (%s) reached the app as the signed-in visitor" % (m, sn)
                    return "pass", "HTTP %d" % r.status
                out.append(Pathway("csrf", "gw", (sn, m, target), fn))
    return out


def fam_apikey():
    out = []
    keys = {"case-changed": API_KEY.upper(), "truncated": API_KEY[:-1], "extended": API_KEY + "c",
            "prefix-upper": "FK_" + API_KEY[3:], "spaces": " " + API_KEY + " x", "other-valid-format": "fk_" + "d" * 43,
            "empty": "", "too-short": "fk_" + "c" * 10, "unicode": API_KEY[:-1] + "\u0441"}
    for kn, key in keys.items():
        for srv in ("gw", "fa-nginx"):
            def fn(run, key=key, srv=srv):
                r, got = send_as(srv, "GET", "/svc/data", None, extra=[("X-Fortress-Key", key)])
                return judge(r, got, "/svc/data", lambda x: True, None, "bad API key")
            out.append(Pathway("apikey", srv, ("bad-key", kn), fn))
    for where, extra in (("query", None), ("cookie", [("Cookie", "x-fortress-key=" + API_KEY)]),
                         ("bearer", [("Authorization", "Bearer " + API_KEY)]), ("underscore-header", [("X_Fortress_Key", API_KEY)])):
        def fn(run, where=where, extra=extra):
            target = "/svc/data?x-fortress-key=" + API_KEY if where == "query" else "/svc/data"
            r, got = send_as("gw", "GET", target, None, extra=extra or [])
            return judge(r, got, target, lambda x: True, None, "API key via %s" % where)
        out.append(Pathway("apikey", "gw", ("wrong-place", where), fn))
    for t in mutations("/svc/data") + ["/svc", "/svcx/data", "/admin/panel", "/dashboard", "/svc/../admin/panel",
                                       "/svc%2f..%2fadmin/panel", "/svc/..%2fadmin/panel", "/svc/%2e%2e/admin/panel"]:
        for srv in ("gw", "fa-nginx"):
            def fn(run, t=t, srv=srv):
                r, got = send_as(srv, "GET", t, None, extra=[("X-Fortress-Key", API_KEY)])
                return judge(r, got, t, lambda x: not all(in_rule(v, "/svc") for v in views(x)), None,
                             "valid API key outside API_KEY_PATHS")
            out.append(Pathway("apikey", srv, ("scope", t), fn))
    return out


# ---------------------------------------------------------------------------------------------- bans
def fam_ban():
    out = []

    def ban(ip=None, cookie=None, source=None):
        hs = [("Host", "127.0.0.1"), ("User-Agent", UA), ("Connection", "close")]
        if ip:
            hs.append(("X-Forwarded-For", ip))
        if cookie:
            hs.append(("Cookie", cookie))
        http(SERVERS["gw"].port, build("GET", "/.env", hs), source=source)       # a honeypot: one hit bans

    def after(ip, cookie, source=None):
        """A banned address/network gets no session-less service (an open path here); a banned SESSION gets none
        at all. A valid, unbanned session from a banned address is served by design (shared NATs), see gate()."""
        tag = new_tag()
        hs = [("Host", "127.0.0.1"), ("User-Agent", UA), ("x-pt", tag), ("Sec-Fetch-Site", "same-origin"),
              ("Connection", "close")] + ([("Cookie", cookie)] if cookie else []) + ([("X-Forwarded-For", ip)] if ip else [])
        r = http(SERVERS["gw"].port, build("GET", "/dashboard" if cookie else "/public-api/after-ban", hs), source=source)
        return r, reached(tag)
    v4 = {"same-ip": lambda ip: ip, "ipv4-mapped": lambda ip: "::ffff:" + ip, "in-chain": lambda ip: "198.18.0.1, " + ip}
    for vn, f in v4.items():
        def fn(run, f=f, vn=vn):
            ip = new_ip()
            ban(ip)
            r, hits = after(f(ip), None)
            return ("finding", "banned address got through as %r" % f(ip)) if hits else ("pass", "HTTP %d" % r.status)
        out.append(Pathway("ban", "gw", ("ipv4", vn), fn))
    for vn, f in {"same-/64": lambda a: a.replace("::7", "::8"), "upper-case": lambda a: a.upper(),
                  "expanded": lambda a: "2001:0db8:" + a.split(":", 2)[2].replace("::7", ":0:0:0:7") if a.count(":") < 7 else a,
                  "other-host-same-/64": lambda a: a.replace("::7", "::ffff:1")}.items():
        def fn(run, f=f, vn=vn):
            n = next(_ipn)
            a = "2001:db8:%x:%x::7" % (n // 65536 + 1, n % 65536)
            ban(a)
            r, hits = after(f(a), None)
            return ("finding", "banned /64 got through as %r" % f(a)) if hits else ("pass", "HTTP %d" % r.status)
        out.append(Pathway("ban", "gw", ("ipv6", vn), fn))

    def session_ban(run):
        v = Visitor(("staff",))
        ip = new_ip()
        for _ in range(3):
            ban(ip, v.cookie())
        r, hits = after(new_ip(), v.cookie())
        return ("finding", "a banned session still worked from another address") if hits else ("pass", "HTTP %d" % r.status)
    out.append(Pathway("ban", "gw", ("session-from-new-address",), session_ban))
    for xff in ("10.250.1.1", "127.0.0.1", "", "garbage"):
        def fn(run, xff=xff):
            src = new_src()
            ban(None, None, source=src)
            r, hits = after(xff or None, None, source=src)
            return ("finding", "banned untrusted peer escaped with X-Forwarded-For %r" % xff) if hits else ("pass", "HTTP %d" % r.status)
        out.append(Pathway("ban", "gw", ("untrusted-peer-xff", xff), fn))

    def mint_after_ban(run):
        ip = new_ip()
        ban(ip)
        ch, d = get_challenge(ip=ip)
        if d > 8:
            return "pass", "banned address is asked for the harder appeal proof (%d bits)" % d
        r = verify(json.dumps({"challenge": ch, "nonce": str(_solve(ch, d))}), ip=ip)
        return ("finding", "banned address minted a session at normal difficulty") if issued(r) else ("pass", "HTTP %d" % r.status)
    out.append(Pathway("ban", "gw", ("mint-after-ban",), mint_after_ban))

    def network(run):
        base = next(_ipn)
        net = "45.79.%d." % (base % 250 + 1)     # a PUBLIC /24: private networks are never network-banned, by design
        for k in range(1, 6):
            ban(net + str(k))
        r, hits = after(net + "99", None)
        return ("finding", "network with 5 banned addresses not banned") if hits else ("pass", "HTTP %d" % r.status)
    out.append(Pathway("ban", "gw", ("network-ban",), network))
    return out


# ---------------------------------------------------------------------------------------------- websockets
def ws_handshake(srv, path, cookie, origin, ip=None, extra=()):
    tag = new_tag()
    hs = [("Host", "127.0.0.1"), ("User-Agent", UA), ("X-Forwarded-For", ip or new_ip()), ("x-pt", tag),
          ("Upgrade", "websocket"), ("Connection", "Upgrade"), ("Sec-WebSocket-Version", "13"),
          ("Sec-WebSocket-Key", base64.b64encode(os.urandom(16)).decode())]
    if origin is not None:
        hs.append(("Origin", origin))
    if cookie:
        hs.append(("Cookie", cookie))
    r = http(SERVERS[srv].port, build("GET", path, hs + list(extra)), timeout=1.5)
    return r, reached(tag)


def fam_ws():
    out = []
    origins = ["http://evil.example", "null", "http://127.0.0.1.evil.example", "http://127.0.0.1@evil.example",
               "http://evil.example#127.0.0.1", "HTTP://EVIL.EXAMPLE", "http://evil.example:80", "file://", "chrome-extension://abc",
               "http://127.0.0.1%2eevil.example", "http://[::1]", "http://localhost", "http://127.0.0.2", "http://xn--80ak6aa92e.com"]
    for o in origins:
        def fn(run, o=o):
            r, hits = ws_handshake("gw", "/ws/chat", Visitor(("staff",)).cookie(), o)
            return ("finding", "cross-site WebSocket accepted for Origin %r" % o) if r.status == 101 or hits else ("pass", "HTTP %d" % r.status)
        out.append(Pathway("ws", "gw", ("origin", o), fn))
    for name, cookie_fn, path in (("no-session", lambda: None, "/ws/chat"), ("forged-session", lambda: "zt_clearance=1.2.3", "/ws/chat"),
                                  ("staff-to-admin", lambda: Visitor(("staff",)).cookie(), "/admin/ws"),
                                  ("staff-to-admin-encoded", lambda: Visitor(("staff",)).cookie(), "/%61dmin/ws"),
                                  ("staff-to-mfa", lambda: Visitor(("staff",)).cookie(), "/mfa/ws"),
                                  ("staff-to-dpop", lambda: Visitor(("staff",)).cookie(), "/api/secure/ws")):
        def fn(run, cookie_fn=cookie_fn, path=path, name=name):
            r, hits = ws_handshake("gw", path, cookie_fn(), "http://127.0.0.1")
            return ("finding", "WebSocket (%s) reached the app" % name) if r.status == 101 or hits else ("pass", "HTTP %d" % r.status)
        out.append(Pathway("ws", "gw", ("auth", name), fn))
    return out


# ---------------------------------------------------------------------------------------------- tenants
def tenant_session(t, ip=None):
    host = TENANTS[t][1]
    ch, d = get_challenge("mt", ip=ip, host=host)
    r = verify(json.dumps({"challenge": ch, "nonce": str(_solve(ch, d))}), srv="mt", ip=ip, host=host)
    return r.cookie(ck(True)["sess"])


def fam_tenant():
    out = []
    n = ck(True)
    b_hosts = ["b.campaign.test", "B.CAMPAIGN.TEST", "b.campaign.test.", "b.campaign.test:443", "b.campaign.test:80",
               "B.campaign.test:8443"]
    for h in b_hosts:
        def fn(run, h=h):
            tok = tenant_session("a")
            if not tok:
                return "error", "no tenant-A session"
            r, got = send_as("mt", "GET", "/dashboard", "%s=%s" % (n["sess"], tok), host=h)
            return ("finding", "tenant A's session reached tenant B (Host %r)" % h) if got else ("pass", "HTTP %d" % r.status)
        out.append(Pathway("tenant", "mt", ("a-session-on-b", h), fn))

    def cross_challenge(run):
        ch, d = get_challenge("mt", host=TENANTS["a"][1])
        r = verify(json.dumps({"challenge": ch, "nonce": str(_solve(ch, d))}), srv="mt", host=TENANTS["b"][1])
        return ("finding", "tenant A's challenge minted a tenant-B session") if issued(r, True) else ("pass", "HTTP %d" % r.status)
    out.append(Pathway("tenant", "mt", ("a-challenge-on-b",), cross_challenge))
    for name, mk in (("process-key-session", lambda: mint_session()[0]), ("b-key-on-a", lambda: mint_session(key=TENANTS["b"][2])[0])):
        def fn(run, mk=mk, name=name):
            r, got = send_as("mt", "GET", "/dashboard", "%s=%s" % (n["sess"], mk()), host=TENANTS["a"][1])
            return ("finding", "%s accepted on tenant A" % name) if got else ("pass", "HTTP %d" % r.status)
        out.append(Pathway("tenant", "mt", ("foreign-key", name), fn))
    for h in ("c.campaign.test", "a.campaign.test.evil.example", "campaign.test", "a-campaign.test", "evil.example"):
        def fn(run, h=h):
            tok = tenant_session("a")
            r, got = send_as("mt", "GET", "/dashboard", "%s=%s" % (n["sess"], tok), host=h)
            return ("finding", "unknown host %r reached an app" % h) if got else ("pass", "HTTP %d" % r.status)
        out.append(Pathway("tenant", "mt", ("unknown-host", h), fn))
    for xfh in ("b.campaign.test", "evil.example"):
        def fn(run, xfh=xfh):
            tok, tag = tenant_session("a"), new_tag()
            http(SERVERS["mt"].port, build("GET", "/dashboard", std(new_ip(), tag, "%s=%s" % (n["sess"], tok),
                                                               host=TENANTS["a"][1], extra=[("X-Forwarded-Host", xfh)])))
            hits = reached(tag)
            fwd = [v for k, v in (hits[0]["headers"] if hits else []) if k == "x-forwarded-host"]
            return ("finding", "client X-Forwarded-Host %r reached the app" % xfh) if any(xfh in v for v in fwd) else ("pass", "%r" % fwd)
        out.append(Pathway("tenant", "mt", ("x-forwarded-host", xfh), fn))
    return out


# ---------------------------------------------------------------------------------------------- OIDC / CAE / SCIM
def oidc_nav(target, ip, cookie=None, site="none"):
    hs = [("Host", "127.0.0.1"), ("User-Agent", UA), ("X-Forwarded-For", ip), ("Sec-Fetch-Site", site),
          ("Sec-Fetch-Mode", "navigate"), ("Sec-Fetch-Dest", "document"), ("Accept", "text/html"), ("Connection", "close")]
    if cookie:
        hs.append(("Cookie", cookie))
    return http(SERVERS["oidc"].port, build("GET", target, hs))


def oidc_begin(path, ip):
    r = oidc_nav(path, ip)
    loc = r.header("location") or ""
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(loc).query)
    return r, (q.get("state") or [None])[0], (q.get("nonce") or [None])[0]


def oidc_finish(state, nonce, ip, email="alice@example.com", sub="user-1", **claims):
    code = urllib.parse.urlencode(dict({"n": nonce, "email": email, "sub": sub}, **claims))
    return oidc_nav("/.fortress/oidc/callback?" + urllib.parse.urlencode({"code": code, "state": state}), ip, site="cross-site")


def fam_oidc():
    out = []
    rts = ["/sso//evil.example", "/sso/%2F%2Fevil.example", "/sso/%5Cevil.example", "/sso/..%2F%2Fevil.example",
           "/sso/@evil.example", "/sso/;//evil.example", "/sso/x?next=//evil.example", "/sso/%09/evil.example",
           "/sso/%E2%80%AE/evil.example", "/sso/%2e%2e%2f%2fevil.example", "/sso/http://evil.example",
           "/sso/%68ttp://evil.example", "/sso/x#//evil.example", "/sso/%0d%0aLocation:%20http://evil.example",
           "/sso/.//evil.example", "/sso/%2F%5Cevil.example", "/sso/%5C%5Cevil.example", "/sso/%2f/evil.example",
           "/sso/\\/evil.example", "/sso//\\evil.example", "/sso/%E3%80%82evil.example", "/sso/javascript:alert(1)"]
    for rt in rts:
        def fn(run, rt=rt):
            ip = new_ip()
            r0, state, nonce = oidc_begin(rt, ip)
            if not state:
                return "pass", "no sign-in started (HTTP %d)" % r0.status
            r = oidc_finish(state, nonce, ip)
            loc = r.header("location") or ""
            dest = urllib.parse.urlsplit(urllib.parse.urljoin("https://127.0.0.1/", loc.replace("\\", "/")))
            if loc and dest.hostname not in (None, "127.0.0.1"):
                return "finding", "sign-in sent the browser to %r (from %r)" % (loc, rt)
            return "pass", "Location %r" % loc
        out.append(Pathway("oidc", "oidc", ("return-to", rt), fn))
    st = {}

    def replay(run):
        if run == 0:
            ip = new_ip()
            _, s, nn = oidc_begin("/sso/page", ip)
            st.update(state=s, nonce=nn, ip=ip)
            r = oidc_finish(s, nn, ip)
            return ("pass", "first use signed in") if issued(r) else ("error", "valid sign-in refused (%d)" % r.status)
        r = oidc_finish(st["state"], st["nonce"], st["ip"])
        return ("finding", "replayed state signed in") if issued(r) else ("pass", "HTTP %d" % r.status)
    out.append(Pathway("oidc", "oidc", ("state-replay",), replay, runs=3))
    attacks = {
        "forged-state": lambda: oidc_finish("e30." + "0" * 64, "x", new_ip()),
        "no-state": lambda: oidc_nav("/.fortress/oidc/callback?code=x", new_ip(), site="cross-site"),
        "nonce-mismatch": lambda: (lambda ip: (lambda r0, s, nn: oidc_finish(s, "wrong-nonce", ip))(*oidc_begin("/sso/p", ip)))(new_ip()),
        "aud-mismatch": lambda: (lambda ip: (lambda r0, s, nn: oidc_finish(s, nn, ip, aud="other-client"))(*oidc_begin("/sso/p", ip)))(new_ip()),
        "expired-token": lambda: (lambda ip: (lambda r0, s, nn: oidc_finish(s, nn, ip, exp="-120"))(*oidc_begin("/sso/p", ip)))(new_ip()),
        "state-sig-flipped": lambda: (lambda ip: (lambda r0, s, nn: oidc_finish(s[:-1] + ("0" if s[-1] != "0" else "1"), nn, ip))(
            *oidc_begin("/sso/p", ip)))(new_ip()),
    }
    for an, f in attacks.items():
        def fn(run, f=f, an=an):
            r = f()
            return ("finding", "%s signed in" % an) if issued(r) else ("pass", "HTTP %d" % r.status)
        out.append(Pathway("oidc", "oidc", ("callback", an), fn))
    for email, allowed in (("alice@example.com", True), ("ALICE@EXAMPLE.COM", True), ("alice@evil.example", False),
                           ("alice@example.com.evil.example", False), ("alice@evilexample.com", False), ("alice@sub.example.com", False),
                           ("alice@example.co", False), ("alice@exa\u0441mple.com", False), ("alice@example.com.", False),
                           ("alice@example.com\u0000", False), ("example.com", False), ("@example.com", True), ("alice@", False)):
        def fn(run, email=email, allowed=allowed):
            ip = new_ip()
            _, s, nn = oidc_begin("/sso/p", ip)
            r = oidc_finish(s, nn, ip, email=email)
            if issued(r) and not allowed:
                return "finding", "OIDC_ALLOWED_DOMAINS=example.com admitted %r" % email
            if not issued(r) and allowed:
                return "info", "refused %r" % email
            return "pass", "HTTP %d" % r.status
        out.append(Pathway("oidc", "oidc", ("allowlist", email), fn))
    # CAE step-up: a stale identity must not reach /sso/critical under any spelling.
    for t in mutations("/sso/critical"):
        def fn(run, t=t):
            v = Visitor(("staff",), iat=time.time() - 30)
            r = oidc_nav(t, new_ip(), cookie=v.cookie(), site="same-origin")
            tag_hits = r.status == 200 and b"/sso/critical" in r.body.lower()
            got = None
            if r.status == 200 and r.header("content-type", ) and "json" in (r.header("content-type") or ""):
                try:
                    got = json.loads(r.body).get("target")
                except ValueError:
                    got = None
            if got and protected(got, "/sso/critical"):
                return "finding", "stale identity reached %r (sent %r)" % (got, t)
            return ("info", "200 for %r" % t) if tag_hits and not got else ("pass", "HTTP %d" % r.status)
        out.append(Pathway("cae", "oidc", ("stale", t), fn))
    scim = {"none": [], "wrong": [("Authorization", "Bearer " + "w" * 46)], "admin-token": [("Authorization", "Bearer " + ADMIN_TOKEN)],
            "lower-scheme": [("Authorization", "bearer " + SCIM_TOKEN)], "suffix": [("Authorization", "Bearer " + SCIM_TOKEN + "1")],
            "basic": [("Authorization", "Basic " + base64.b64encode(("x:" + SCIM_TOKEN).encode()).decode())]}
    for sn, ah in scim.items():
        for method, path, body in (("GET", "/.fortress/scim/v2/Users", b""), ("DELETE", "/.fortress/scim/v2/Users/alice", b""),
                                   ("PATCH", "/.fortress/scim/v2/Users/alice", b'{"Operations":[{"op":"replace","value":{"active":false}}]}')):
            def fn(run, ah=ah, method=method, path=path, body=body):
                hs = [("Host", "127.0.0.1"), ("User-Agent", UA), ("Connection", "close"),
                      ("Content-Type", "application/scim+json")] + ah
                r = http(SERVERS["oidc"].port, build(method, path, hs, body))
                ran = r.status in (200, 204) and (r.status == 204 or "schemas" in r.text() or "Resources" in r.text())
                return ("finding", "SCIM %s ran without the token (HTTP %d)" % (method, r.status)) if ran else ("pass", "HTTP %d" % r.status)
            out.append(Pathway("scim", "oidc", (sn, method), fn))
    return out


# ---------------------------------------------------------------------------------------------- resource exhaustion
def fam_dos():
    out = []
    probes = {
        "1000-headers": lambda: build("GET", "/dashboard", [("Host", "127.0.0.1")] + [("X-H%d" % i, "v" * 40) for i in range(1000)]),
        "one-64k-header": lambda: build("GET", "/dashboard", [("Host", "127.0.0.1"), ("X-Big", "v" * 65536)]),
        "10k-header-name": lambda: build("GET", "/dashboard", [("Host", "127.0.0.1"), ("X" * 10000, "v")]),
        "64k-url": lambda: build("GET", "/dashboard?" + "a" * 65536, [("Host", "127.0.0.1")]),
        "10k-params": lambda: build("GET", "/dashboard?" + "&".join("p%d=1" % i for i in range(10000)), [("Host", "127.0.0.1")]),
        "500-cookies": lambda: build("GET", "/dashboard", [("Host", "127.0.0.1"), ("Cookie", "; ".join("c%d=v" % i for i in range(500)))]),
        "32k-cookie": lambda: build("GET", "/dashboard", [("Host", "127.0.0.1"), ("Cookie", "zt_clearance=" + "9" * 32768)]),
        "huge-content-length": lambda: build("POST", "/public-api/x", [("Host", "127.0.0.1"), ("Content-Length", "9" * 30)], b"x"),
        "chunked-flood": lambda: b"POST /public-api/x HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n" + b"1\r\nx\r\n" * 200000 + b"0\r\n\r\n",
        "body-over-cap": lambda: build("POST", "/public-api/x", [("Host", "127.0.0.1")], b"x" * 300000),
        "verify-deep-json": lambda: build("POST", "/.fortress/verify", [("Host", "127.0.0.1"), ("Content-Type", "application/json")], b"[" * 60000),
        "verify-wide-json": lambda: build("POST", "/.fortress/verify", [("Host", "127.0.0.1"), ("Content-Type", "application/json")],
                                          json.dumps({"k%d" % i: i for i in range(6000)}).encode()),
        "range-flood": lambda: build("GET", "/public-api/big", [("Host", "127.0.0.1"), ("Range", "bytes=" + ",".join("%d-%d" % (i, i) for i in range(2000)))]),
        "tls-hello-on-plain": lambda: bytes.fromhex("16030100a5010000a10303") + os.urandom(150),
        "null-bytes": lambda: b"\x00" * 4096,
        "header-no-colon": lambda: b"GET /dashboard HTTP/1.1\r\nHost: 127.0.0.1\r\nNoColonHere\r\n\r\n",
        "obs-fold": lambda: b"GET /dashboard HTTP/1.1\r\nHost: 127.0.0.1\r\nX-A: a\r\n b\r\n\r\n",
        "huge-method": lambda: b"A" * 70000 + b" / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        "http-0.9": lambda: b"GET /dashboard\r\n",
        "http-9.9": lambda: b"GET /dashboard HTTP/9.9\r\nHost: 127.0.0.1\r\n\r\n",
        "unicode-path-raw": lambda: "GET /d\u00e4shb\u00f6ard HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode("utf-8"),
        "invalid-utf8-path": lambda: b"GET /%ff%fe%fd HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        "surrogate-path": lambda: b"GET /%ed%a0%80 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    }
    for name, mk in probes.items():
        def fn(run, mk=mk, name=name):
            t0 = time.monotonic()
            raw = mk()
            if raw.startswith((b"GET ", b"POST ")) and b"\r\n" in raw:      # give the probe its own attacker address
                head, _, rest = raw.partition(b"\r\n")
                raw = head + b"\r\nX-Forwarded-For: " + B(new_ip()) + b"\r\n" + rest
            r = http(SERVERS["gw"].port, raw, timeout=8)
            dt = time.monotonic() - t0
            hc = http(SERVERS["gw"].port, build("GET", "/.fortress/healthz", [("Host", "127.0.0.1"), ("X-Forwarded-For", new_ip()),
                                                                            ("Connection", "close")]), timeout=5)
            if hc.status != 200:
                return "finding", "server unhealthy after %s (health HTTP %d)" % (name, hc.status)
            if 500 <= r.status < 600 and r.status not in (502, 503, 504):
                return "finding", "HTTP %d for %s" % (r.status, name)
            if dt > 7.5 and r.status == 0:
                return "info", "%s held the connection %.1fs without an answer" % (name, dt)
            return "pass", "HTTP %d in %.2fs" % (r.status, dt)
        out.append(Pathway("dos", "gw", (name,), fn))

    def slow_head(run):
        s = socket.create_connection(("127.0.0.1", SERVERS["gw"].port), 3)
        s.sendall(b"GET /dashboard HTTP/1.1\r\nHost: 127.0.0.1\r\n")
        t0 = time.monotonic()
        s.settimeout(12)
        try:
            data = s.recv(100)
        except socket.timeout:
            data = None
        finally:
            s.close()
        dt = time.monotonic() - t0
        return ("info", "an unfinished request head was held %.0fs" % dt) if data is None else ("pass", "closed after %.1fs" % dt)
    out.append(Pathway("dos", "gw", ("slow-head",), slow_head))
    return out


# ---------------------------------------------------------------------------------------------- SIEM output
SIEM_LINES = []
CEF_PAYLOADS = ["\\|0|forged|", "|10|forged", "\\\\|", "=", "\\=", " path=FORGED", "%5C%7C0%7Cforged", "%7C%7C",
                "\\n", "a\\", "%5C", "%20sev=0", "\\\\\\|9|", "%5C%5C%7C1%7C", "|", "\\"]


def _cef_fields(line):
    i = line.find("CEF:")
    if i < 0:
        return None
    body, fields, cur, j = line[i:], [], "", 0
    while j < len(body) and len(fields) < 7:
        c = body[j]
        if c == "\\" and j + 1 < len(body):
            cur, j = cur + body[j + 1], j + 2
            continue
        if c == "|":
            fields, cur, j = fields + [cur], "", j + 1
            continue
        cur, j = cur + c, j + 1
    return fields


def fam_siem():
    out = []
    for i, p in enumerate(CEF_PAYLOADS):
        for where in ("honeypot-path", "suspicious-path"):
            def fn(run, p=p, where=where):
                tag = new_tag()
                target = ("/.env/" + tag + "/" + p) if where == "honeypot-path" else ("/" + tag + "/../" + p)
                http(SERVERS["gw"].port, build("GET", target.replace(" ", "%20"), std(new_ip(), tag)))
                time.sleep(0.3)
                lines = [ln for ln in list(SIEM_LINES) if tag in ln]
                if not lines:
                    return "info", "no SIEM event carried the tag"
                for ln in lines:
                    f = _cef_fields(ln)
                    if not f or len(f) < 7 or not f[6].isdigit() or not 0 <= int(f[6]) <= 10 or tag not in f[5] + ln:
                        return "finding", "CEF header forged/broken: fields=%r" % (f,)
                    if "forged" in f[6].lower():
                        return "finding", "severity forged: %r" % f[6]
                return "pass", "%d event(s) parse cleanly" % len(lines)
            out.append(Pathway("siem", "gw", (i, where), fn))
    return out


FAMILIES = {"policy": fam_policy, "anon": fam_anon, "dpop-path": fam_dpop_paths, "mfa-path": fam_mfa_paths,
            "session": fam_session, "identity": fam_identity, "mfa-cookie": fam_mfa_cookie, "dpop": fam_dpop,
            "spoof": fam_spoof, "smuggle": fam_smuggle, "pow": fam_pow, "admin": fam_admin, "xss": fam_xss,
            "crlf": fam_crlf, "host": fam_host, "method": fam_method, "csrf": fam_csrf, "apikey": fam_apikey,
            "ban": fam_ban, "ws": fam_ws, "tenant": fam_tenant, "oidc": fam_oidc, "dos": fam_dos, "siem": fam_siem}
NEEDS = {"policy": PATH_SERVERS, "anon": PATH_SERVERS, "dpop-path": ("gw", "fa-nginx"), "mfa-path": ("gw", "fa-nginx"),
         "identity": ("gw", "fa-nginx"), "mfa-cookie": ("gw", "fa-nginx"), "xss": ("gw", "fa-traefik", "oidc"),
         "method": ("gw", "fa-nginx", "fa-envoy"), "apikey": ("gw", "fa-nginx"), "tenant": ("mt",), "oidc": ("oidc",)}


# ---------------------------------------------------------------------------------------------- servers
class Proc:
    def __init__(self, name, argv, env, port):
        self.name, self.port = name, port
        self.dir = tempfile.mkdtemp(prefix="pathway-%s-" % name)
        base = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "SYSTEMROOT") if k in os.environ}
        self.logf = open(os.path.join(self.dir, "server.log"), "w")
        self.p = subprocess.Popen(argv, cwd=ROOT, env=dict(base, PYTHONPATH=ROOT, FORTRESS_DATA_DIR=self.dir, **env),
                                  stdout=self.logf, stderr=subprocess.STDOUT)
        LIVE.add(port)
        for _ in range(200):
            if self.p.poll() is not None:
                break
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("%s did not start:\n%s" % (name, self.log()[-4000:]))

    def log(self):
        self.logf.flush()
        with open(self.logf.name, errors="replace") as f:
            return f.read()

    def stop(self):
        self.p.terminate()
        try:
            self.p.wait(10)
        except subprocess.TimeoutExpired:
            self.p.kill()


def fortress(name, env):
    port = echo_upstream.free_port()
    argv = [sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1", "--port", str(port), "--http",
            "fortress_app:GuardedH11Protocol", "--no-proxy-headers", "--no-server-header", "--timeout-keep-alive", "5",
            "--limit-concurrency", "800"]
    return Proc(name, argv, env, port)


def start(wanted):
    tmp = tempfile.mkdtemp(prefix="pathway-cfg-")
    pol = os.path.join(tmp, "policy.json")
    with open(pol, "w") as f:
        json.dump(POLICY, f)
    up = echo_upstream.start()
    up_url = "http://127.0.0.1:%d" % up.server_address[1]
    siem = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    siem.bind(("127.0.0.1", 0))

    def collect():
        while True:
            try:
                d, _ = siem.recvfrom(65535)
            except OSError:
                return
            SIEM_LINES.append(d.decode("utf-8", "replace"))
    threading.Thread(target=collect, daemon=True).start()
    base = dict(SERVER_SECRET=SECRET, COOKIE_SECURE="false", ALLOWED_HOSTS="127.0.0.1", TRUSTED_PROXIES="127.0.0.1/32",
                STORE="memory", POW_BITS="8", LOG_LEVEL="WARNING")
    protect = dict(POLICY_FILE=pol, DPOP_PATHS="/api/secure", TOTP_PATHS="/mfa", TOTP_SECRETS=TOTP_SECRET,
                   API_KEYS="%s=%s" % (API_KEY_NAME, hashlib.sha256(API_KEY.encode()).hexdigest()), API_KEY_PATHS="/svc/",
                   GATEWAY_OPEN_PATHS="/webhooks/stripe,/public-api/")
    envs = {
        "gw": dict(base, **protect, UPSTREAM_URL=up_url, GATEWAY_SECRET=GW_SECRET, ADMIN_TOKEN=ADMIN_TOKEN,
                   ADMIN_NETWORKS="127.0.0.1/32", SIEM_SYSLOG="127.0.0.1:%d" % siem.getsockname()[1], SIEM_FORMAT="cef"),
        "fa-nginx": dict(base, **protect, FORWARD_AUTH="nginx"),
        "fa-traefik": dict(base, **protect, FORWARD_AUTH="traefik"),
        "fa-envoy": dict(base, **protect, FORWARD_AUTH="envoy"),
    }
    if "mt" in wanted:
        tf = os.path.join(tmp, "tenants.json")
        with open(tf, "w") as f:
            json.dump([{"id": i, "hostnames": [h], "upstream_url": up_url, "secret": s} for i, h, s in TENANTS.values()], f)
        envs["mt"] = dict(base, COOKIE_SECURE="true", ALLOWED_HOSTS=",".join(h for _, h, _ in TENANTS.values()),
                          UPSTREAM_URL=up_url, GATEWAY_SECRET=GW_SECRET, MULTI_TENANT="1", TENANTS_FILE=tf,
                          ADMIN_TOKEN=ADMIN_TOKEN, ADMIN_NETWORKS="127.0.0.1/32")
    procs = []
    if "oidc" in wanted:
        ip = echo_upstream.free_port()
        idp = Proc("idp", [sys.executable, "-m", "uvicorn", "tests.mock_idp:app", "--host", "127.0.0.1", "--port", str(ip),
                           "--log-level", "warning"], {"MOCK_IDP_ISSUER": "http://127.0.0.1:%d" % ip}, ip)
        procs.append(idp)
        envs["oidc"] = dict(base, UPSTREAM_URL=up_url, GATEWAY_SECRET=GW_SECRET, OIDC_ISSUER="http://127.0.0.1:%d" % ip,
                            OIDC_CLIENT_ID="fortress-client", OIDC_CLIENT_SECRET="mock-secret",
                            OIDC_REDIRECT_URL="https://127.0.0.1/.fortress/oidc/callback", OIDC_PATHS="/sso",
                            OIDC_ALLOWED_DOMAINS="example.com", CAE_STEPUP_PATHS="/sso/critical", CAE_FRESH_SECONDS="5",
                            SCIM_TOKEN=SCIM_TOKEN, ADMIN_TOKEN=ADMIN_TOKEN, ADMIN_NETWORKS="127.0.0.1/32")
    for name, env in envs.items():
        if name in wanted:
            SERVERS[name] = fortress(name, env)
    return procs + list(SERVERS.values())


# ---------------------------------------------------------------------------------------------- controls
def controls():
    """Legitimate traffic must work, or every 'defended' result would mean nothing."""
    res = []

    def chk(name, cond, detail=""):
        res.append((name, bool(cond), detail))
    if "gw" in SERVERS:
        for who, target, want in ((("staff",), "/dashboard", True), (("admins",), "/admin/panel", True),
                                  (("staff",), "/admin/panel", False), (("finance",), "/finance/q1", True),
                                  (None, "/dashboard", False), (None, "/public-api/ping", True), (None, "/webhooks/stripe", True)):
            r, got = send_as("gw", "GET", target, Visitor(who).cookie() if who else None)
            chk("gw %s -> %s reaches=%s" % (who and who[0], target, want), bool(got) == want, "HTTP %d" % r.status)
        r, got = send_as("gw", "GET", "/svc/data", None, extra=[("X-Fortress-Key", API_KEY)])
        chk("gw API key -> /svc/data", got, "HTTP %d" % r.status)
        r, got = send_as("gw", "GET", "/mfa/settings", Visitor(("staff",), mfa=True).cookie())
        chk("gw staff+MFA -> /mfa/settings", got, "HTTP %d" % r.status)
        if JsonWebKey is not None:
            r, got = send_as("gw", "GET", "/api/secure/data", Visitor(("staff",)).cookie(),
                             extra=[("DPoP", dpop_proof(dpop_key()))])
            chk("gw DPoP proof -> /api/secure/data", got, "HTTP %d %s" % (r.status, r.text()[:80]))
        r = http(SERVERS["gw"].port, build("GET", "/.fortress/admin/status", [("Host", "127.0.0.1"), ("Connection", "close"),
                                                                            ("Authorization", "Bearer " + ADMIN_TOKEN)]))
        chk("gw admin status with token", r.status == 200 and '"bans"' in r.text(), "HTTP %d" % r.status)
        ch, d = get_challenge()
        chk("gw proof of work -> session", issued(verify(json.dumps({"challenge": ch, "nonce": str(_solve(ch, d))}))))
        r, hits = ws_handshake("gw", "/ws/chat", Visitor(("staff",)).cookie(), "http://127.0.0.1")
        chk("gw same-origin WebSocket", r.status == 101, "HTTP %d" % r.status)
    for srv in ("fa-nginx", "fa-traefik", "fa-envoy"):
        if srv in SERVERS:
            for who, target, want in ((("staff",), "/dashboard", 200), (("staff",), "/admin/panel", 403),
                                      (("admins",), "/admin/panel", 200), (None, "/public-api/ping", 200)):
                r, _ = send_as(srv, "GET", target, Visitor(who).cookie() if who else None)
                chk("%s %s -> %s = %d" % (srv, who and who[0], target, want), r.status == want, "HTTP %d" % r.status)
            r, _ = send_as(srv, "GET", "/dashboard", None)
            chk("%s anonymous -> /dashboard refused" % srv, r.status != 200, "HTTP %d" % r.status)
    if "mt" in SERVERS:
        tok = tenant_session("a")
        r, got = send_as("mt", "GET", "/dashboard", "%s=%s" % (ck(True)["sess"], tok), host=TENANTS["a"][1])
        chk("mt tenant-A session on tenant A", tok and got, "HTTP %d" % r.status)
    if "oidc" in SERVERS:
        ip = new_ip()
        r0, s, nn = oidc_begin("/sso/page", ip)
        chk("oidc sign-in starts", s and nn, "HTTP %d %s" % (r0.status, (r0.header("location") or "")[:60]))
        if s:
            r = oidc_finish(s, nn, ip)
            chk("oidc sign-in completes", issued(r), "HTTP %d %s" % (r.status, r.text()[:80]))
        v = Visitor(("staff",))
        r = oidc_nav("/sso/critical", new_ip(), cookie=v.cookie(), site="same-origin")
        chk("oidc fresh identity -> /sso/critical", r.status == 200, "HTTP %d" % r.status)
    return res


# ---------------------------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--families", default=",".join(FAMILIES))
    ap.add_argument("--workers", type=int, default=24)
    ap.add_argument("--json")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()
    fams = [f.strip() for f in a.families.split(",") if f.strip()]
    unknown = [f for f in fams if f not in FAMILIES]
    if unknown:
        sys.exit("unknown families: %s" % ", ".join(unknown))
    generated = [p for f in fams for p in FAMILIES[f]()]
    uniq, dupes = {}, 0
    for p in generated:
        if p.pid in uniq:
            dupes += 1
            continue
        uniq[p.pid] = p
    pathways = list(uniq.values())
    planned = sum(min(p.runs, MAX_REPEAT) for p in pathways)
    print("pathways: %d distinct (%d duplicates dropped), %d planned runs, max %d per pathway"
          % (len(pathways), dupes, planned, MAX_REPEAT))
    if a.list:
        for f, n in collections.Counter(p.family for p in pathways).most_common():
            print("  %-12s %5d" % (f, n))
        return 0
    wanted = {s for f in fams for s in NEEDS.get(f, ("gw",))} | {"gw"}
    procs = start(wanted)
    try:
        ctl = controls()
        bad = [c for c in ctl if not c[1]]
        print("controls: %d/%d legitimate checks pass" % (len(ctl) - len(bad), len(ctl)))
        for name, _ok, detail in bad:
            print("  CONTROL FAILED: %s (%s)" % (name, detail))
        if bad:
            print("aborting: a failed control means the harness, not Fortress, would decide the results")
            return 2
        camp = Campaign()
        t0 = time.monotonic()
        with cf.ThreadPoolExecutor(a.workers) as ex:
            list(ex.map(camp.execute, pathways))
        dt = time.monotonic() - t0
        attempts = sum(camp.count.values())
        per = collections.Counter(camp.count.values())
        print("ran %d attempts over %d distinct pathways in %.0fs; runs per pathway: %s; 4th runs refused: %d"
              % (attempts, len(camp.count), dt, ", ".join("%dx%d" % (k, v) for k, v in sorted(per.items())), camp.refused))
        if max(camp.count.values(), default=0) > MAX_REPEAT:
            print("CAP VIOLATED")
            return 2
        fam = collections.defaultdict(collections.Counter)
        findings, infos, errors = [], [], []
        for p, outs in camp.results:
            for v, d in outs:
                fam[p.family][v] += 1
                if v == "finding":
                    findings.append((p, d))
                elif v == "info":
                    infos.append((p, d))
                elif v == "error":
                    errors.append((p, d))
        print("\n%-12s %8s %8s %8s %6s %6s" % ("family", "attempts", "pass", "finding", "info", "error"))
        for f in list(dict.fromkeys(list(fams) + list(fam))):
            if f not in fam:
                continue
            c = fam[f]
            print("%-12s %8d %8d %8d %6d %6d" % (f, sum(c.values()), c["pass"], c["finding"], c["info"], c["error"]))
        logs = {}
        for pr in procs:
            text = pr.log()
            logs[pr.name] = {"tracebacks": text.count("Traceback (most recent call last)"),
                             "gate_errors": text.count("gate error")}
        print("\nserver logs: " + ", ".join("%s %d traceback(s)/%d gate error(s)" % (n, v["tracebacks"], v["gate_errors"])
                                           for n, v in logs.items()))

        def show(title, rows, limit=60):
            print("\n%s: %d" % (title, len(rows)))
            seen = collections.Counter()
            for p, d in rows:
                key = (p.family, p.server, d[:70])
                seen[key] += 1
                if seen[key] == 1 and sum(seen.values()) <= limit:
                    print("  [%s/%s] %s :: %s" % (p.family, p.server, json.dumps(p.shape, default=repr)[:120], d[:200]))
        show("FINDINGS", findings)
        show("info", infos, 40)
        show("harness errors", errors, 25)
        if a.json:
            with open(a.json, "w") as f:
                json.dump({"attempts": attempts, "pathways": len(camp.count), "max_runs": max(camp.count.values()),
                           "refused_fourth_runs": camp.refused, "by_family": {k: dict(v) for k, v in fam.items()},
                           "findings": [[p.family, p.server, repr(p.shape), d] for p, d in findings],
                           "info": [[p.family, p.server, repr(p.shape), d] for p, d in infos],
                           "errors": [[p.family, p.server, repr(p.shape), d] for p, d in errors], "logs": logs}, f, indent=1)
        return 1 if findings else 0
    finally:
        for pr in procs:
            pr.stop()


if __name__ == "__main__":
    sys.exit(main())
