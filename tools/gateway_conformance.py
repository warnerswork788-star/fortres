"""Gateway conformance probe -- run against a DEPLOYED Fortress edge to catch front-door misconfiguration.

A correct Fortress build can still be deployed behind a terminator that strips security headers, leaks a server
banner, or exposes the internal decision endpoint. This probes a live URL and reports PASS / WARN / FAIL for the
things an operator most often gets wrong:

  python -m tools.gateway_conformance --target https://edge.example.com [--sec-prefix /.fortress] [--insecure]

Checks (on the gate's own response to an unauthenticated request):
  * security headers present (X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Content-Security-Policy)
  * HSTS present when the target is https
  * no server-version banner leaked (Server: uvicorn/… )
  * the forward-auth DECISION endpoint (<sec-prefix>/auth) is not usable from outside
  * any cookies the gate sets are HttpOnly, SameSite, and Secure on https

REQUIRED failures exit non-zero. It is a black-box HTTP probe (stdlib only) -- no secrets, no auth needed.
"""
import sys
import urllib.request

PASS, WARN, FAIL = "PASS", "WARN", "FAIL"
_REQUIRED_HEADERS = ("x-content-type-options", "x-frame-options", "referrer-policy", "content-security-policy")


def check_headers(status, headers, is_https):
    """Pure check: `headers` is a dict of lowercased name -> value. Returns [(level, name, detail)]."""
    out = []
    for h in _REQUIRED_HEADERS:
        out.append((PASS, h, headers[h]) if h in headers else (FAIL, h, "MISSING security header"))
    if is_https:
        out.append((PASS, "strict-transport-security", headers["strict-transport-security"])
                   if "strict-transport-security" in headers
                   else (FAIL, "strict-transport-security", "MISSING HSTS on https"))
    xcto = headers.get("x-content-type-options", "")
    if xcto and xcto.lower() != "nosniff":
        out.append((FAIL, "x-content-type-options", "must be 'nosniff', got %r" % xcto))
    server = headers.get("server", "")
    if any(tok in server.lower() for tok in ("uvicorn", "gunicorn", "python", "/")):
        out.append((WARN, "server", "leaks a version banner: %r (set --no-server-header / strip at the proxy)" % server))
    else:
        out.append((PASS, "server", "no version banner" + ((" (%r)" % server) if server else "")))
    return out


def check_cookies(set_cookie_values, is_https):
    out = []
    for sc in set_cookie_values:
        name = sc.split("=", 1)[0].strip()
        low = sc.lower()
        if "httponly" not in low:
            out.append((FAIL, "cookie:" + name, "missing HttpOnly"))
        if "samesite" not in low:
            out.append((WARN, "cookie:" + name, "missing SameSite"))
        if is_https and "secure" not in low:
            out.append((FAIL, "cookie:" + name, "missing Secure on https"))
        if not [o for o in out if o[1] == "cookie:" + name]:
            out.append((PASS, "cookie:" + name, "HttpOnly/SameSite/Secure ok"))
    return out


def check_decision_endpoint(status, body):
    """The forward-auth decision endpoint must not return an allow decision to an outside caller."""
    if status == 200 and ("x-fortress-verified" in body.lower() or body.strip() == ""):
        return [(FAIL, "decision-endpoint", "<sec>/auth returned 200 from outside -- it must be internal-only")]
    return [(PASS, "decision-endpoint", "not externally usable (status %s)" % status)]


def _fetch(url, insecure=False):
    import ssl
    ctx = ssl._create_unverified_context() if insecure else None  # nosec B323 - explicit --insecure opt-in for self-signed staging edges
    req = urllib.request.Request(url, headers={"user-agent": "fortress-conformance/1.0"})
    try:
        r = urllib.request.urlopen(req, timeout=10, context=ctx)  # nosec B310 - operator-supplied target URL
        return r.status, {k.lower(): v for k, v in r.headers.items()}, r.headers.get_all("set-cookie") or [], \
            r.read(2048).decode("latin1", "replace")
    except urllib.error.HTTPError as e:   # a 401/403/404 is a normal, useful answer here
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.headers.get_all("set-cookie") or [], \
            (e.read(2048).decode("latin1", "replace") if e.fp else "")


def probe(target, sec_prefix="/.fortress", insecure=False):
    target = target.rstrip("/")
    is_https = target.lower().startswith("https://")
    findings = []
    status, headers, cookies, _ = _fetch(target + "/", insecure)
    findings += check_headers(status, headers, is_https)
    findings += check_cookies(cookies, is_https)
    dstatus, _dh, _dc, dbody = _fetch(target + sec_prefix + "/auth", insecure)
    findings += check_decision_endpoint(dstatus, dbody)
    return findings


def main(argv):
    if "--target" not in argv:
        print(__doc__.strip())
        return 2
    target = argv[argv.index("--target") + 1]
    sec = argv[argv.index("--sec-prefix") + 1] if "--sec-prefix" in argv else "/.fortress"
    insecure = "--insecure" in argv
    findings = probe(target, sec, insecure)
    bad = 0
    for level, name, detail in findings:
        print("  %-5s %-32s %s" % (level, name, detail))
        if level == FAIL:
            bad += 1
    print("\n%s (%d checks, %d failed)" % ("OK" if not bad else "CONFORMANCE FAILURES", len(findings), bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
