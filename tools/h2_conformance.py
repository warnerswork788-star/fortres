"""Front-door HTTP/2 & HTTP/3 conformance lint.

Fortress is an ASGI app served over HTTP/1.1; it does NOT terminate HTTP/2 or HTTP/3. In every supported
deployment a front door does -- nginx, Envoy, or Istio (Envoy) -- and that is where the H2/H3 frame-level
mitigations belong: CONTINUATION/HPACK-bomb limits, rapid-reset (CVE-2023-44487) control, and HTTP/3 0-RTT
replay protection. This tool lints a terminator config for those settings so a missing one is caught in review
or CI, instead of discovered in an incident.

It is a CONFIGURATION lint: it checks that the recommended directives are present with safe values. It does not
exercise a live server, and it cannot see the terminator's software VERSION (patch your nginx/Envoy for
CVE-2023-44487 regardless). REQUIRED findings fail the run (exit 1); RECOMMENDED findings warn (exit 0).

Usage:  python -m tools.h2_conformance [--type nginx|envoy|istio|auto] <config-file> [<config-file> ...]
"""
import re
import sys

PASS, WARN, FAIL = "PASS", "WARN", "FAIL"


def _num(pattern, text, lo=None, hi=None):
    """(found, ok, value) for a numeric directive; ok means within [lo, hi] when bounds are given."""
    m = re.search(pattern, text, re.I)
    if not m:
        return False, False, None
    try:
        v = int(m.group(1))
    except (ValueError, IndexError):
        return True, True, None
    ok = (lo is None or v >= lo) and (hi is None or v <= hi)
    return True, ok, v


def _has(pattern, text):
    return bool(re.search(pattern, text, re.I))


def _strip_comments(text):
    """Drop '#' comments (nginx and YAML both use them) so the lint matches real directives, not prose. A lint
    that passes because a setting's NAME appears in a comment is worse than no lint."""
    out = []
    for line in text.splitlines():
        h = line.find("#")
        out.append(line if h < 0 else line[:h])
    return "\n".join(out)


def detect(text):
    t = text.lower()
    if "envoyfilter" in t or "meshconfig" in t or ("istio" in t and "kind:" in t):
        return "istio"
    if "http_connection_manager" in t or "typed_config" in t or "clusters:" in t or "envoy." in t:
        return "envoy"
    if "server {" in t or "http2" in t or "listen" in t or "nginx" in t:
        return "nginx"
    return "nginx"


def _check_nginx(text):
    out = []
    # H2 is "in scope" if a listener enables it OR the config carries http2_* tuning (e.g. a shared snippet
    # included into the TLS vhost) -- so the lint still runs on a config whose `listen` line lives elsewhere.
    h2 = _has(r"http2\s+on|listen[^;]*http2|http2_\w+", text)
    h3 = _has(r"http3\s+on|listen[^;]*(http3|quic)", text)
    if not h2 and not h3:
        out.append((WARN, "http2/http3 not enabled", "no HTTP/2 or HTTP/3 listener found; nothing to harden "
                    "(or termination happens elsewhere)."))
        return out
    found, ok, v = _num(r"http2_max_concurrent_streams\s+(\d+)", text, hi=128)
    out.append((PASS if (found and ok) else FAIL, "http2_max_concurrent_streams <= 128",
                ("set to %s" % v) if found else "MISSING -- caps concurrent streams; a high/unset value amplifies "
                "rapid-reset (CVE-2023-44487). Set e.g. 128."))
    out.append((PASS if _has(r"keepalive_requests\s+\d+", text) else WARN, "keepalive_requests bounded",
                "recycles connections, limiting rapid-reset leverage." if not _has(r"keepalive_requests\s+\d+", text)
                else "set."))
    out.append((PASS if _has(r"large_client_header_buffers\s+\d+", text) else WARN,
                "large_client_header_buffers bounded",
                "bounds header memory (HPACK/CONTINUATION flood)." if not
                _has(r"large_client_header_buffers\s+\d+", text) else "set."))
    for d in ("client_header_timeout", "client_body_timeout"):
        out.append((PASS if _has(d + r"\s+\w+", text) else FAIL, d + " set",
                    "set." if _has(d + r"\s+\w+", text) else "MISSING -- slowloris protection."))
    if h3 and _has(r"ssl_early_data\s+on", text):
        out.append((WARN, "HTTP/3 0-RTT (ssl_early_data) replay",
                    "ssl_early_data on enables 0-RTT; ensure only idempotent/safe requests are accepted early "
                    "(replayable), or disable it."))
    return out


def _check_envoy(text):
    out = []
    found, ok, v = _num(r"max_concurrent_streams:\s*(\d+)", text, hi=128)
    out.append((PASS if (found and ok) else FAIL, "max_concurrent_streams <= 128",
                ("set to %s" % v) if found else "MISSING -- caps concurrent streams; amplifies rapid-reset "
                "(CVE-2023-44487) if unset. Set e.g. 100."))
    found_r, ok_r, vr = _num(r"max_requests_per_connection:\s*(\d+)", text, lo=1)
    out.append((PASS if found_r else FAIL, "max_requests_per_connection set",
                ("set to %s" % vr) if found_r else "MISSING -- recycles connections to blunt rapid-reset floods."))
    out.append((PASS if _has(r"max_headers_count:\s*\d+", text) else WARN, "max_headers_count bounded",
                "set." if _has(r"max_headers_count:\s*\d+", text) else
                "bounds header count (HPACK/CONTINUATION bomb)."))
    out.append((PASS if _has(r"(stream_idle_timeout|request_timeout):", text) else WARN,
                "stream_idle_timeout / request_timeout set",
                "set." if _has(r"(stream_idle_timeout|request_timeout):", text) else "slowloris / stuck-stream "
                "protection."))
    out.append((PASS if _has(r"overload_manager", text) else WARN, "overload_manager present",
                "set." if _has(r"overload_manager", text) else "global resource-pressure shedding (helps under "
                "rapid-reset / flood)."))
    return out


def _check_istio(text):
    out = []
    # Istio runs on Envoy; the H2 knobs arrive via EnvoyFilter / Gateway / ProxyConfig.
    has_knob = _has(r"max_concurrent_streams|max_requests_per_connection|http2_protocol_options", text)
    out.append((PASS if has_knob else FAIL, "Envoy H2 limits applied (EnvoyFilter/Gateway)",
                "present." if has_knob else "MISSING -- Istio terminates on Envoy; apply max_concurrent_streams "
                "(<=128) and max_requests_per_connection via an EnvoyFilter or Gateway, per the Envoy checks."))
    out.append((PASS if _has(r"concurrency:", text) or _has(r"PROXY_CONCURRENCY", text) else WARN,
                "proxy concurrency bounded",
                "set." if _has(r"concurrency:", text) else "bound sidecar worker threads to cap amplification."))
    return out


_CHECKERS = {"nginx": _check_nginx, "envoy": _check_envoy, "istio": _check_istio}


def lint(text, kind="auto"):
    """Return (kind, findings) where findings is a list of (level, check, detail)."""
    text = _strip_comments(text)          # never match a directive name that only appears in a comment
    kind = detect(text) if kind in (None, "auto") else kind
    return kind, _CHECKERS.get(kind, _check_nginx)(text)


def main(argv):
    kind = "auto"
    files = []
    i = 0
    while i < len(argv):
        if argv[i] == "--type":
            kind = argv[i + 1] if i + 1 < len(argv) else "auto"
            i += 2
            continue
        files.append(argv[i])
        i += 1
    if not files:
        print(__doc__.strip())
        return 2
    bad = 0
    for path in files:
        try:
            text = open(path, encoding="utf-8").read()
        except OSError as e:
            print("ERROR  %s: %s" % (path, e))
            bad += 1
            continue
        k, findings = lint(text, kind)
        print("\n# %s  (detected: %s)" % (path, k))
        for level, check, detail in findings:
            print("  %-5s %-45s %s" % (level, check, detail))
            if level == FAIL:
                bad += 1
    print("\n%s" % ("FAIL: required H2/H3 hardening missing." if bad else "OK: required H2/H3 hardening present."))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
