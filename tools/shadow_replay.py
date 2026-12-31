#!/usr/bin/env python3
"""Replay a captured traffic log through Fortress in SHADOW_MODE and report, per request, what it WOULD have done
-- block / step-up / challenge / rate-limit -- without blocking anything or touching your real backend.

Operators rarely enable aggressive settings (strict canon, PoW, AI-scraper tarpits, a new policy) cold. This runs
a capture of real requests through the gate with your candidate settings in audit-only mode, so you see the
would-have decisions (with the same secret/PII redaction the live logs use) before you flip anything on in prod.

Usage:
    SERVER_SECRET=... [your candidate settings, e.g. POW_BITS=20 AI_SCRAPER=block] \\
        python tools/shadow_replay.py capture.jsonl

Capture format: one request per line, either
    {"method": "GET", "path": "/admin?token=x", "headers": {"host": "app.example"}, "ip": "203.0.113.7"}
or a bare "GET /path" (method + path; default host/ip filled in). Blank lines and '#' comments are ignored.

The tool forces SHADOW_MODE=true and points UPSTREAM_URL at a throwaway local stub (so nothing reaches your real
app); everything else comes from your environment, so you test the exact config you are considering.
"""
import json
import logging
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

_VERDICT = {"401": "STEP-UP / AUTH", "403": "BLOCK", "429": "RATE-LIMIT / CHALLENGE",
            "400": "BLOCK (malformed)", "503": "BLOCK (store down)"}


def _stub_upstream():
    """A throwaway backend that 200s everything, so 'would-allow' requests have somewhere to go in gateway mode."""
    class H(BaseHTTPRequestHandler):
        def _ok(self):
            self.send_response(200)
            self.send_header("content-length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = lambda self: self._ok()

        def log_message(self, *a):
            pass
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


def _parse(line):
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    if line.startswith("{"):
        d = json.loads(line)
        return d.get("method", "GET").upper(), d.get("path", "/"), d.get("headers", {}) or {}, d.get("ip", "203.0.113.7")
    parts = line.split()
    method = parts[0].upper() if len(parts) > 1 else "GET"
    path = parts[1] if len(parts) > 1 else parts[0]
    return method, path, {}, "203.0.113.7"


def main(argv):
    if len(argv) < 2:
        sys.exit(__doc__)
    if not os.getenv("SERVER_SECRET"):
        sys.exit("SERVER_SECRET must be set (32+ chars) -- use the same one as the deployment you are modelling.")
    # Force audit-only + a throwaway upstream BEFORE importing the app (config is read at import). Everything else
    # (your candidate settings) is read from the environment you launched this with.
    os.environ["SHADOW_MODE"] = "true"
    os.environ["UPSTREAM_URL"] = "http://127.0.0.1:%d" % _stub_upstream()
    os.environ.setdefault("ALLOWED_HOSTS", "*")
    os.environ["GATEWAY_NO_SECRET_ACK"] = "true"  # nosec B105 -- an ack flag, not a secret; the stub is isolated

    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import fortress_app as F  # noqa: E402
    from fastapi.testclient import TestClient  # noqa: E402
    from fortress import redact  # noqa: E402

    captured = []

    class _Catch(logging.Handler):
        def emit(self, record):
            ev = getattr(record, "ev", None)
            if isinstance(ev, dict) and ev.get("type") == "shadow":
                captured.append(ev)
    # Route fortress records to our capture handler only (keep INFO so shadow events reach us, but don't echo the
    # gate's / proxy client's own log lines to stderr -- the tool's "WOULD ..." lines are the output).
    flog = logging.getLogger("fortress")
    flog.handlers = [_Catch()]
    flog.setLevel(logging.INFO)
    flog.propagate = False
    for noisy in ("httpx", "httpx2", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    reqs = [r for r in (_parse(ln) for ln in open(argv[1], encoding="utf-8", errors="replace")) if r]
    counts = {}
    print("# would-have verdicts (SHADOW_MODE; nothing blocked, your backend untouched)\n")
    for method, path, headers, ip in reqs:
        h = {str(k).lower(): str(v) for k, v in headers.items()}
        h.setdefault("host", "replay.local")
        captured.clear()
        try:
            r = TestClient(F.app, base_url="http://%s" % h["host"], client=(ip, 1234)).request(
                method, path, headers=h)
        except Exception as e:   # noqa: BLE001 - a malformed capture line should not stop the replay
            print("  ERROR     %s %s (%s)" % (method, redact.text(path), type(e).__name__))
            continue
        if captured:                          # SHADOW_MODE turned an access decision into audit-only
            for ev in captured:
                v = _VERDICT.get(str(ev.get("would")), "BLOCK")
                counts[v] = counts.get(v, 0) + 1
                print("  WOULD %-22s %s %s" % (v, method, ev.get("path", redact.text(path))))
        elif r.status_code in (400, 503):     # always enforced, even in shadow (malformed / store down)
            v = _VERDICT.get(str(r.status_code), "BLOCK")
            counts[v] = counts.get(v, 0) + 1
            print("  %-28s %s %s" % (v + " (enforced)", method, redact.text(path)))
        else:
            counts["ALLOW"] = counts.get("ALLOW", 0) + 1
            print("  ALLOW                      %s %s" % (method, redact.text(path)))
    print("\n# summary over %d requests: %s" % (len(reqs), ", ".join("%s=%d" % kv for kv in sorted(counts.items()))))


if __name__ == "__main__":
    main(sys.argv)
