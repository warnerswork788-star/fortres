"""
Hardened FastAPI app and gateway, v16 (defense in depth, not a guarantee). Python 3.11+.

Run:
    pip install fastapi uvicorn            # optional: redis
    export SERVER_SECRET=$(python -c "import secrets;print(secrets.token_hex(32))")
    export ALLOWED_HOSTS=example.com       # your real hostnames, comma-separated
    export TRUSTED_PROXIES=10.0.0.0/8      # only if behind a reverse proxy/CDN
    uvicorn fortress_app:app --http fortress_app:GuardedH11Protocol --host 0.0.0.0 --port 8000 \
        --no-proxy-headers --no-server-header --timeout-keep-alive 5 --limit-concurrency 200 --ws-max-size 1048576

Optional env: FORCED_RATE_MAX, FORTRESS_DATA_DIR (default ~/.local/share/fortress, mode 0700), POW_BITS, OVERLOAD_IP_MAX,
STORE=sqlite|redis|memory (default sqlite: any number of workers on ONE host; redis: several
hosts; memory: single worker only), REDIS_URL, STORE_PATH, APP_DB, GLOBAL_RATE_MAX, GLOBAL_MINT_SOFT, SOFT_LIMIT,
RATE_LIMIT_MAX, RATE_LIMIT_WINDOW,
AUTH_RATE_MAX, SESSION_RATE_MAX, BAN_TTL, STRIKE_LIMIT, STRIKE_TTL, MAX_BODY_BYTES,
POW_DIFFICULTY, SESSION_TTL, STORE_TIMEOUT, BIND_IP (tie sessions to client IP), TRUST_UNIX_SOCKET
(proxy talks to you over a unix socket), COOKIE_SECURE ("false" only for plain-HTTP dev),
FAIL_OPEN (allow traffic if Redis is down; default closed), LOG_LEVEL, TRUST_CLOUDFLARE (default true),
CLOUDFLARE_IPS (override Cloudflare's published ranges).

Fixed in v16 by testing what v15 had left untested (Kubernetes, Traefik, Redis with several copies, real DNS):
  1. Kubernetes: the container refused to start on the manifest's root-owned volume ("owned by another user").
     A data dir owned by someone else now gets a private subfolder fortress-<uid> (0700, symlinks refused).
  2. Kubernetes: the example exposed /.fortress/auth through the public ingress, so anyone could ask Fortress for
     verdicts on made-up requests. Only the browser-check pages are routed to Fortress now.
  3. Traefik removes Upgrade from auth requests, which hid WebSocket handshakes from the cross-site WebSocket
     check; Sec-WebSocket-Key now marks a handshake too. Behind a load balancer Traefik reported the balancer as
     every visitor: the example now uses trustForwardHeader with its entry point's trustedIPs, and strips
     client-sent X-Forwarded-Uri/-Method/-Host so the request description still can't be chosen by a client.
  4. A hung store (Redis not answering) held every request open: store calls now time out (STORE_TIMEOUT,
     default 2 s) and fail closed with 503; Redis sockets get the same timeout.
  5. Search engines: verification results were cached per address only, so one wrong claim from a crawler's
     address could lock out the real crawler for 10 minutes; now cached per address and claimed engine.
  6. Real Traefik 3.6 (19 attacks): the example Traefik config set no upload limit, so an 11 MB upload reached the
     app; it now has a 10 MB buffering limit like the nginx and Caddy examples.

Plug-in mode (v15): FORWARD_AUTH=nginx|traefik|caddy. Your existing proxy (nginx auth_request, Traefik
  forwardAuth, Caddy forward_auth, Kubernetes ingress-nginx auth-url) keeps routing and asks Fortress about every
  request at /.fortress/auth; Fortress serves only its browser check under /.fortress/. Ready configs: examples/.
  - Only TRUSTED_PROXIES may ask (required setting). The named proxy's headers are the ONLY description of the
    original request that is read; another proxy's headers or duplicate copies (a client trying to get /admin
    judged as an open webhook path) are refused. The gate's own paths are never judged as "your app".
  - nginx understands only 2xx/401/403 from auth: refusals become 401 (check page via error_page) or 403, with
    the real status in X-Fortress-Status. Traefik/Caddy return the real status and the check page directly.
  - X-Fortress-Verified/-Crawler/-Auth are always returned (crawler "none" for people): Caddy 2.6 passed a
    literal "{http.reverse_proxy.header...}" placeholder to the app when a copied header was missing.
  - Caddy sends WebSocket handshakes to the auth endpoint with Upgrade on: answered over HTTP (denial response).
  - The check page's ?rd= return path (ingress auth-signin) only goes to a page on the same site.
  Tested: 19 attacks each through a REAL nginx and a REAL Caddy running the shipped example configs.
  Found by them: the example Caddyfile removed client headers AFTER forward_auth (Caddy's directive order), which
  deleted Fortress's headers; fixed with a route block.

Closed in v14 (the former gateway limits), each attacked by a new series in attacks/run_attacks.py:
  1. Search engines: DNS-verified crawlers (reverse + forward lookup, never User-Agent) may GET/HEAD pages, so
     sites stay in search results. Lookups fail closed, are cached and capped (CRAWLER_DNS_MAX/min), so fake
     "Googlebot" floods can't bypass the gate or become a DNS flood. googleusercontent.com is not trusted.
  2. WebSockets: gated like pages (session or open path), Origin must be one of your names (cross-site
     WebSocket hijacking), message size/rate/idle limits, open connections capped per session and per address,
     closed on session expiry or ban. The slowloris guard releases its timer and per-IP slot on upgrade
     (otherwise every WebSocket died after HEADER_TIMEOUT and each one leaked a connection slot).
  3. Browser-driving bots / AI agents: browsers announcing automation (WebDriver, headless) get no session
     (ALLOW_AUTOMATION=true to allow); page loads are paced per session (SESSION_NAV_MAX/min, sliding window);
     after SESSION_NAV_BUDGET pages the session is revoked and must pass the check again.
  4. Going around the gateway: UPSTREAM_UNIX_SOCKET (an app on a socket file is unreachable from any network);
     a startup warning when UPSTREAM_URL resolves to a public address; app-side X-Fortress-Auth snippets.
  5. Found while attacking: WebSocket handshake headers to the app were mangled (bytes names), so the app saw
     neither the client address nor the shared secret. Fixed and covered by X03.
  What no code can promise: an agent that hides its automation and browses at human speed looks like a
  person (it still pays proof-of-work, pacing and bans); bandwidth floods need your host's network or a CDN.

Gateway mode (v13): protect ANY web app, in any language, without changing it.
    export UPSTREAM_URL=http://127.0.0.1:3000   # your app; make it reachable ONLY through Fortress
  Every request passes the gate first. A visitor without a session gets a short "checking your browser" page
  (proof-of-work), then continues to your app. The gate's own endpoints move to /.fortress/.
  Toward your app: X-Forwarded-For/X-Real-IP are the verified client address (any client-sent copy, Forwarded,
  True-Client-IP, X-Original-URL, X-HTTP-Method-Override and other spoofable headers are removed); the gate's
  cookie is never forwarded; X-Fortress-Verified says whether the visitor holds a session; with GATEWAY_SECRET
  set, X-Fortress-Auth carries it so your app can reject anything that did not come through Fortress.
  From your app: Server/X-Powered-By removed, the gate's cookie can't be overwritten, shared caching is made
  private (a CDN must not hand gated pages to unverified visitors), nosniff/referrer/frame defaults added if
  missing; your app's own CSP and headers are kept.
  Cross-site non-GET requests are refused (CSRF protection for your app); open paths (GATEWAY_OPEN_PATHS) let
  webhooks and public APIs through without a session but with every other check, and only for plain paths
  (no encoding, dot segments, ';' or '\\'), so the path your app routes is the path the gate checked.
  Settings: GATEWAY_SECRET, GATEWAY_OPEN_PATHS, GATEWAY_METHODS, GATEWAY_MAX_BODY_BYTES (10 MB),
  GATEWAY_TIMEOUT (60 s), HONEYPOTS. Sessions last 8 h and allow 1200 requests/min in gateway mode.
  Tested by 36 W-series attacks against a recording stand-in app (attacks/echo_upstream.py).
  Also in v13: the per-session rate limit is a sliding window (a fixed minute allowed a double burst).
  HTTP/2 to the app is not used (HTTP/1.1 only, which also rules out h2 smuggling toward the app).

Fixes in v12 (vs v11), found by the I-series attacks (proxies that put Cloudflare in front, e.g. Render):
  1. Shared-identity lock-out: when the host's proxy appends a Cloudflare edge address to X-Forwarded-For,
     that edge was taken as the visitor. One attacker could get every visitor on the same edge banned or
     rate limited. Now, only when the hop our proxy saw is inside Cloudflare's ranges, the app uses the
     single CF-Connecting-IP header Cloudflare sets. A direct client can't fake a Cloudflare source address,
     so spoofed CF-Connecting-IP / XFF values are ignored; duplicate headers are refused.
  2. Requests sent through Cloudflare Workers carry a Cloudflare address in CF-Connecting-IP; it is used
     as their identity and banned like any other (exempting it let Worker-routed attackers dodge bans).
  3. The first proxied request logs one "client-ip check" line (hop types only), so a deployment can
     confirm in its logs that visitors are told apart.

Fixes in v11 (vs v10): the former "known limits", attacked and closed where code can close them:
  1. Botnet slowloris: under connection pressure (80% of --limit-concurrency) each new connection evicts the
     oldest connection still waiting for a request head. Idle/trickling sockets from ANY number of IPs can no
     longer starve visitors; in-progress requests are never evicted. (Tested: 1000 sockets from 100 IPs.)
  2. Per-process state: the default store is now SQLite (shared by all workers, survives restarts); memory is
     opt-in for single-worker use. Concurrent worker start-up on a fresh database no longer crashes a worker.
  3. Real logout: POST /security/logout revokes the session server-side until it expires (CSRF-protected);
     revoked cookies are anonymous everywhere, including /security/csrf.
  4. Dev-mode cookie planting: COOKIE_SECURE=false now refuses to start unless every allowed host is an IP
     address or localhost (no sibling subdomains exist there).
  5. Wrongful bans (e.g. old browsers framed by hostile pages): a banned IP can load the page and re-verify
     with an 8x harder proof-of-work (APPEAL_MAX per hour). Scanners gain little: each appeal session dies on
     its first offence. A challenge issued before a ban asks for a retry instead of adding a strike.
  6. Assurance: dependencies pinned to versions audited with pip-audit (0 known vulnerabilities); bandit
     reports 0 issues; property-based fuzzing of every parser (tests/test_fuzz.py) and live-server fuzzing
     (Z attacks); a self-check reports loudly if uvicorn internals change.
  Still outside any application's reach: volumetric floods (bandwidth/SYN) need your host's network or a CDN,
  and passing tests is evidence, not proof.

Security fixes in v10 (vs v9), found by attacks/run_attacks.py (322 attacks, all defended):
  1. Slowloris / connection exhaustion: uvicorn never closed connections that sent nothing, so ~200 idle
     sockets filled --limit-concurrency and every visitor got 503. GuardedH11Protocol (use --http, above)
     closes connections without a complete request head after HEADER_TIMEOUT s (also between keep-alive
     requests) and caps open connections per client IP / IPv6 /64 (CONN_PER_IP_MAX; proxies exempt).
  2. Slow body: a request declaring a body and never sending it held a worker forever; now 408 after
     BODY_TIMEOUT s without data.
  3. Oversized request heads: the HTTP parser only enforces its size limit while data is still arriving, so a
     single burst slipped through. URLs > 8 KB get 414, headers > 16 KB get 431.
  4. Log flooding: a malformed chunked body raced the gate's rejection and logged a full traceback per request.
  5. Note text also rejects C1 control characters and Unicode line/paragraph separators.
  6. Invisible bidi characters were embedded literally in this source file (in the regex meant to block them):
     replaced with escapes, and a test now fails if any source file contains invisible characters.
  7. Client-IP and header parsing moved inside the gate's error guard.

Security fixes in v9 (vs v8):
  1. Old-browser lock-out: browsers without Sec-Fetch headers could still be made (by any page, via a
     text/plain POST or a <script src=/security/challenge>) to burn the visitor's auth limiter. Method,
     length and content-type are now checked before ANY counter moves, and only real verify POSTs (JSON,
     impossible cross-site without CORS) count toward the auth limit.
  2. Old-browser bans: such pages could also trigger honeypot/no-clearance strikes. When Sec-Fetch is
     missing, an Origin/Referer naming a foreign host now marks the request as forced (never banned).
  3. Proxy-wide bans: if a trusted proxy forgets X-Forwarded-For, every visitor shares the proxy's IP, and
     one offence banned them all. Offences are never counted against a trusted proxy address (logged instead).
  4. Notes CPU DoS: every insert into a full table ran COUNT(*) + GROUP BY over all notes under a global
     lock. Per-owner counts and a running total make quota checks and eviction index lookups.
  5. Counter reset by flooding: the memory store's eviction wiped ALL rate/strike counters whenever it got
     full, so fresh keys (e.g. rotating IPv6 /64s) reset everyone's limits. Eviction now removes only what
     it must, nearest-expiry counters first; strikes join bans/replay marks as protected.
  6. SQLite store crash: purging inside incr could delete the row just written, raising on read (-> 503s).
  7. Strict JSON: bodies must be objects; integers are length-capped (quadratic int parsing on Python
     < 3.11) and NaN/Infinity rejected; field types are checked instead of str()-coerced.
  8. Host-header redirects: automatic trailing-slash redirects (built from Host) are disabled.
  9. ALLOWED_HOSTS is now required (set '*' to opt out explicitly); invalid TRUSTED_PROXIES exit cleanly.
 10. The body-size limit can no longer be swallowed by a route's `except Exception` (now always 413).

SECURITY NOTES (known limits, by design):
  - Browsers with no Sec-Fetch headers AND no Referer (page set referrerpolicy=no-referrer) can't be told
    apart from direct visits; a hostile page can still earn such visitors' IP strikes. Users WITH a valid
    session keep working even if their IP is banned. All browsers since ~2023 send Sec-Fetch.
  - STORE=memory is per-process: with --workers > 1 use STORE=sqlite (one host) or redis (many hosts).
  - COOKIE_SECURE=false is for local HTTP dev only: without the __Host- prefix a sibling subdomain can
    plant its own session cookie in a visitor's browser.
  - Sessions are stateless signed tokens (no server-side logout); keep SESSION_TTL short. Rotate
    SERVER_SECRET to invalidate every session at once.
  - Proof-of-work raises the cost of automation; it does not stop a determined, well-funded bot farm.

Security fixes in v8 (vs v7):
  1. Victim lock-out via hostile pages: a cross-site POST to /security/verify (text/plain, no CORS
     needed) incremented the visitor's auth-rate counter before being refused with 415, so any web
     page could stop its visitors from ever verifying. Cross-site/same-site POSTs are now refused
     before any counter is touched, and forced requests never count against the auth limiter.
  2. Same-site session abuse: SameSite=Strict cookies are still sent by sibling-subdomain pages, so
     such a page could burn a visitor's per-session rate limit. Requests a hostile page could have
     forced are now never authenticated by the session cookie, and never count against it.
  3. Note deletion by other users: when the notes table was full, a user already AT their own quota
     still triggered eviction of someone else's oldest note, and the insert then failed. The owner's
     quota is now checked first; ties evict the NEWEST owner (cheap throwaway sessions), not
     established users.
  4. CPU exhaustion (MemoryStore): once bans/replay marks alone exceeded MAX, every request rescanned
     the entire store (O(n) per request). Eviction is now bounded (hysteresis + capped retention),
     and also runs on set(), not just incr(). SqliteStore gets the same hard cap.
  5. HMAC/compare encoding used errors="ignore", silently dropping lone surrogates (possible from
     JSON "\\udcXX" escapes). That can shift the length-prefixed field boundaries and make two
     different inputs share one MAC. Encoding is now lossless (surrogatepass).
  6. X-Forwarded-For: only the LAST header line was read; multiple lines are now joined per RFC 9110
     before taking the rightmost untrusted hop.
  7. Fail-closed on store outage in /security/verify (replay protection) and the honey field: a
     backend failure there produced an unhandled 500; it is now a clean 503 / ignored strike.
  8. Config validation: RATE_LIMIT_WINDOW=0, POW bits outside a sane range, etc. crashed every
     request or disabled proof-of-work; values are now range-checked at startup.
  9. SQLite files: permissions are forced to 0600 even if the file already existed, symlinks are
     refused, and a FORTRESS_DATA_DIR owned by someone else is rejected instead of chmod'ed.
 10. HSTS is only sent when COOKIE_SECURE is on (it could pin a dev host to HTTPS); challenge input
     length is capped before any hashing.
"""
from __future__ import annotations

import asyncio
import collections
import hashlib
import heapq
import hmac
import ipaddress
import logging
import math
import os
import posixpath
import re
import secrets
import socket
import sqlite3
import stat
import sys
import threading
import time
import json
import h11
from urllib.parse import unquote, unquote_plus, urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from starlette.datastructures import MutableHeaders

log = logging.getLogger("fortress")


class JsonFormatter(logging.Formatter):
    converter = time.gmtime
    """LOG_FORMAT=json: one JSON object per line for log pipelines (Loki, ELK, CloudWatch, Datadog...).
    Security events carry their fields under "event"; attacker-controlled text is just a JSON string value."""
    def format(self, record):
        out = {"ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S") + ".%03dZ" % record.msecs,
               "level": record.levelname, "logger": record.name, "msg": record.getMessage()}
        if isinstance(getattr(record, "ev", None), dict):
            out["event"] = record.ev
        if record.exc_info:
            out["exc"] = self.formatException(record.exc_info)
        return json.dumps(out, default=str)


logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
# httpx logs every request URL at INFO: alert webhook URLs are secrets (Slack, Teams) and upstream URLs can carry
# credentials, so keep it to warnings, before any client exists
logging.getLogger("httpx").setLevel(logging.WARNING)
if os.getenv("LOG_FORMAT", "text").lower() == "json":
    # uvicorn has configured its own loggers by the time it imports the app: its access lines (which carry the
    # client-chosen path) become JSON too, so a path with a newline can't forge a log line
    for _name in ("", "uvicorn", "uvicorn.error", "uvicorn.access"):
        for _handler in logging.getLogger(_name).handlers:
            _handler.setFormatter(JsonFormatter())
elif os.getenv("LOG_FORMAT", "text").lower() != "text":
    sys.exit("LOG_FORMAT must be text or json.")

# ---------------------------------------------------------------- config
def _int(name, default, lo=None, hi=None):
    try:
        v = int(os.getenv(name, default))
    except ValueError:
        sys.exit("Invalid integer for " + name)
    if (lo is not None and v < lo) or (hi is not None and v > hi):
        sys.exit("%s must be between %s and %s" % (name, lo, hi))
    return v

def _flag(name, default):
    return os.getenv(name, str(default)).lower() in ("1", "true", "yes")

_secret = os.getenv("SERVER_SECRET", "")
if len(_secret) < 32:
    sys.exit("SERVER_SECRET must be set (32+ chars). Refusing to start.")
SECRET = _secret.encode("utf-8", "surrogatepass")

# Gateway mode: set UPSTREAM_URL and Fortress guards ANY web app (any language) by forwarding only requests
# that pass the gate. Your app must be reachable ONLY through Fortress (private network / firewall).
UPSTREAM_URL = os.getenv("UPSTREAM_URL", "").strip()
GATEWAY = bool(UPSTREAM_URL)
if GATEWAY:
    try:
        _u = urlsplit(UPSTREAM_URL)
        _u.port                                  # raises ValueError on a bad port
    except ValueError:
        sys.exit("Invalid UPSTREAM_URL.")
    if (_u.scheme not in ("http", "https") or not _u.hostname or _u.query or _u.fragment
            or _u.username or _u.password or "\\" in UPSTREAM_URL):
        sys.exit("UPSTREAM_URL must look like http://app:3000 (no query, fragment or credentials).")

RATE_LIMIT_MAX = _int("RATE_LIMIT_MAX", 60, 1)
RATE_LIMIT_WINDOW = _int("RATE_LIMIT_WINDOW", 10, 1, 3600)
AUTH_RATE_MAX = _int("AUTH_RATE_MAX", 20, 1)          # per minute per IP, /security/* only
# Forward-auth (plug-in) mode: your existing proxy (nginx, Traefik, Caddy, Kubernetes ingress) keeps routing and
# asks Fortress about every request at /.fortress/auth. The value names the proxy, so Fortress reads ONLY that
# proxy's description of the original request (a client-sent copy of another proxy's headers is refused).
FORWARD_AUTH = os.getenv("FORWARD_AUTH", "").strip().lower()
if FORWARD_AUTH not in ("", "nginx", "traefik", "caddy"):
    sys.exit("FORWARD_AUTH must be nginx, traefik or caddy (Kubernetes ingress-nginx: nginx).")
if FORWARD_AUTH and GATEWAY:
    sys.exit("Use either UPSTREAM_URL (Fortress forwards traffic) or FORWARD_AUTH (your proxy asks Fortress), not both.")
EDGE = GATEWAY or bool(FORWARD_AUTH)          # Fortress guards another app (gateway or forward-auth)
SESSION_RATE_MAX = _int("SESSION_RATE_MAX", 1200 if EDGE else 120, 1)   # per session per minute, all IPs
BAN_TTL = _int("BAN_TTL", 3600, 1)
STRIKE_LIMIT = _int("STRIKE_LIMIT", 10, 1)
STRIKE_TTL = _int("STRIKE_TTL", 600, 1)
MAX_BODY = _int("MAX_BODY_BYTES", 65536, 1, 64 * 1024 * 1024)
POW_BITS = _int("POW_BITS", 4 * _int("POW_DIFFICULTY", 4, 1, 8), 1, 32)   # leading zero bits (16 = ~65k hashes)
SESSION_TTL = _int("SESSION_TTL", 28800 if EDGE else 1800, 60)
COOKIE_SECURE = _flag("COOKIE_SECURE", True)
FAIL_OPEN = _flag("FAIL_OPEN", False)
BIND_IP = _flag("BIND_IP", False)
TRUST_UNIX = _flag("TRUST_UNIX_SOCKET", False)
GLOBAL_RATE_MAX = _int("GLOBAL_RATE_MAX", 500, 1)     # unauthenticated requests/sec, all IPs combined
GLOBAL_MINT_SOFT = _int("GLOBAL_MINT_SOFT", 300, 1)   # sessions minted/min before PoW gets harder
SOFT_LIMIT = _int("SOFT_LIMIT", 30, 1)                # browser-forced hits/min before a short throttle
SOFT_TTL = 60
FORCED_RATE_MAX = _int("FORCED_RATE_MAX", 20, 1)      # per window, browser-forced requests only (own bucket)
OVERLOAD_IP_MAX = _int("OVERLOAD_IP_MAX", 6, 1)       # per-IP cap on unauthenticated requests while overloaded
OVERLOAD_CEILING = 5                                  # x GLOBAL_RATE_MAX: hard stop for unknown IPs
NOTES_PER_OWNER = _int("NOTES_PER_OWNER", 100, 1)
NOTES_TOTAL = _int("NOTES_TOTAL", 100000, 1)
NOTES_PER_IP_HOUR = _int("NOTES_PER_IP_HOUR", 300, 1)
STORE_KIND = os.getenv("STORE", "").lower()
STORE_TIMEOUT = _int("STORE_TIMEOUT", 2, 1, 60)       # seconds a store call may take before failing closed (503)
MAX_CHALLENGE_LEN = 256
HEADER_TIMEOUT = _int("HEADER_TIMEOUT", 10, 1, 300)      # seconds to send a complete request head
BODY_TIMEOUT = _int("BODY_TIMEOUT", 10, 1, 300)          # max seconds between request body chunks
CONN_PER_IP_MAX = _int("CONN_PER_IP_MAX", 32, 1)        # open connections per client IP (proxies exempt)
APPEAL_BITS = 3                                           # banned IPs may re-verify with 8x harder PoW
APPEAL_MAX = _int("APPEAL_MAX", 10, 0)                    # ... at most this many times per IP per hour
# A banned IP without a session may reach only what it needs to appeal (load the page, solve a harder PoW).
MAX_URL_BYTES = 8192                                      # path + query (common proxy default)
MAX_HEADER_BYTES = 16384                                  # all request headers together


def _data_dir():
    """State lives OUTSIDE the working directory/webroot, in an owner-only folder."""
    d = os.getenv("FORTRESS_DATA_DIR")
    if not d:
        base = (os.getenv("XDG_DATA_HOME") or (os.getenv("LOCALAPPDATA") if os.name == "nt" else None)
                or os.path.join(os.path.expanduser("~"), ".local", "share"))
        d = os.path.join(base, "fortress")
    try:
        os.makedirs(d, mode=0o700, exist_ok=True)
        st = os.lstat(d)
        if not stat.S_ISDIR(st.st_mode):
            sys.exit("Data dir %s is not a real directory (symlink?). Set FORTRESS_DATA_DIR." % d)
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            # Mounted volumes are often owned by root (Kubernetes emptyDir/fsGroup, Docker volumes, NFS): keep
            # our state in a private subfolder that we create and own, with the same checks.
            d = os.path.join(d, "fortress-%d" % os.geteuid())
            try:
                os.mkdir(d, 0o700)
            except FileExistsError:
                pass
            st = os.lstat(d)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
                sys.exit("Data dir %s is owned by another user or not a real directory. Set FORTRESS_DATA_DIR."
                         % d)
        if st.st_mode & 0o077:
            os.chmod(d, 0o700)
    except OSError as e:
        sys.exit("Cannot use data dir %s (%s). Set FORTRESS_DATA_DIR." % (d, e))
    return d


DATA_DIR = _data_dir()
STORE_PATH = os.getenv("STORE_PATH", os.path.join(DATA_DIR, "state.db"))
APP_DB = os.getenv("APP_DB", os.path.join(DATA_DIR, "notes.db"))
# __Host- prefix pins the cookie to this exact host over HTTPS (blocks subdomain overwrite)
COOKIE_NAME = "__Host-zt_clearance" if COOKIE_SECURE else "zt_clearance"
if not COOKIE_SECURE:
    log.warning("COOKIE_SECURE=false: plain-HTTP dev mode only (no __Host- cookie, no HSTS).")

try:
    TRUSTED = [ipaddress.ip_network(x.strip(), strict=False)
               for x in os.getenv("TRUSTED_PROXIES", "").split(",") if x.strip()]
except ValueError as e:
    sys.exit("Invalid TRUSTED_PROXIES (%s)." % e)
# Cloudflare's published edge ranges (cloudflare.com/ips). Override with CLOUDFLARE_IPS if they change.
_CF_DEFAULT = ("173.245.48.0/20,103.21.244.0/22,103.22.200.0/22,103.31.4.0/22,141.101.64.0/18,108.162.192.0/18,"
               "190.93.240.0/20,188.114.96.0/20,197.234.240.0/22,198.41.128.0/17,162.158.0.0/15,104.16.0.0/13,"
               "104.24.0.0/14,172.64.0.0/13,131.0.72.0/22,2400:cb00::/32,2606:4700::/32,2803:f800::/32,"
               "2405:b500::/32,2405:8100::/32,2a06:98c0::/29,2c0f:f248::/32")
TRUST_CLOUDFLARE = _flag("TRUST_CLOUDFLARE", True)    # only acts when the proxy saw a Cloudflare edge
try:
    CLOUDFLARE = [ipaddress.ip_network(x.strip(), strict=False)
                  for x in os.getenv("CLOUDFLARE_IPS", _CF_DEFAULT).split(",") if x.strip()]
except ValueError as e:
    sys.exit("Invalid CLOUDFLARE_IPS (%s)." % e)
if FORWARD_AUTH and not TRUSTED and not _flag("TRUST_UNIX_SOCKET", False):
    sys.exit("FORWARD_AUTH needs TRUSTED_PROXIES (your proxy's address) so only your proxy can ask Fortress.")
_hosts_raw = os.getenv("ALLOWED_HOSTS", "").strip()
if _hosts_raw == "*":       # explicit opt-out only; an unset variable is a deployment mistake
    ALLOWED_HOSTS = set()
    log.warning("ALLOWED_HOSTS='*': Host header is NOT validated (DNS-rebinding exposure).")
elif not _hosts_raw:
    sys.exit("ALLOWED_HOSTS must be set (comma-separated hostnames), or '*' to disable Host validation.")
else:
    ALLOWED_HOSTS = {x.strip().lower().rstrip(".") for x in _hosts_raw.split(",") if x.strip()}


def _is_local_host(name):
    """IP literals and localhost have no sibling subdomains, so plain (non-__Host-) cookies are safe there."""
    if name == "localhost" or name.endswith(".localhost"):
        return True
    try:
        ipaddress.ip_address(name.strip("[]"))
        return True
    except ValueError:
        return False


# Without Secure + __Host-, a sibling subdomain can plant its own session cookie in a visitor's browser.
# Plain-HTTP dev mode is therefore only allowed where no subdomains exist: IP addresses and localhost.
if not COOKIE_SECURE and (not ALLOWED_HOSTS or not all(_is_local_host(x) for x in ALLOWED_HOSTS)):
    sys.exit("COOKIE_SECURE=false is for local development only: ALLOWED_HOSTS must then contain only "
             "IP addresses or localhost. Serve real domains over HTTPS with COOKIE_SECURE=true.")

# Exact trap paths (any hit = ban). Override with HONEYPOTS=comma,list if one is a real page of your app.
HONEYPOTS = {x.strip().lower() for x in os.getenv("HONEYPOTS", "/admin-backup.zip,/backup.sql,"
             "/wp-admin/setup-config.php,/actuator/env,/server-status,/config.json").split(",") if x.strip()}
HONEY_PREFIXES = ("/.env", "/.git", "/.svn", "/.aws", "/.ssh", "/.ds_store")
# The gate's own endpoints. In gateway mode they move under /.fortress/ so they can't clash with your app.
SEC = "/.fortress" if EDGE else "/security"
HEALTH = SEC + "/healthz" if EDGE else "/healthz"
ADMIN_PATH = SEC + "/admin/"             # admin API: ADMIN_TOKEN + ADMIN_NETWORKS
METRICS_PATH = SEC + "/metrics"           # served only with METRICS_TOKEN, to a scraper presenting it
_OWN = {SEC + "/challenge", SEC + "/verify", SEC + "/csrf"} | ({SEC + "/page"} if EDGE else set())
PUBLIC = _OWN | {HEALTH} | (set() if EDGE else {"/", "/robots.txt"})
# A banned IP without a session may reach only what it needs to appeal (load the page, solve a harder PoW).
APPEAL_PATHS = _OWN | (set() if EDGE else {"/", "/robots.txt"})
ALLOWED_METHODS = {"GET", "POST", "HEAD"}
_ALL_GW_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
GATEWAY_METHODS = {m.strip().upper() for m in os.getenv("GATEWAY_METHODS", ",".join(sorted(_ALL_GW_METHODS))).split(",")
                   if m.strip()}
if not GATEWAY_METHODS <= _ALL_GW_METHODS:
    sys.exit("GATEWAY_METHODS may only contain " + ",".join(sorted(_ALL_GW_METHODS)))
GATEWAY_MAX_BODY = _int("GATEWAY_MAX_BODY_BYTES", 10 * 1024 * 1024, 1, 1024 * 1024 * 1024)
GATEWAY_TIMEOUT = _int("GATEWAY_TIMEOUT", 60, 1, 3600)
GATEWAY_SECRET = os.getenv("GATEWAY_SECRET", "")
# Your app on a unix socket can't be reached from any network at all: nobody can go around the gate.
UPSTREAM_SOCKET = os.getenv("UPSTREAM_UNIX_SOCKET", "").strip()
if UPSTREAM_SOCKET and not GATEWAY:
    sys.exit("UPSTREAM_UNIX_SOCKET needs UPSTREAM_URL too (its host is sent as the Host header, e.g. http://app).")
# Search engines (verified by reverse + forward DNS, never by User-Agent alone) may read pages without the check.
VERIFIED_CRAWLERS = _flag("VERIFIED_CRAWLERS", True)
CRAWLER_DNS_MAX = _int("CRAWLER_DNS_MAX", 60, 0)          # DNS verifications per minute per process
# Browser-driving bots: a person rarely opens more than a page a second; long sessions re-verify.
SESSION_NAV_MAX = _int("SESSION_NAV_MAX", 60, 1)          # page loads per session per minute (gateway)
SESSION_NAV_BUDGET = _int("SESSION_NAV_BUDGET", 500, 1)   # page loads before the session must re-verify
ALLOW_AUTOMATION = _flag("ALLOW_AUTOMATION", False)       # true = don't refuse WebDriver/headless browsers
# WebSockets (gateway mode): same gate as pages, plus limits on size, rate, idle time and open connections.
WS_MAX_MESSAGE = _int("WS_MAX_MESSAGE_BYTES", 1024 * 1024, 1, 64 * 1024 * 1024)
WS_RATE_MAX = _int("WS_RATE_MAX", 100, 1)                 # client messages per 10 seconds per connection
WS_IDLE_TIMEOUT = _int("WS_IDLE_TIMEOUT", 300, 1)         # seconds without a message in either direction
WS_PER_SESSION = _int("WS_PER_SESSION", 8, 1)             # open WebSockets per session (per process)
WS_PER_IP = _int("WS_PER_IP", 32, 1)                      # open WebSockets per client address (per process)


def _warn_public_upstream():
    """Anyone who can reach your app directly skips every check. Warn loudly if its address is public."""
    if not GATEWAY or UPSTREAM_SOCKET:
        return
    host = urlsplit(UPSTREAM_URL).hostname
    found = []

    def look():
        try:
            found.extend({i[4][0] for i in socket.getaddrinfo(host, None)})
        except OSError:
            pass
    t = threading.Thread(target=look, daemon=True)
    t.start()
    t.join(3)
    public = [x for x in found if ipaddress.ip_address(x.split("%")[0]).is_global]
    if public:
        log.warning("UPSTREAM_URL %s resolves to a PUBLIC address (%s). Make sure your app can't be reached from "
                    "the internet except through Fortress (firewall, private network, or UPSTREAM_UNIX_SOCKET), "
                    "and have it check X-Fortress-Auth.", host, ", ".join(sorted(public)))
    elif not GATEWAY_SECRET:
        log.info("Tip: set GATEWAY_SECRET and have your app reject requests without a matching X-Fortress-Auth.")


_warn_public_upstream()
if GATEWAY_SECRET and (len(GATEWAY_SECRET) < 32 or not re.fullmatch(r"[!-~]+", GATEWAY_SECRET)):
    sys.exit("GATEWAY_SECRET must be 32+ printable ASCII characters without spaces.")
# Paths machine clients must reach without proof-of-work (webhooks, public APIs). Exact plain prefixes only.
_OPEN_RE = re.compile(r"/[A-Za-z0-9_~-][A-Za-z0-9_~./-]*")
GATEWAY_OPEN_PATHS = tuple(x.strip() for x in os.getenv("GATEWAY_OPEN_PATHS", "").split(",") if x.strip())
for _p in GATEWAY_OPEN_PATHS:
    if not _OPEN_RE.fullmatch(_p) or "//" in _p or "/./" in _p + "/" or "/../" in _p + "/":
        sys.exit("GATEWAY_OPEN_PATHS entries must be plain paths like /webhooks/stripe (got %r)." % _p)
# Raw request paths that may use an open prefix: no encoding, no dot segments, no ';' or '\\' tricks,
# so the path your app routes is exactly the path the gate checked.
_PLAIN_PATH = re.compile(rb"/[A-Za-z0-9_~./-]*")
NO_DUPLICATES = {"host", "content-length", "content-type", "x-csrf-token", "transfer-encoding"}
CTRL = re.compile(r"[\x00-\x1f\x7f]")
CTRL_ALL = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")   # incl. bidi tricks
CL_RE = re.compile(r"[0-9]{1,12}")          # ASCII digits only (str.isdigit() accepts '²' etc.)

# ---------------------------------------------------------------- observability (metrics, alerts)
METRICS_TOKEN = os.getenv("METRICS_TOKEN", "")
if METRICS_TOKEN and len(METRICS_TOKEN) < 32:
    sys.exit("METRICS_TOKEN must be at least 32 characters (it guards the metrics page).")
ALERT_WEBHOOK_URL = os.getenv("ALERT_WEBHOOK_URL", "")
ALERT_BURST = _int("ALERT_BURST", 300, 1)         # refusals per minute (per process) that count as an attack burst
ALERT_MAX = _int("ALERT_MAX", 10, 1, 1000)        # alerts per minute (per process); the rest are counted, not sent
if ALERT_WEBHOOK_URL:
    _au = urlsplit(ALERT_WEBHOOK_URL)
    if not (_au.scheme == "https" or (_au.scheme == "http" and _au.hostname in ("127.0.0.1", "localhost", "::1"))) \
            or not _au.hostname or _au.username or _au.password is not None:
        sys.exit("ALERT_WEBHOOK_URL must be an https:// URL (plain http only for localhost).")


class Metrics:
    """Prometheus counters for THIS process (Prometheus scrapes every instance/pod and adds them up).
    Label values come from code, never from the request, so a client can't create unbounded series."""
    def __init__(self):
        self.c = collections.Counter()
        self.started = time.time()

    def inc(self, name, n=1, **labels):
        self.c[(name, tuple(sorted(labels.items())))] += n

    def render(self, gauges):
        help_ = {"fortress_requests_total": "Requests judged by Fortress, by outcome and HTTP status.",
                 "fortress_strikes_total": "Offences recorded, by reason.",
                 "fortress_bans_total": "Temporary bans issued (address or session).",
                 "fortress_sessions_total": "Sessions created by solving the browser check.",
                 "fortress_store_errors_total": "Security store failures (requests refused with 503).",
                 "fortress_upstream_errors_total": "Failures reaching your app (gateway mode).",
                 "fortress_alerts_total": "Alerts sent to ALERT_WEBHOOK_URL, by result."}
        lines, seen = [], set()
        for (name, labels), v in sorted(self.c.items()):
            if name not in seen:
                seen.add(name)
                lines += ["# HELP %s %s" % (name, help_.get(name, name)), "# TYPE %s counter" % name]
            lab = ",".join('%s="%s"' % (k, str(x).replace("\\", "\\\\").replace('"', '\\"')) for k, x in labels)
            lines.append("%s%s %d" % (name, "{%s}" % lab if lab else "", v))
        for name, (doc, v) in sorted(gauges.items()):
            lines += ["# HELP %s %s" % (name, doc), "# TYPE %s gauge" % name, "%s %s" % (name, v)]
        return "\n".join(lines) + "\n"


METRICS = Metrics()
_SLACK_ESC = str.maketrans({"&": "&amp;", "<": "&lt;", ">": "&gt;"})


def _alert_text(v, limit=200):
    """Attacker-controlled text (paths, reasons) made inert for Slack/Teams/Discord: no <!channel>/@here pings,
    no fake links, no markdown, no control characters, bounded length."""
    v = CTRL_ALL.sub("?", str(v))[:limit].translate(_SLACK_ESC)
    return re.sub(r"[@*_~`|\[\]]", lambda m: "\u02bc" if m.group() == "`" else "\u2024" if m.group() == "@" else " ", v)


class Alerts:
    """Sends security alerts to ALERT_WEBHOOK_URL (Slack-compatible JSON: {"text": ..., "event": ...}).
    Bounded: at most ALERT_MAX per minute per process, one burst alert per 10 minutes, one outage alert per
    kind per 5 minutes. Delivery never delays or fails a visitor's request."""
    def __init__(self):
        self.minute, self.sent, self.dropped = 0, 0, 0
        self.refusals = [0, 0]                  # [minute, count]
        self.last = {}                          # kind -> last alert time (for throttled kinds)
        self.tasks = set()
        self.client = None

    def _allowed(self, now):
        m = int(now // 60)
        if m != self.minute:
            self.minute, self.sent = m, 0
        if self.sent >= ALERT_MAX:
            self.dropped += 1
            METRICS.inc("fortress_alerts_total", result="suppressed")
            return False
        self.sent += 1
        return True

    def notify(self, kind, summary, every=0, **fields):
        if not ALERT_WEBHOOK_URL:
            return
        now = time.time()
        if every and now - self.last.get(kind, 0) < every:
            return
        if not self._allowed(now):
            return
        self.last[kind] = now
        fields = {k: _alert_text(v) for k, v in fields.items()}
        text = ":rotating_light: Fortress %s: %s" % (kind, _alert_text(summary, 400))
        if self.dropped:
            text += " (%d earlier alerts suppressed by ALERT_MAX)" % self.dropped
            self.dropped = 0
        payload = {"text": text, "event": kind, "time": int(now), **fields}
        try:
            t = asyncio.get_running_loop().create_task(self._post(payload))
        except RuntimeError:                    # no event loop (e.g. called at import): skip
            return
        self.tasks.add(t)
        t.add_done_callback(self.tasks.discard)

    async def _post(self, payload):
        import httpx
        self.client = self.client or httpx.AsyncClient(timeout=5, follow_redirects=False, trust_env=False)
        try:
            r = await self.client.post(ALERT_WEBHOOK_URL, json=payload)
            ok = 200 <= r.status_code < 300
            if not ok:
                log.warning("alert webhook answered %s", r.status_code)
        except Exception as e:   # noqa: BLE001 - an unreachable webhook must never affect traffic
            ok = False
            log.warning("alert webhook unreachable (%s)", type(e).__name__)
        METRICS.inc("fortress_alerts_total", result="sent" if ok else "failed")

    def refused(self):
        """Count a refusal; a burst over ALERT_BURST in one minute raises one alert (at most every 10 min)."""
        m = int(time.time() // 60)
        if self.refusals[0] != m:
            self.refusals[:] = [m, 0]
        self.refusals[1] += 1
        if self.refusals[1] == ALERT_BURST:
            self.notify("attack-burst", "%d requests refused in the last minute (this instance)" % ALERT_BURST,
                        every=600, refused_per_minute=ALERT_BURST)


ALERTS = Alerts()


_GAUGES = {}            # name -> (help, function giving the current value); each part registers its own


def gauge(name, help_text, fn):
    _GAUGES[name] = (help_text, fn)


def _gauges():
    return {name: (h, fn()) for name, (h, fn) in _GAUGES.items()}


gauge("fortress_uptime_seconds", "Seconds since this instance started.", lambda: int(time.time() - METRICS.started))


def record_verdict(status):
    """One judged request: allowed (200), challenged (shown the check page) or refused (any other status)."""
    if status == "challenge":
        METRICS.inc("fortress_requests_total", outcome="challenged", status="401")
    elif status in (None, 200):
        METRICS.inc("fortress_requests_total", outcome="allowed", status="200")
    else:
        METRICS.inc("fortress_requests_total", outcome="refused", status=str(status))
        ALERTS.refused()


def store_down():
    METRICS.inc("fortress_store_errors_total")
    security_event("store-down", logging.ERROR, "security store unavailable (FAIL_OPEN=%s)", FAIL_OPEN)
    ALERTS.notify("store-down", "security store unavailable: requests are refused with 503", every=300)


def upstream_down(why):
    METRICS.inc("fortress_upstream_errors_total")
    security_event("upstream-down", logging.ERROR, "upstream unreachable (%s): %s", why, UPSTREAM_URL, why=why)
    ALERTS.notify("upstream-down", "your app can't be reached (%s)" % why, every=300)


def security_event(kind, level, msg, *args, **fields):
    """Log line with structured fields (LOG_FORMAT=json puts them under "event")."""
    log.log(level, msg, *args, extra={"ev": dict(fields, type=kind)})


# ---------------------------------------------------------------- admin: allow/block lists
ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "")
if ADMIN_TOKEN and len(ADMIN_TOKEN) < 32:
    sys.exit("ADMIN_TOKEN must be at least 32 characters (it can unban and allowlist).")


def _nets(name, default):
    raw = os.getenv(name, default).strip()
    if raw == "*":
        return [ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0")]
    try:
        return [ipaddress.ip_network(x.strip(), strict=False) for x in raw.split(",") if x.strip()]
    except ValueError as e:
        sys.exit("%s: %s" % (name, e))


# Where admin requests may come from (the visitor address Fortress sees). Default: private networks only.
ADMIN_NETWORKS = _nets("ADMIN_NETWORKS", "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7")
BLOCK_IPS = _nets("BLOCK_IPS", "")       # always refused
ALLOW_IPS = _nets("ALLOW_IPS", "")       # your own machines (uptime monitors...): no check, bans or rate limits
ACL_REFRESH = 5                          # seconds: list changes reach every instance within this time


def _too_broad(net, kind):
    """Allowlisting a huge range turns Fortress off for it; blocking everything locks everyone out."""
    return net.prefixlen < ((8 if net.version == 4 else 32) if kind == "allow" else 1)


for _n in ALLOW_IPS:
    if _too_broad(_n, "allow"):
        sys.exit("ALLOW_IPS entry %s is too broad (at most /8 for IPv4, /32 for IPv6)." % _n)


class ACL:
    """Allow/block lists: static ones from the environment plus the admin API's (kept in the shared store and
    re-read every ACL_REFRESH seconds, so all instances agree). A store outage keeps the last good lists."""
    nets = {"block": [], "allow": []}
    loaded = 0.0
    loading = None

    @classmethod
    async def refresh(cls):
        out = {"block": [], "allow": []}
        for key, _ttl in await store.scan("acl:", 10000):
            _, kind, net = key.split(":", 2)
            try:
                out[kind].append(ipaddress.ip_network(net))
            except (KeyError, ValueError):
                continue
        cls.nets = out

    @classmethod
    async def match(cls, ip):
        """'block', 'allow' or None. Blocks win over allows."""
        now = time.time()
        if now - cls.loaded > ACL_REFRESH and cls.loading is None:
            cls.loading = asyncio.ensure_future(cls.refresh())
            try:
                await cls.loading
            except StoreDown:
                pass
            finally:
                cls.loaded, cls.loading = now, None
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if any(a in n for n in BLOCK_IPS) or any(a in n for n in cls.nets["block"]):
            return "block"
        if any(a in n for n in ALLOW_IPS) or any(a in n for n in cls.nets["allow"]):
            return "allow"
        return None


# ---------------------------------------------------------------- stores
class StoreDown(Exception):
    """Raised for any backend failure, so 'fail open' can never cover logic bugs."""

class StoreBase:
    async def multi(self, ops):
        """ops: ("x", key) exists->bool | ("g", key) value->int | ("i", key, ttl, amount) incr->int.
        Fast stores override this to answer everything in ONE transaction / round trip."""
        out = []
        for op in ops:
            if op[0] == "x":
                out.append(await self.exists(op[1]))
            elif op[0] == "g":
                out.append(await self.get(op[1]))
            else:
                out.append(await self.incr(op[1], op[2], op[3]))
        return out


PROTECTED_PREFIXES = ("ban:", "used:", "st:", "rev:", "acl:")   # bans, replay marks, strikes, revocations kept longest


class MemoryStore(StoreBase):
    """Bounded in-process TTL store. Single worker only; use SqliteStore/RedisStore otherwise."""
    MAX = 200000
    LOW = 180000          # purge down to here, so a purge happens at most once per 20k new keys

    def __init__(self):
        self.d = {}

    def _room(self):
        if len(self.d) <= self.MAX:
            return
        now = time.time()
        self.d = {k: v for k, v in self.d.items() if v[1] > now}
        if len(self.d) > self.LOW:
            # Evict only what is needed: plain counters closest to expiry go first; bans, replay marks and
            # strikes go last. (v8 wiped ALL counters, letting a flood of fresh keys reset everyone's limits.)
            self.d = dict(heapq.nlargest(self.LOW, self.d.items(),
                                         key=lambda kv: (kv[0].startswith(PROTECTED_PREFIXES), kv[1][1])))

    async def incr(self, key, ttl, amount=1):
        now = time.time()
        self._room()
        cur = self.d.get(key)
        if not cur or cur[1] <= now:
            cur = (0, now + ttl)
        self.d[key] = (cur[0] + amount, cur[1])
        return cur[0] + amount

    async def get(self, key):
        v = self.d.get(key)
        return v[0] if v and v[1] > time.time() else 0

    async def set(self, key, ttl):
        self._room()
        self.d[key] = (1, time.time() + ttl)

    async def exists(self, key):
        v = self.d.get(key)
        return bool(v and v[1] > time.time())

    async def add(self, key, ttl):
        """Set if absent; True if newly set (replay protection). No await between check and set."""
        v = self.d.get(key)
        if v and v[1] > time.time():
            return False
        self._room()
        self.d[key] = (1, time.time() + ttl)
        return True

    async def delete(self, key):
        self.d.pop(key, None)

    async def scan(self, prefix, limit=1000):
        """Live keys starting with prefix, with seconds left: [(key, ttl)] (admin listings only)."""
        now = time.time()
        return [(k, int(v[1] - now)) for k, v in self.d.items() if k.startswith(prefix) and v[1] > now][:limit]


class RedisStore(StoreBase):
    def __init__(self, url):
        import redis.asyncio as redis  # optional dependency
        self.r = redis.from_url(url, decode_responses=True, socket_timeout=STORE_TIMEOUT,
                                socket_connect_timeout=STORE_TIMEOUT)

    async def incr(self, key, ttl, amount=1):
        return (await self.multi([("i", key, ttl, amount)]))[0]

    async def multi(self, ops):
        """Everything one request needs in ONE atomic round trip (MULTI/EXEC). Counters are created with their
        expiry (SET NX EX) before INCRBY, so a counter can never exist without a TTL; any Redis version."""
        async with self.r.pipeline(transaction=True) as p:
            for op in ops:
                if op[0] == "x":
                    p.exists(op[1])
                elif op[0] == "g":
                    p.get(op[1])
                else:
                    p.set(op[1], 0, ex=op[2], nx=True)
                    p.incrby(op[1], op[3])
            res = await p.execute()
        out, i = [], 0
        for op in ops:
            if op[0] == "x":
                out.append(bool(res[i]))
                i += 1
            elif op[0] == "g":
                out.append(int(res[i]) if res[i] else 0)
                i += 1
            else:
                out.append(int(res[i + 1]))
                i += 2
        return out

    async def get(self, key):
        v = await self.r.get(key)
        return int(v) if v else 0

    async def set(self, key, ttl):
        await self.r.set(key, 1, ex=ttl)

    async def exists(self, key):
        return bool(await self.r.exists(key))

    async def add(self, key, ttl):
        return bool(await self.r.set(key, 1, ex=ttl, nx=True))

    async def delete(self, key):
        await self.r.delete(key)

    async def scan(self, prefix, limit=1000):
        keys = []
        async for k in self.r.scan_iter(match=re.sub(r"([*?\[\]\\])", r"\\\1", prefix) + "*", count=500):
            keys.append(k)
            if len(keys) >= limit:
                break
        if not keys:
            return []
        async with self.r.pipeline(transaction=False) as p:
            for k in keys:
                p.ttl(k)
            ttls = await p.execute()
        return [(k, t) for k, t in zip(keys, ttls) if t and t > 0]


def _secure_file(path):
    """Create/open `path` owner-only (0600), refusing symlinks. SQLite gives its -wal/-shm files
    the same mode as the main database file, so this protects those too."""
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as e:
        sys.exit("Cannot open %s safely (%s)." % (path, e))
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)      # also fixes a pre-existing file with wider permissions
    finally:
        os.close(fd)


_BUSY = object()


class _Sqlite:
    """Tiny stdlib SQLite helper: one connection, a lock, BEGIN IMMEDIATE for cross-process safety."""
    def __init__(self, path, schema):
        _secure_file(path)
        self.lock = threading.Lock()
        self.c = sqlite3.connect(path, timeout=10, isolation_level=None, check_same_thread=False)
        self.c.execute("PRAGMA busy_timeout=10000")
        # Several workers start at once on a fresh file: switching to WAL needs a moment of exclusive access
        # that the busy handler does not always cover, so retry instead of letting a worker crash at boot.
        for attempt in range(50):
            try:
                self.c.execute("PRAGMA journal_mode=WAL")
                self.c.execute("PRAGMA synchronous=NORMAL")
                self.c.executescript(schema)
                break
            except sqlite3.OperationalError as e:
                if "locked" not in str(e) and "busy" not in str(e) or attempt == 49:
                    raise
                time.sleep(0.05 + 0.01 * attempt)
        # Second connection that never waits for a lock: used directly on the event loop when the database is
        # free (an SQLite transaction here takes well under a millisecond). If another worker or thread holds it,
        # the query goes to a thread with the patient connection instead, so the loop is never blocked waiting.
        self.fast = sqlite3.connect(path, timeout=0, isolation_level=None, check_same_thread=False)
        self.fast.execute("PRAGMA busy_timeout=0")
        self.fast.execute("PRAGMA synchronous=NORMAL")
        self.maintenance = None

    def _fast(self, fn, write):
        """Run on the loop thread if nothing else holds the database; _BUSY = locked, use the thread path."""
        if not self.lock.acquire(blocking=False):
            return _BUSY
        try:
            if not write:
                return fn(self.fast)
            try:
                self.fast.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError as e:
                if "locked" in str(e) or "busy" in str(e):
                    return _BUSY
                raise
            try:
                r = fn(self.fast)
                self.fast.execute("COMMIT")
                return r
            except BaseException:
                self.fast.execute("ROLLBACK")
                raise
        except sqlite3.OperationalError as e:
            if "locked" in str(e) or "busy" in str(e):
                return _BUSY
            raise
        finally:
            self.lock.release()

    def _tx(self, fn):
        with self.lock:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                r = fn(self.c)
                self.c.execute("COMMIT")
                return r
            except BaseException:
                self.c.execute("ROLLBACK")
                raise

    def _rd(self, fn):
        with self.lock:
            return fn(self.c)

    async def _run(self, fn, write=True):
        r = self._fast(fn, write)
        loop = asyncio.get_running_loop()
        if r is _BUSY:
            r = await loop.run_in_executor(None, self._tx if write else self._rd, fn)
        if self.maintenance and not getattr(self, "_maint_running", False):   # periodic cleanup, off the loop
            job, self.maintenance, self._maint_running = self.maintenance, None, True

            def done(_f):
                self._maint_running = False
            loop.run_in_executor(None, self._tx, job).add_done_callback(done)
        return r


class SqliteStore(_Sqlite, StoreBase):
    """Shared state for several workers on ONE host (stdlib only). Multi-host: use Redis."""
    MAX = 500000

    def __init__(self, path):
        _Sqlite.__init__(self, path, "CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY, val INTEGER NOT NULL, exp REAL NOT NULL);"
                                     "CREATE INDEX IF NOT EXISTS kv_exp ON kv(exp);")
        self.n = 0

    def _purge(self, c, now):
        self.n += 1
        if self.n % 500 == 0:
            self.maintenance = lambda c2: self._cleanup(c2, now)

    def _cleanup(self, c, now):
        """Every 500 counter updates, in a worker thread: drop expired rows and enforce the size cap."""
        c.execute("DELETE FROM kv WHERE exp<=?", (now,))
        extra = c.execute("SELECT COUNT(*) FROM kv").fetchone()[0] - self.MAX
        if extra > 0:   # hard cap with 10% headroom: plain counters nearest expiry go first, bans/strikes last
            c.execute("DELETE FROM kv WHERE key IN (SELECT key FROM kv ORDER BY "
                      "(key LIKE 'ban:%' OR key LIKE 'used:%' OR key LIKE 'st:%' OR key LIKE 'rev:%' "
                      "OR key LIKE 'acl:%'), exp LIMIT ?)",
                      (extra + self.MAX // 10,))

    # One statement per counter (SQLite 3.35+): an expired row restarts at `amount` with a new expiry.
    _UPSERT = ("INSERT INTO kv VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET "
               "val=CASE WHEN kv.exp<=? THEN excluded.val ELSE kv.val+excluded.val END, "
               "exp=CASE WHEN kv.exp<=? THEN excluded.exp ELSE kv.exp END RETURNING val")
    _RETURNING = sqlite3.sqlite_version_info >= (3, 35, 0)

    def _incr(self, c, key, ttl, amount, now):
        if self._RETURNING:
            val = c.execute(self._UPSERT, (key, amount, now + ttl, now, now)).fetchone()[0]
        else:
            c.execute("DELETE FROM kv WHERE key=? AND exp<=?", (key, now))
            c.execute("INSERT INTO kv VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET val=val+excluded.val",
                      (key, amount, now + ttl))
            val = c.execute("SELECT val FROM kv WHERE key=?", (key,)).fetchone()[0]
        self._purge(c, now)     # after reading: the purge may evict this very row
        return val

    async def incr(self, key, ttl, amount=1):
        now = time.time()
        return await self._run(lambda c: self._incr(c, key, ttl, amount, now))

    async def get(self, key):
        now = time.time()

        def f(c):
            r = c.execute("SELECT val FROM kv WHERE key=? AND exp>?", (key, now)).fetchone()
            return r[0] if r else 0
        return await self._run(f, write=False)

    async def multi(self, ops):
        now = time.time()

        def f(c):          # every check for one request in a single transaction
            out = []
            for op in ops:
                if op[0] == "x":
                    out.append(c.execute("SELECT 1 FROM kv WHERE key=? AND exp>?", (op[1], now)).fetchone() is not None)
                elif op[0] == "g":
                    r = c.execute("SELECT val FROM kv WHERE key=? AND exp>?", (op[1], now)).fetchone()
                    out.append(r[0] if r else 0)
                else:
                    out.append(self._incr(c, op[1], op[2], op[3], now))
            return out
        return await self._run(f)

    async def set(self, key, ttl):
        await self._run(lambda c: c.execute("INSERT OR REPLACE INTO kv VALUES(?,1,?)", (key, time.time() + ttl)))

    async def exists(self, key):
        now = time.time()
        return await self._run(lambda c: c.execute("SELECT 1 FROM kv WHERE key=? AND exp>?", (key, now)).fetchone() is not None, write=False)

    async def add(self, key, ttl):
        now = time.time()

        def f(c):
            c.execute("DELETE FROM kv WHERE key=? AND exp<=?", (key, now))
            return c.execute("INSERT OR IGNORE INTO kv VALUES(?,1,?)", (key, now + ttl)).rowcount == 1
        return await self._run(f)

    async def delete(self, key):
        await self._run(lambda c: c.execute("DELETE FROM kv WHERE key=?", (key,)))

    async def scan(self, prefix, limit=1000):
        now = time.time()
        hi = prefix[:-1] + chr(ord(prefix[-1]) + 1)          # key range [prefix, next prefix): uses the index
        return await self._run(lambda c: [(k, int(e - now)) for k, e in c.execute(
            "SELECT key, exp FROM kv WHERE key>=? AND key<? AND exp>? LIMIT ?", (prefix, hi, now, limit))], write=False)


class NotesDB(_Sqlite):
    """Example of a safe data layer: parameterized SQL only, per-owner scoping, quotas."""
    def __init__(self, path):
        super().__init__(path, "CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY AUTOINCREMENT, "
                               "owner TEXT NOT NULL, text TEXT NOT NULL, created INTEGER NOT NULL);"
                               "CREATE INDEX IF NOT EXISTS notes_owner ON notes(owner, id);"
                               # Per-owner counts + a running total, so quota checks and eviction are index
                               # lookups instead of full-table COUNT/GROUP BY on every insert (CPU DoS).
                               "CREATE TABLE IF NOT EXISTS owners(owner TEXT PRIMARY KEY, n INTEGER NOT NULL, "
                               "first INTEGER NOT NULL);"
                               "CREATE INDEX IF NOT EXISTS owners_rank ON owners(n, first);"
                               "CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v INTEGER NOT NULL);")
        self._tx(self._rebuild)     # self-healing: recompute counters from the notes table once at startup

    @staticmethod
    def _rebuild(c):
        c.execute("DELETE FROM owners")
        c.execute("INSERT INTO owners SELECT owner, COUNT(*), MIN(id) FROM notes GROUP BY owner")
        c.execute("INSERT OR REPLACE INTO meta VALUES('total', (SELECT COUNT(*) FROM notes))")

    async def add(self, owner, text):
        def f(c):     # runs inside BEGIN IMMEDIATE: check + evict + insert are atomic
            # Own quota FIRST: a caller who cannot insert must never cause anyone else's note to be deleted.
            r = c.execute("SELECT n FROM owners WHERE owner=?", (owner,)).fetchone()
            if r and r[0] >= NOTES_PER_OWNER:
                return "limit"
            total = c.execute("SELECT v FROM meta WHERE k='total'").fetchone()[0]
            # Full table: never lock everyone out. The owner holding the MOST notes pays one oldest note.
            # Ties go to the NEWEST owner, so freshly minted throwaway sessions pay before established users.
            # (A few extra evictions per insert also drain the table if NOTES_TOTAL was lowered.)
            for _ in range(5):
                if total < NOTES_TOTAL:
                    break
                heavy = c.execute("SELECT owner FROM owners ORDER BY n DESC, first DESC LIMIT 1").fetchone()
                if not heavy:
                    break
                c.execute("DELETE FROM notes WHERE id=(SELECT MIN(id) FROM notes WHERE owner=?)", (heavy[0],))
                c.execute("UPDATE owners SET n=n-1 WHERE owner=?", (heavy[0],))
                c.execute("DELETE FROM owners WHERE owner=? AND n<=0", (heavy[0],))
                total -= 1
            if total >= NOTES_TOTAL:
                return "full"
            nid = c.execute("INSERT INTO notes(owner,text,created) VALUES(?,?,?)",
                            (owner, text, int(time.time()))).lastrowid
            c.execute("INSERT INTO owners VALUES(?,1,?) ON CONFLICT(owner) DO UPDATE SET n=n+1", (owner, nid))
            c.execute("UPDATE meta SET v=? WHERE k='total'", (total + 1,))
            return "ok"
        return await self._run(f)

    async def recent(self, owner):
        return await self._run(lambda c: [{"id": r[0], "text": r[1], "created": r[2]} for r in c.execute(
            "SELECT id,text,created FROM notes WHERE owner=? ORDER BY id DESC LIMIT 20", (owner,))], write=False)


class Guarded:
    """Wrap a store so every backend error becomes StoreDown."""
    def __init__(self, inner):
        self.i = inner

    def __getattr__(self, name):
        fn = getattr(self.i, name)

        async def call(*a, **k):
            try:        # a hung store must not hold requests (and connections) open: fail closed, fast
                return await asyncio.wait_for(fn(*a, **k), STORE_TIMEOUT)
            except Exception as e:
                raise StoreDown(str(e)) from e
        return call


def make_store():
    # Default is SQLite, not memory: it is shared by every worker on the host and survives restarts, so
    # running several workers can never silently multiply rate limits or split bans between processes.
    kind = STORE_KIND or ("redis" if os.getenv("REDIS_URL") else "sqlite")
    if kind == "redis":
        return RedisStore(os.environ["REDIS_URL"])
    if kind == "sqlite":
        return SqliteStore(STORE_PATH)
    if kind != "memory":
        sys.exit("STORE must be memory, sqlite or redis.")
    log.warning("STORE=memory: bans/limits are per-process and lost on restart. Use only with ONE worker.")
    return MemoryStore()


store = Guarded(make_store())
notes = NotesDB(APP_DB)

# ---------------------------------------------------------------- helpers
def _b(x):
    """Lossless text->bytes. 'ignore' would silently drop lone surrogates and let two different
    inputs produce the same bytes (and so the same MAC)."""
    return str(x).encode("utf-8", "surrogatepass")

def _h(*parts):
    """HMAC over a length-prefixed encoding (length in BYTES), so field boundaries can never be shifted."""
    msg = b"".join(b"%d:%s" % (len(_b(x)), _b(x)) for x in parts)
    return hmac.new(SECRET, msg, hashlib.sha256).hexdigest()

def _eq(a, b):
    """Constant-time compare that never raises on non-ASCII input."""
    return hmac.compare_digest(_b(a), _b(b))

def _ua_hash(ua):
    return hashlib.sha256(_b(ua)).hexdigest()[:16]

def _trusted(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in TRUSTED)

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

def hostname(value):
    value = value.lower()
    if value.startswith("[") and "]" in value:
        return value[:value.index("]") + 1]
    return value.split(":")[0].rstrip(".")       # "example.com." is the same host

def canon(path):
    """Canonical form for trap matching: decode twice, collapse // . .. and case."""
    for _ in range(2):
        path = unquote(path)
    path = posixpath.normpath("/" + path.lstrip("/"))
    return path.lower().rstrip("/") or "/"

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

async def read_json(request):
    """Strict JSON body: must be an object; bounded integers; no NaN/Infinity."""
    data = json.loads(await request.body(), parse_int=_json_int, parse_constant=_json_const)
    if not isinstance(data, dict):
        raise BadJSON("object expected")
    return data

SUSPICIOUS = ("../", "..\\", "%2e%2e", "<script", "javascript:", "union select",
              "' or 1=1", "; cat ", "| sh", "${jndi")

def suspicious(text):
    t = unquote_plus(unquote_plus(text)).lower()
    return any(s in t for s in SUSPICIOUS)

def _sess_sig(ua, ip, body):
    return _h("sess", _ua_hash(ua), ip if BIND_IP else "-", body)

def issue_session(ua, ip):
    csrf = secrets.token_urlsafe(24)
    body = "%d.%s" % (int(time.time()) + SESSION_TTL, csrf)
    return "%s.%s" % (body, _sess_sig(ua, ip, body)), csrf

def check_session(token, ua, ip, csrf_header):
    try:
        exp_s, csrf, sig = (token or "").split(".", 2)
        if not exp_s.isascii() or not exp_s.isdigit() or int(exp_s) < time.time():
            return False
        if not _eq(sig, _sess_sig(ua, ip, "%s.%s" % (exp_s, csrf))):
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

# ---------------------------------------------------------------- verified search engines
# User-Agent token -> host name suffixes the crawler's address must reverse-resolve to (and resolve back from).
# googleusercontent.com is deliberately absent: any Google Cloud customer's machine resolves there.
CRAWLERS = {
    "googlebot": (".googlebot.com", ".google.com"), "google-inspectiontool": (".googlebot.com", ".google.com"),
    "storebot-google": (".googlebot.com", ".google.com"), "adsbot-google": (".googlebot.com", ".google.com"),
    "bingbot": (".search.msn.com",), "adidxbot": (".search.msn.com",), "msnbot": (".search.msn.com",),
    "applebot": (".applebot.apple.com",), "yandexbot": (".yandex.ru", ".yandex.net", ".yandex.com"),
    "baiduspider": (".baidu.com", ".baidu.jp"), "duckduckbot": (".duckduckgo.com",),
}
_crawl_cache = {}                 # (address, claimed crawler) -> (expiry, crawler name or "")
_crawl_budget = [0, 0]            # [minute, lookups]
_crawl_sem = None

def crawler_claim(ua):
    u = ua.lower()
    return next((name for name in CRAWLERS if name in u), None)

def _resolve_ptr(addr):
    return socket.gethostbyaddr(addr)[0]

def _resolve_fwd(name):
    return {i[4][0] for i in socket.getaddrinfo(name, None)}

async def verified_crawler(addr, ua):
    """Name of the search engine this request really comes from, or None. Fails closed: no DNS, no bypass.
    Lookups are cached and capped per minute, so fake 'Googlebot' floods can't turn into a DNS flood."""
    global _crawl_sem
    name = crawler_claim(ua)
    if not VERIFIED_CRAWLERS or not name or not addr:
        return None
    try:
        a = ipaddress.ip_address(addr)
    except ValueError:
        return None
    if not a.is_global:
        return None
    now = time.time()
    key = (addr, name)            # per claim: one engine's answer is never reused for another's claim
    hit = _crawl_cache.get(key)
    if hit and hit[0] > now:
        return hit[1] or None
    minute = int(now // 60)
    if _crawl_budget[0] != minute:
        _crawl_budget[:] = [minute, 0]
    if _crawl_budget[1] >= CRAWLER_DNS_MAX:
        return None
    _crawl_budget[1] += 1
    _crawl_sem = _crawl_sem or asyncio.Semaphore(8)
    result = ""
    loop = asyncio.get_running_loop()
    try:
        async with _crawl_sem:
            host = (await asyncio.wait_for(loop.run_in_executor(None, _resolve_ptr, addr), 2)).lower().rstrip(".")
            if host.endswith(CRAWLERS[name]):
                back = await asyncio.wait_for(loop.run_in_executor(None, _resolve_fwd, host), 2)
                if any(ipaddress.ip_address(x.split("%")[0]) == a for x in back):
                    result = name
    except (OSError, ValueError, asyncio.TimeoutError):
        result = ""
    if len(_crawl_cache) > 50000:
        _crawl_cache.clear()
    _crawl_cache[key] = (now + (3600 if result else 600), result)
    return result or None

# ---------------------------------------------------------------- gateway (forwarding to your app)
class UpstreamBroke(Exception):
    """Your app's connection failed after its response had started: the client connection is just closed."""

# Never forwarded: hop-by-hop headers, and every header a client could use to lie to your app about who it is,
# where the request came from, or which path/method it really is (path/method overrides would let a request the
# gate checked as "GET /page" reach your app as "DELETE /admin").
_HOP = {"connection", "keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization", "te",
        "trailer", "transfer-encoding", "upgrade", "expect", "host", "content-length", "http2-settings"}
_STRIP_REQ = _HOP | {
    "forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port",
    "x-forwarded-prefix", "x-forwarded-server", "x-forwarded-ssl", "x-forwarded-scheme", "front-end-https",
    "x-real-ip", "x-client-ip", "x-cluster-client-ip", "true-client-ip", "cf-connecting-ip", "fastly-client-ip",
    "x-original-url", "x-rewrite-url", "x-original-uri", "x-original-method", "x-http-method-override",
    "x-http-method", "x-method-override", "x-url-scheme", "x-scheme"}
_STRIP_RESP = {"connection", "keep-alive", "proxy-connection", "proxy-authenticate", "te", "trailer",
               "transfer-encoding", "upgrade", "server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
               "alt-svc", "date"}      # the server adds its own Date
_COOKIE_NAMES = {"__host-zt_clearance", "zt_clearance"}
class UpstreamError(Exception):
    """Couldn't get a response from your app (before anything was sent to the visitor)."""
    def __init__(self, why, timeout=False):
        super().__init__(why)
        self.why, self.timeout = why, timeout


class _UpstreamResponse:
    def __init__(self, pool, conn, status, headers, head):
        self.pool, self.conn, self.status_code, self.headers, self.head = pool, conn, status, headers, head
        self.done = False

    async def aiter_raw(self):
        h11c, reader, _w = self.conn[0], self.conn[1], self.conn[2]
        while True:
            try:
                ev = h11c.next_event()
            except h11.RemoteProtocolError as e:      # e.g. your app closed the connection mid-body
                raise UpstreamBroke(str(e)) from None
            if ev is h11.NEED_DATA:
                try:
                    data = await asyncio.wait_for(reader.read(65536), GATEWAY_TIMEOUT)
                except (OSError, asyncio.TimeoutError) as e:
                    raise UpstreamBroke(type(e).__name__) from None
                h11c.receive_data(data)
                continue
            if isinstance(ev, h11.Data):
                if ev.data:
                    yield bytes(ev.data)
            elif isinstance(ev, h11.EndOfMessage):
                self.done = True
                return
            else:
                raise UpstreamBroke("unexpected %s" % type(ev).__name__)

    async def aclose(self):
        await self.pool.release(self.conn, reuse=self.done or self.head)


class Upstream:
    """Small keep-alive HTTP/1.1 client for gateway mode (h11 over asyncio streams). It replaced httpx here:
    httpx's connection pool checked every pooled socket with a system call on each request, which capped
    gateway mode at ~300 requests/s per process. Bounded (200 concurrent), with connect/read timeouts."""
    MAX = 200
    IDLE = 4.0          # drop idle connections before typical app servers (5 s keep-alive) close them

    def __init__(self, url, uds=None):
        u = urlsplit(url)
        self.tls = u.scheme == "https"
        self.host, self.port = u.hostname, u.port or (443 if self.tls else 80)
        self.netloc, self.prefix, self.uds = u.netloc.encode(), u.path.rstrip("/").encode(), uds
        self.idle, self.sem, self.ssl = [], None, None

    async def _open(self):
        if self.tls and self.ssl is None:
            import ssl
            self.ssl = ssl.create_default_context()
        try:
            if self.uds:
                r, w = await asyncio.wait_for(asyncio.open_unix_connection(self.uds, limit=1 << 20), 5)
            else:
                r, w = await asyncio.wait_for(asyncio.open_connection(
                    self.host, self.port, ssl=self.ssl, server_hostname=self.host if self.tls else None,
                    limit=1 << 20), 5)
        except asyncio.TimeoutError:
            raise UpstreamError("connect timed out", timeout=True) from None
        except OSError as e:
            raise UpstreamError(type(e).__name__) from None
        return [h11.Connection(h11.CLIENT, max_incomplete_event_size=MAX_HEADER_BYTES * 4), r, w, 0.0]

    def _take_idle(self, max_age):
        now = time.monotonic()
        while self.idle:
            c = self.idle.pop()
            if now - c[3] < max_age and not c[1].at_eof() and not c[2].is_closing():
                return c
            c[2].close()
        return None

    async def release(self, conn, reuse):
        try:
            h11c = conn[0]
            if reuse and h11c.our_state is h11.DONE and h11c.their_state is h11.DONE:
                h11c.start_next_cycle()
                conn[3] = time.monotonic()
                self.idle.append(conn)
            else:
                conn[2].close()
        except h11.LocalProtocolError:
            conn[2].close()
        finally:
            self.sem.release()

    async def request(self, method, target, headers, body):
        self.sem = self.sem or asyncio.Semaphore(self.MAX)
        try:
            await asyncio.wait_for(self.sem.acquire(), GATEWAY_TIMEOUT)
        except asyncio.TimeoutError:
            raise UpstreamError("too many requests to your app at once", timeout=True) from None
        try:
            # a request with a body can't be replayed, so it only reuses a connection that was just used
            conn = self._take_idle(self.IDLE if body is None else 1.0)
            fresh = conn is None
            try:
                conn = conn or await self._open()
                return await self._exchange(conn, method, target, headers, body)
            except _Stale:
                if fresh or body is not None:
                    raise UpstreamError("connection closed by your app") from None
                conn = await self._open()                      # the pooled socket had gone stale: once more
                return await self._exchange(conn, method, target, headers, body)
        except BaseException:
            self.sem.release()
            raise

    async def _exchange(self, conn, method, target, headers, body):
        h11c, reader, writer = conn[0], conn[1], conn[2]
        hdrs = [(b"host", self.netloc)] + headers
        if body is not None and not any(k == b"content-length" for k, _ in headers):
            hdrs.append((b"transfer-encoding", b"chunked"))
        got_bytes = False
        try:
            writer.write(h11c.send(h11.Request(method=method, target=self.prefix + target, headers=hdrs)))
            if body is not None:
                async for chunk in body:
                    writer.write(h11c.send(h11.Data(data=chunk)))
                    await writer.drain()
            writer.write(h11c.send(h11.EndOfMessage()))
            await writer.drain()
            while True:
                ev = h11c.next_event()
                if ev is h11.NEED_DATA:
                    data = await asyncio.wait_for(reader.read(65536), GATEWAY_TIMEOUT)
                    got_bytes = got_bytes or bool(data)
                    h11c.receive_data(data)
                    continue
                if isinstance(ev, h11.InformationalResponse):       # 100 Continue etc.
                    continue
                if isinstance(ev, h11.Response):
                    return _UpstreamResponse(self, conn, ev.status_code, list(ev.headers), method == b"HEAD")
                raise h11.RemoteProtocolError("unexpected %s" % type(ev).__name__)
        except asyncio.TimeoutError:
            writer.close()
            raise UpstreamError("timed out", timeout=True) from None
        except (OSError, h11.RemoteProtocolError, h11.LocalProtocolError) as e:
            writer.close()
            if not got_bytes and isinstance(e, (ConnectionError, h11.RemoteProtocolError)):
                raise _Stale() from None
            raise UpstreamError(type(e).__name__) from None
        except UpstreamBroke:
            writer.close()
            raise


class _Stale(Exception):
    pass


_upstream = None

def _strip_own_cookie(value):
    """Your app never sees the gate's session cookie (no token leaks into its logs)."""
    keep = [c for c in value.split(";") if c.strip() and c.split("=", 1)[0].strip().lower() not in _COOKIE_NAMES]
    return ";".join(keep).strip()

def _private_cache(value):
    """Gated content must never be stored by a shared cache (CDN) and handed to unverified visitors."""
    parts = [x.strip() for x in value.split(",") if x.strip()]
    keep = [x for x in parts if x.split("=", 1)[0].strip().lower() not in ("public", "s-maxage", "private")]
    return ", ".join(["private"] + keep)

def forward_headers(scope, ctx, drop=()):
    """Headers for your app: the client's, minus everything spoofable, plus what the gate verified."""
    hin = scope["headers"]
    named_hop = {t.strip().lower() for k, v in hin if k == b"connection" for t in v.decode("latin1").split(",")}
    out, host = [], ""
    for k, v in hin:
        name = k.decode("latin1").lower()
        if name == "host":
            host = v.decode("latin1")
        if name in _STRIP_REQ or name in named_hop or name.startswith("x-fortress-") or name in drop:
            continue
        if name == "cookie":
            v = _strip_own_cookie(v.decode("latin1")).encode("latin1")
            if not v:
                continue
        out.append((k, v))
    try:
        addr = ipaddress.ip_address(client_addr(scope))
        addr = str(addr.ipv4_mapped or addr) if addr.version == 6 else str(addr)
    except ValueError:
        addr = None
    if addr:
        out += [(b"x-forwarded-for", addr.encode()), (b"x-real-ip", addr.encode())]
    secure = COOKIE_SECURE or scope.get("scheme") in ("https", "wss")
    out += [(b"x-forwarded-proto", b"https" if secure else b"http"),
            (b"x-forwarded-host", host.encode("latin1")),
            (b"x-fortress-verified", b"1" if ctx.get("sid") else b"allowlist" if ctx.get("allowlisted") else b"0")]
    # Always present ("none" for people): proxies that copy headers then never leave a gap a client could fill.
    out.append((b"x-fortress-crawler", (ctx.get("crawler") or "none").encode()))
    if GATEWAY_SECRET:
        out.append((b"x-fortress-auth", GATEWAY_SECRET.encode()))
    return out


async def proxy(scope, receive, send, reject, ctx):
    hin = scope["headers"]
    cl = next((v for k, v in hin if k == b"content-length"), None)
    chunked = any(k == b"transfer-encoding" for k, _ in hin)
    out = forward_headers(scope, ctx)

    content = None
    if chunked or (cl is not None and cl != b"0"):
        if cl is not None:
            out.append((b"content-length", cl))      # streamed with its declared length (no re-framing)

        async def body():
            while True:
                msg = await receive()
                if msg["type"] != "http.request":
                    raise UpstreamBroke("client went away")
                if msg.get("body"):
                    yield msg["body"]
                if not msg.get("more_body", False):
                    return
        content = body()

    global _upstream
    _upstream = _upstream or Upstream(UPSTREAM_URL, UPSTREAM_SOCKET)
    target = scope.get("raw_path") or scope["path"].encode()
    qs = scope.get("query_string", b"")
    try:
        resp = await _upstream.request(scope["method"].encode(), target + (b"?" + qs if qs else b""), out, content)
    except UpstreamError as e:
        upstream_down(e.why)
        return await (reject(504, "Upstream timed out.") if e.timeout else reject(502, "Upstream unavailable."))
    try:
        headers = []
        seen = set()
        for k, v in resp.headers:
            name = k.decode("latin1").lower()
            if name in _STRIP_RESP:
                continue
            if name == "set-cookie" and v.decode("latin1").split("=", 1)[0].strip().lower() in _COOKIE_NAMES:
                continue
            if name == "cache-control":
                v = _private_cache(v.decode("latin1")).encode("latin1")
            seen.add(name)
            headers.append((k, v))
        defaults = {"x-content-type-options": "nosniff", "referrer-policy": "strict-origin-when-cross-origin",
                    "x-frame-options": "SAMEORIGIN", "cache-control": "private"}
        if COOKIE_SECURE:
            defaults["strict-transport-security"] = "max-age=63072000; includeSubDomains"
        for name, v in defaults.items():
            if name not in seen:
                headers.append((name.encode(), v.encode()))
        scope["state"]["proxied"] = True
        await send({"type": "http.response.start", "status": resp.status_code, "headers": headers})
        if scope["method"] != "HEAD":
            async for chunk in resp.aiter_raw():
                await send({"type": "http.response.body", "body": chunk, "more_body": True})
        await send({"type": "http.response.body", "body": b"", "more_body": False})
    finally:
        await resp.aclose()

def _is_open(path, raw_path):
    """True only for a plain path under one of GATEWAY_OPEN_PATHS (see _PLAIN_PATH)."""
    return (bool(GATEWAY_OPEN_PATHS) and _PLAIN_PATH.fullmatch(raw_path) is not None
            and not re.search(rb"(^|/)\.{1,2}(/|$)", raw_path) and b"//" not in raw_path
            and any(path == o or path.startswith(o.rstrip("/") + "/") for o in GATEWAY_OPEN_PATHS))

def foreign_ws_origin(h, ctx):
    """Cross-site WebSocket hijacking: a browser always sends Origin; it must be one of your own names."""
    origin = h.get("origin")
    if origin is None or ctx.get("open"):
        return False
    try:
        oh = (urlsplit(origin.strip()).hostname or "").rstrip(".")
    except ValueError:
        return True
    own = ALLOWED_HOSTS or {hostname(h.get("host", "")).strip("[]")}
    return oh not in {x.strip("[]") for x in own}

_ws_open = collections.Counter()
gauge("fortress_websockets_open", "WebSockets currently relayed (gateway mode).",
      lambda: sum(v for k, v in _ws_open.items() if k.startswith("ip:")))
_WS_DROP = {"sec-websocket-key", "sec-websocket-version", "sec-websocket-extensions", "sec-websocket-protocol"}

async def ws_relay(scope, receive, send, ctx, ip, sid, deadline, deny):
    """Relay one gated WebSocket to your app, enforcing size, rate, idle-time, session-expiry and ban limits."""
    from websockets.asyncio.client import connect, unix_connect
    from websockets.exceptions import WebSocketException
    base = urlsplit(UPSTREAM_URL)
    raw = (base.path.rstrip("/").encode() + (scope.get("raw_path") or scope["path"].encode())).decode("latin1")
    qs = scope.get("query_string", b"").decode("latin1")
    uri = "%s://%s%s%s" % ("wss" if base.scheme == "https" else "ws", base.netloc, raw, "?" + qs if qs else "")
    fwd = [(k.decode("latin1"), v.decode("latin1")) for k, v in forward_headers(scope, ctx, drop=_WS_DROP)]
    opts = dict(additional_headers=fwd, user_agent_header=None,
                subprotocols=scope.get("subprotocols") or None, max_size=WS_MAX_MESSAGE, open_timeout=5,
                ping_interval=20, ping_timeout=20, close_timeout=5)
    try:
        if UPSTREAM_SOCKET:
            up = await unix_connect(UPSTREAM_SOCKET, uri, **opts)
        else:
            up = await connect(uri, proxy=None, **opts)
    except (OSError, asyncio.TimeoutError, WebSocketException) as e:
        log.error("upstream websocket failed (%s)", type(e).__name__)
        return await deny(1011)
    await send({"type": "websocket.accept", "subprotocol": up.subprotocol})
    last = [time.time()]
    who = "s:" + sid if sid else ip
    reason = [1000]

    async def client_to_app():
        window, n = int(time.time() // 10), 0
        while True:
            m = await receive()
            if m["type"] != "websocket.receive":
                return
            data = m.get("bytes") if m.get("bytes") is not None else m.get("text")
            if data is None:
                continue
            size = len(data) if isinstance(data, bytes) else len(data.encode("utf-8", "surrogatepass"))
            if size > WS_MAX_MESSAGE:
                reason[0] = 1009
                return
            now = time.time()
            if int(now // 10) != window:
                window, n = int(now // 10), 0
            n += 1
            if n > WS_RATE_MAX:
                await safe_strike(ip, 1, "websocket-flood", scope["path"], "s:" + sid if sid else None)
                reason[0] = 1008
                return
            if BAN_CACHE.get(who, 0) > now or BAN_CACHE.get(ip, 0) > now:
                reason[0] = 1008
                return
            last[0] = now
            await up.send(data)

    async def app_to_client():
        async for data in up:
            last[0] = time.time()
            await send({"type": "websocket.send", "bytes": data} if isinstance(data, bytes)
                       else {"type": "websocket.send", "text": data})
        reason[0] = 1000

    async def watchdog():
        while True:
            await asyncio.sleep(1)
            now = time.time()
            if now - last[0] > WS_IDLE_TIMEOUT or now >= deadline:
                reason[0] = 1000 if now >= deadline else 1001
                return

    tasks = [asyncio.ensure_future(x()) for x in (client_to_app, app_to_client, watchdog)]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        try:
            await up.close()
        except Exception as e:      # the app's side is already gone: nothing left to close
            log.debug("upstream websocket close: %s", type(e).__name__)
        await deny(reason[0])

GATE_PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>Checking your browser</title><style nonce="__N__">body{font-family:system-ui,sans-serif;max-width:32rem;
margin:4rem auto;padding:0 1rem;text-align:center;color:#222}</style></head><body>
<h1>One moment…</h1><p id="st">Checking your browser before continuing.</p>
<noscript><p>Please enable JavaScript, then reload this page.</p></noscript>
<script nonce="__N__">
const st=document.getElementById("st");
const lz=b=>{let n=0;for(const x of new Uint8Array(b)){if(x===0){n+=8;continue}return n+Math.clz32(x)-24}return n};
async function solve(c,d){const e=new TextEncoder();
for(let n=0;;n++){if(lz(await crypto.subtle.digest("SHA-256",e.encode(c+":"+n)))>=d)return String(n);}}
async function start(){
const t=await fetch("__SEC__/csrf");
if(t.ok){const j=await t.json();if(j.csrf)return;}            // returning visitor: no proof-of-work
for(let i=0;i<3;i++){
const c=await (await fetch("__SEC__/challenge")).json();
const r=await fetch("__SEC__/verify",{method:"POST",headers:{"Content-Type":"application/json"},
body:JSON.stringify({challenge:c.challenge,nonce:await solve(c.challenge,c.difficulty),env:{wd:navigator.webdriver===true,hl:/Headless/.test(navigator.userAgent)}})});
if(r.ok)return;const j=await r.json();if(!j.retry)throw 0;}
throw 0;}
start().then(()=>{
const K="fortress-loop",now=Date.now(),v=JSON.parse(sessionStorage.getItem(K)||"[]").filter(x=>now-x<20000);
if(v.length>=3){sessionStorage.removeItem(K);st.textContent="Please allow cookies for this site, then reload.";return;}
v.push(now);sessionStorage.setItem(K,JSON.stringify(v));
let to=location.href;const rd=new URLSearchParams(location.search).get("rd");       // ?rd= back to the page asked for
if(location.pathname==="__SEC__/page"&&rd){try{const u=new URL(rd,location.origin);
if(u.origin===location.origin&&!u.pathname.startsWith("__SEC__/"))to=u.href;else to="/";}catch(e){to="/";}}
location.replace(to);
}).catch(()=>{st.textContent="Verification failed. Reload the page to try again.";});
</script></body></html>""".replace("__SEC__", SEC)

async def gate_page(scope, send):
    body = GATE_PAGE.replace("__N__", scope["state"]["nonce"]).encode()
    await HTMLResponse(body, status_code=401)(scope, None, send)

# ---------------------------------------------------------------- middleware (pure ASGI)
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
        nav = method in ("GET", "HEAD") and (h.get("sec-fetch-mode") == "navigate" or (
            "sec-fetch-mode" not in h and "text/html" in h.get("accept", "")))
        body_max = GATEWAY_MAX_BODY if upstream else MAX_BODY

        # 1. stateless checks (no store access)
        if ALLOWED_HOSTS and hostname(h.get("host", "")) not in ALLOWED_HOSTS:
            return 400, "Bad request."
        if dup & NO_DUPLICATES or CTRL.search(path):
            return 400, "Bad request."
        te = h.get("transfer-encoding")
        if te is not None and (te.strip().lower() != "chunked" or "content-length" in h):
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
        acl = await ACL.match(ip)
        if acl == "block":
            return 403, "Access denied."
        if acl == "allow" and (upstream or path in PUBLIC):
            ctx["allowlisted"] = True
            return None
        # Banned session: always refused. Banned IP without a session: only the appeal paths, so a visitor banned
        # by mistake (e.g. framed by a hostile page in an old browser) can recover by solving a harder PoW.
        if sid and BAN_CACHE.get(who, 0) > now:
            return 403, "Access denied."
        if not sid and BAN_CACHE.get(ip, 0) > now and path not in APPEAL_PATHS and not (upstream and nav):
            return 403, "Access denied."

        # 2. ONE store round trip for everything this request needs
        public = (path in PUBLIC and path != HEALTH) or open_path or (upstream and not sid)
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
        if public:
            add("gl", ("i", "gl:%d" % int(now), 3, 1))
            add("ok", ("x", "ok:" + ip))
            if not forced:              # forced traffic can't use up the visitor's overload share
                add("ov", ("i", "ov:%s:%d" % (ip, b), 2 * W, 1))
        # Only real verification attempts (same-origin JSON POSTs, which no other site can send) count here.
        # Challenge GETs are free to serve and can be embedded by any page, so they never touch this counter.
        if path == SEC + "/verify" and method == "POST" and not forced:
            add("rs", ("i", "rs:%s:%d" % (ip, int(now // 60)), 120, 1))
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

        if sid and g("ban_who", False):
            cache_ban(who)
            return 403, "Access denied."
        if g("ban_ip", False) and (not sid or minting):
            cache_ban(ip)
            if upstream and nav and not sid:
                ctx["appeal"] = True
                return ("challenge",)  # the verification page; its challenge will be the harder appeal one
            if path not in APPEAL_PATHS:
                return 403, "Access denied."
            ctx["appeal"] = True        # challenge/verify will demand APPEAL_BITS more work
        if g("tp", False) and forced:     # throttle applies to forced requests only; the visitor's own traffic is unaffected
            return 429, "Too many requests.", SOFT_TTL

        p = canon(path)
        if p in HONEYPOTS or p.startswith(HONEY_PREFIXES):
            await hit(STRIKE_LIMIT, "honeypot")
            return 404, "Not found."

        # sliding-window estimate: no 2x burst at window boundaries
        if g("rl_prev") * (1 - (now % W) / W) + g("rl_cur") > rmax:
            await hit(1, "rate-limit")
            return 429, "Too many requests."

        # fair load shedding: when overloaded, every unknown IP gets a small fixed share instead of
        # everyone being locked out. IPs that completed verification recently keep full service.
        if public and g("gl") > GLOBAL_RATE_MAX and not g("ok", False):
            if forced or g("gl") > OVERLOAD_CEILING * GLOBAL_RATE_MAX or g("ov") > OVERLOAD_IP_MAX:
                return 503, "Busy, retry shortly.", 5

        if g("rs") > AUTH_RATE_MAX:
            await hit(1, "auth-rate-limit")
            return 429, "Too many requests."

        # Defense in depth only. Real protection = validation + parameterized queries.
        if suspicious(path) or suspicious(h.get("x-query", "")):
            await hit(3, "suspicious-pattern")
            return 400, "Bad request."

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
                    if nav:
                        return ("challenge",)
                    return 401, "Clearance required."
                await hit(1, "no-clearance")
                return 401, "Clearance required."
            ctx["sid"] = sid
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

    async def forward_auth(self, scope, send, reject):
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
        names = {"nginx": ("x-original-uri", "x-original-url", "x-original-method"),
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
        else:
            method, uri = hv.get("x-forwarded-method", ""), hv.get("x-forwarded-uri")
            host = hv.get("x-forwarded-host") or hv.get("host", "")
        if not uri or not uri.startswith("/") or not re.fullmatch(r"[A-Z]{1,16}", method or "") \
                or CTRL.search(uri) or " " in uri or len(uri) > MAX_URL_BYTES:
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
            if view["path"].startswith(SEC + "/"):
                verdict = (400, "Bad request.")        # the gate's own paths are never "your app"
            else:
                verdict = await self.gate(ip, view["path"], method, h, dup, ctx)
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
        if verdict:
            return await answer(*verdict)
        out = {"X-Fortress-Verified": "1" if ctx.get("sid") else "allowlist" if ctx.get("allowlisted") else "0"}
        out["X-Fortress-Crawler"] = ctx.get("crawler") or "none"   # always set: no gap for the proxy to fill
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

        async def reject(status, detail, retry=None):
            await JSONResponse({"detail": detail}, status_code=status)(scope, None, as_denial)
        await self.forward_auth(scope, as_denial, reject)

    async def websocket(self, scope, receive, send):
        async def deny(code=1008):
            try:
                await send({"type": "websocket.close", "code": code})
            except Exception as e:  # the client already disconnected
                log.debug("websocket close: %s", type(e).__name__)
        if (await receive())["type"] != "websocket.connect":
            return
        raw_path = scope.get("raw_path") or scope["path"].encode("utf-8", "surrogateescape")
        if not raw_path.startswith(b"/") or scope["path"].startswith(SEC + "/"):
            return await deny()
        ctx, ip = {"upstream": True}, "unknown"
        try:
            ctx["addr"] = client_addr(scope)
            ip = client_ip(scope)
            h, dup = parse_headers(scope)
            h["x-query"] = scope.get("query_string", b"").decode("latin1")
            ctx["open"] = _is_open(scope["path"], raw_path)
            verdict = await self.gate(ip, scope["path"], "GET", h, dup, ctx)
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

        async def reject(status, detail, retry=None):
            hdrs = {"Retry-After": str(retry)} if retry else None
            try:
                await JSONResponse({"detail": detail}, status_code=status, headers=hdrs)(scope, receive, send_w)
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
        if METRICS_TOKEN and scope["path"] == METRICS_PATH and scope["method"] == "GET":
            auth = next((v for k, v in scope["headers"] if k.lower() == b"authorization"), b"")
            if hmac.compare_digest(auth, ("Bearer " + METRICS_TOKEN).encode()):
                return await PlainTextResponse(METRICS.render(_gauges()), headers={"Cache-Control": "no-store"},
                                               media_type="text/plain; version=0.0.4")(scope, receive, send_w)
            # wrong or missing token: an ordinary request, judged by the gate like any other (strikes, bans)
        if ADMIN_TOKEN and scope["path"].startswith(ADMIN_PATH):
            auth = next((v for k, v in scope["headers"] if k.lower() == b"authorization"), b"")
            if hmac.compare_digest(auth, ("Bearer " + ADMIN_TOKEN).encode()):
                try:
                    who_ip = client_ip(scope)
                except Exception:   # noqa: BLE001 - no usable address: not an admin
                    who_ip = "unknown"
                if not _in_nets(who_ip, ADMIN_NETWORKS):
                    log.error("admin request with the right token from %s refused: not in ADMIN_NETWORKS", who_ip)
                    return await reject(403, "Forbidden.")
                return await admin(scope, receive, send_w, who_ip)
        if FORWARD_AUTH:
            if scope["path"] == SEC + "/auth":
                return await self.forward_auth(scope, send_w, reject)
            if not scope["path"].startswith(SEC + "/"):
                return await reject(404, "Not found.")     # your proxy serves your app; Fortress only judges
        ctx = {}
        if GATEWAY:
            p = scope["path"]
            ctx["upstream"] = not p.startswith(SEC + "/")
            ctx["open"] = ctx["upstream"] and _is_open(p, raw_path)
        ip = "unknown"
        try:      # identity + header parsing inside the guard too: a parsing bug must never skip the gate
            ctx["addr"] = client_addr(scope)
            ip = client_ip(scope)
            h, dup = parse_headers(scope)
            h["x-query"] = scope.get("query_string", b"").decode("latin1")  # overwrites any client-sent copy
            verdict = await self.gate(ip, scope["path"], scope["method"], h, dup, ctx)
        except StoreDown:
            store_down()
            verdict = (503, "Service unavailable.")  # reached only when FAIL_OPEN is off
        except Exception:                   # a bug or malformed input must NEVER skip the gate
            log.exception("gate error")
            verdict = (400, "Bad request.")
        record_verdict(verdict[0] if verdict else None)
        if verdict and verdict[0] == "challenge":
            return await gate_page(scope, send_w)
        if verdict:
            return await reject(*verdict)
        scope["state"]["sid"] = ctx.get("sid")     # set only by the gate, never from client input
        scope["state"]["appeal"] = bool(ctx.get("appeal"))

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

# ---------------------------------------------------------------- admin API
def _in_nets(ip, nets):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets)


_WHO_RE = re.compile(r"s:[0-9a-f]{16}")
ADMIN_FOREVER = 10 * 365 * 86400


async def admin(scope, receive, send, admin_ip):
    """GET  status                      -> bans, blocked and allowed ranges (from the shared store)
       POST unban  {"who": ip | "s:<session id>"}
       POST block  {"cidr": "...", "ttl": seconds (0 or absent = until removed)}
       POST allow  {"cidr": "...", "ttl": ...}
       POST remove {"list": "block"|"allow", "cidr": "..."}"""
    action, method = scope["path"][len(ADMIN_PATH):], scope["method"]

    async def reply(status, body):
        await JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store"})(scope, receive, send)

    body = b""
    while True:
        m = await receive()
        body += m.get("body", b"")
        if len(body) > 4096:
            return await reply(413, {"detail": "Payload too large."})
        if not m.get("more_body"):
            break
    try:
        data = json.loads(body or b"{}") if method == "POST" else {}
        if not isinstance(data, dict):
            raise ValueError
    except ValueError:
        return await reply(400, {"detail": "JSON object expected."})
    try:
        if action == "status" and method == "GET":
            bans = [{"who": k[4:], "seconds_left": t} for k, t in await store.scan("ban:", 1000)]
            lists = {"block": [], "allow": []}
            for k, t in await store.scan("acl:", 10000):
                _, kind, net = k.split(":", 2)
                if kind in lists:
                    lists[kind].append({"cidr": net, "seconds_left": None if t > ADMIN_FOREVER // 2 else t})
            return await reply(200, {"bans": bans, "blocked": lists["block"], "allowed": lists["allow"],
                                     "static_blocked": [str(n) for n in BLOCK_IPS],
                                     "static_allowed": [str(n) for n in ALLOW_IPS]})
        if method != "POST":
            return await reply(405, {"detail": "Method not allowed."})
        if action == "unban":
            who = str(data.get("who", ""))
            if not _WHO_RE.fullmatch(who):
                try:
                    who = str(ipaddress.ip_address(who))
                except ValueError:
                    return await reply(400, {"detail": "who must be an IP address or s:<session id>."})
            for k in ("ban:" + who, "st:" + who):
                await store.delete(k)
            BAN_CACHE.pop(who, None)
            done = "unbanned %s" % who
        elif action in ("block", "allow", "remove"):
            kind = action if action != "remove" else str(data.get("list", ""))
            if kind not in ("block", "allow"):
                return await reply(400, {"detail": "list must be block or allow."})
            try:
                net = ipaddress.ip_network(str(data.get("cidr", "")), strict=False)
            except ValueError:
                return await reply(400, {"detail": "cidr must be an address or range like 203.0.113.0/24."})
            key = "acl:%s:%s" % (kind, net)
            if action == "remove":
                await store.delete(key)
                done = "removed %s from the %s list" % (net, kind)
            else:
                if _too_broad(net, kind):
                    return await reply(400, {"detail": "Range too broad for the %s list." % kind})
                ttl = data.get("ttl", 0)
                if not isinstance(ttl, int) or isinstance(ttl, bool) or not 0 <= ttl <= ADMIN_FOREVER:
                    return await reply(400, {"detail": "ttl must be whole seconds (0 = until removed)."})
                await store.set(key, ttl or ADMIN_FOREVER)
                done = "%s %s%s" % ("blocked" if kind == "block" else "allowlisted", net,
                                    " for %d s" % ttl if ttl else "")
            ACL.loaded = 0                     # this instance applies the change at once; others within seconds
        else:
            return await reply(404, {"detail": "Unknown admin action."})
    except StoreDown:
        return await reply(503, {"detail": "Security store unavailable."})
    security_event("admin", logging.WARNING, "admin from %s: %s", admin_ip, done, admin=admin_ip, action=done)
    ALERTS.notify("admin-change", "%s (by %s)" % (done, admin_ip), admin=admin_ip)
    return await reply(200, {"ok": True, "done": done})


# ---------------------------------------------------------------- connection-level protection (uvicorn)
# Start uvicorn with:  --http fortress_app:GuardedH11Protocol
# Plain uvicorn never closes a connection that sends nothing, so a few hundred idle sockets fill
# --limit-concurrency and every real visitor gets 503 (slowloris). This protocol adds:
#   * HEADER_TIMEOUT: a connection must send a complete request head within N seconds (also between
#     keep-alive requests), or it is closed;
#   * CONN_PER_IP_MAX: open connections per client IP (trusted proxies exempt; they multiplex everyone);
#   * eviction under pressure: once open connections reach 80% of --limit-concurrency, each new connection
#     closes the OLDEST connection still waiting for a complete request head. A real client sends its request
#     within milliseconds, so it is never the oldest waiter; idle/trickling slowloris sockets always are. A
#     botnet therefore can't starve visitors with idle sockets, from any number of IPs: it would have to send
#     complete requests, which rate limits, bans and load shedding handle.
# A volumetric flood (bandwidth/SYN) is below this layer; only a CDN or your host's network can absorb that.

try:
    from uvicorn.protocols.http.h11_impl import H11Protocol as _H11Protocol
except ImportError:          # running under another server: the class is simply unavailable
    _H11Protocol = None

# GuardedH11Protocol hooks into uvicorn internals; refuse to pretend it works if they changed.
_GUARD_HOOKS = ("connection_made", "handle_events", "on_response_complete", "connection_lost",
                "handle_websocket_upgrade")
if _H11Protocol is not None and not all(callable(getattr(_H11Protocol, n, None)) for n in _GUARD_HOOKS):
    log.error("This uvicorn version is incompatible with GuardedH11Protocol: slowloris protection is OFF. "
              "Install the versions pinned in requirements.txt.")
    _H11Protocol = None

if _H11Protocol is not None:
    class GuardedH11Protocol(_H11Protocol):
        _per_ip = collections.Counter()
        _waiting = collections.OrderedDict()     # connections with no complete request head yet, oldest first
        _evicted = 0
        _evict_log_at = 0.0

        def _pressure_limit(self):
            limit = self.limit_concurrency
            return max(1, int(limit * 0.8)) if limit else None

        def _evict_waiters(self):
            cap = self._pressure_limit()
            if cap is None:
                return
            n = 0
            while len(self.connections) > cap and self._waiting and n < 16:
                victim, _ = self._waiting.popitem(last=False)
                if victim is self:
                    self._waiting[self] = time.monotonic()
                    if len(self._waiting) == 1:
                        break
                    continue
                victim.transport.close()
                n += 1
            if n:
                cls = GuardedH11Protocol
                cls._evicted += n
                now = time.monotonic()
                if now - cls._evict_log_at > 10:
                    cls._evict_log_at = now
                    log.warning("connection pressure: evicted %d idle/slow connections so far", cls._evicted)

        def connection_made(self, transport):
            super().connection_made(transport)
            if not all(hasattr(self, a) for a in ("cycle", "connections", "limit_concurrency", "loop", "client")):
                if not getattr(GuardedH11Protocol, "_broken_logged", False):
                    GuardedH11Protocol._broken_logged = True
                    log.error("uvicorn internals changed: slowloris protection is OFF. Use requirements.txt pins.")
                self._guard = False
                return                       # plain uvicorn behaviour; the warning below also fires
            self._guard = True
            _protocol["guarded"] = True
            peer = self.client[0] if self.client else None
            # Count per normalised address: an IPv6 /64 is one client, as for bans and rate limits.
            self._ip = normalize_ip(peer) if peer else None
            self._counted = bool(self._ip) and not _trusted(peer)
            if self._counted:
                self._per_ip[self._ip] += 1
                if self._per_ip[self._ip] > CONN_PER_IP_MAX:
                    transport.close()
                    return
            self._arm_header_timer()
            self._evict_waiters()

        def _arm_header_timer(self):
            self._cycle_at_arm = self.cycle
            self._hdr = self.loop.call_later(HEADER_TIMEOUT, self._header_timeout)
            self._waiting.pop(self, None)
            self._waiting[self] = time.monotonic()

        def _header_timeout(self):
            if self.cycle is self._cycle_at_arm:      # no new request head arrived in time
                self._waiting.pop(self, None)
                self.transport.close()

        def handle_events(self):
            super().handle_events()
            if getattr(self, "_hdr", None) and self.cycle is not self._cycle_at_arm:
                self._hdr.cancel()
                self._waiting.pop(self, None)         # a request is in progress: never evicted

        def on_response_complete(self):
            # Arm BEFORE super(): super() may immediately start an already-pipelined request, and
            # handle_events() must then see a new cycle and cancel this timer.
            if getattr(self, "_guard", False):
                if getattr(self, "_hdr", None):
                    self._hdr.cancel()
                self._arm_header_timer()              # the NEXT keep-alive request is timed too
            super().on_response_complete()

        def _release(self):
            self._waiting.pop(self, None)
            if getattr(self, "_hdr", None):
                self._hdr.cancel()
            if getattr(self, "_counted", False):
                self._per_ip[self._ip] -= 1
                if self._per_ip[self._ip] <= 0:
                    del self._per_ip[self._ip]
                self._counted = False

        def handle_websocket_upgrade(self, event):
            # The socket now belongs to the WebSocket protocol: this object never sees connection_lost, so release
            # its header timer (it would kill the WebSocket) and its per-IP slot (it would leak) right here.
            # Open WebSockets are capped per session and per IP by the gateway instead (WS_PER_SESSION / WS_PER_IP).
            if getattr(self, "_guard", False):
                self._release()
            super().handle_websocket_upgrade(event)

        def connection_lost(self, exc):
            self._waiting.pop(self, None)
            if getattr(self, "_hdr", None):
                self._hdr.cancel()
            if getattr(self, "_counted", False):
                self._per_ip[self._ip] -= 1
                if self._per_ip[self._ip] <= 0:
                    del self._per_ip[self._ip]
                self._counted = False
            super().connection_lost(exc)


# ---------------------------------------------------------------- routes
# redirect_slashes=False: "/x/" -> "/x" redirects are built from the Host header and only widen the surface.
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
app.add_middleware(Fortress)

@app.get(SEC + "/page", response_class=HTMLResponse, include_in_schema=False)
async def check_page(request: Request):
    """The browser-check page, for proxies that show it via an internal redirect (nginx error_page 401)."""
    if not EDGE:
        return JSONResponse({"detail": "Not found."}, status_code=404)
    return HTMLResponse(GATE_PAGE.replace("__N__", request.scope["state"]["nonce"]), status_code=401)

@app.get(HEALTH)
async def healthz():
    return {"ok": True}

@app.get("/robots.txt", response_class=PlainTextResponse)
async def robots():
    return "User-agent: *\nDisallow: /\n"

@app.get(SEC + "/challenge")
async def challenge(request: Request):
    ua = request.headers.get("user-agent", "")
    ts, rnd, d = int(time.time()), secrets.token_hex(8), POW_BITS
    try:   # harder only when many SOLVED sessions were issued (never from challenge spam), max +3 bits (8x)
        n = await store.incr("gm:%d" % (ts // 60), 120, 0)
        if n > GLOBAL_MINT_SOFT:
            d += min(3, 1 + int(math.log2(n / GLOBAL_MINT_SOFT)))
    except StoreDown:
        pass
    if request.scope["state"].get("appeal"):
        d += APPEAL_BITS
    return {"challenge": "%d.%s.%d.%s" % (ts, rnd, d, _h("ch", ts, rnd, d, _ua_hash(ua))), "difficulty": d}

@app.post(SEC + "/verify")
async def verify(request: Request):
    ip, ua = client_ip(request.scope), request.headers.get("user-agent", "")
    ch, ok, data = "", False, None
    try:
        data = await read_json(request)
        ch, nonce = data["challenge"], data["nonce"]
        if (not isinstance(ch, str) or isinstance(nonce, bool) or not isinstance(nonce, (str, int))
                or len(ch) > MAX_CHALLENGE_LEN):
            raise ValueError("bad types")
        nonce = str(nonce)[:32]
        ts_s, rnd, d_s, sig = ch.split(".", 3)
        if not (ts_s.isascii() and ts_s.isdigit() and d_s.isascii() and d_s.isdigit()):
            raise ValueError("bad fields")
        d = int(d_s)
        ok = (0 <= time.time() - int(ts_s) <= 120 and POW_BITS <= d <= POW_BITS + 3 + APPEAL_BITS
              and _eq(sig, _h("ch", ts_s, rnd, d_s, _ua_hash(ua)))
              and pow_ok(ch, nonce, d))
    except Exception:
        ok = False
    if not ok:
        await safe_strike(ip, 2, "bad-challenge", SEC + "/verify")
        return JSONResponse({"detail": "Verification failed."}, status_code=403)
    # Browsers driven by automation tools announce it (WebDriver flag, headless build). Stealth tools can hide
    # this, so it only stops off-the-shelf bots; pacing, budgets and bans handle the rest.
    env = data.get("env") if isinstance(data, dict) else None
    if not ALLOW_AUTOMATION and ("headless" in ua.lower() or (
            isinstance(env, dict) and any(env.get(k) is True for k in ("wd", "hl")))):
        log.info("automated browser refused ip=%s", ip)
        return JSONResponse({"detail": "Automated browsers are not allowed."}, status_code=403)
    appeal = request.scope["state"].get("appeal")
    if d < POW_BITS + (APPEAL_BITS if appeal else 0):
        # Honest work, but this IP was banned after the challenge was issued: ask for the harder one, no strike.
        return JSONResponse({"detail": "Harder verification required.", "retry": True}, status_code=403)
    if appeal:
        try:
            if await store.incr("ap:%s:%d" % (ip, int(time.time() // 3600)), 7200) > APPEAL_MAX:
                return JSONResponse({"detail": "Too many requests."}, status_code=429)
        except StoreDown:
            return JSONResponse({"detail": "Service unavailable."}, status_code=503)
    try:
        fresh = await store.add("used:" + ch, 180)   # single-use: no replay
    except StoreDown:                                # replay protection unavailable: never mint blind
        log.error("verify refused: security store unavailable")
        return JSONResponse({"detail": "Service unavailable."}, status_code=503)
    if not fresh:
        await safe_strike(ip, 2, "replayed-challenge", SEC + "/verify")
        return JSONResponse({"detail": "Verification failed."}, status_code=403)
    try:
        await store.incr("gm:%d" % (int(time.time()) // 60), 120)   # count solved, issued sessions only
        if not appeal:                                               # banned IPs get no overload priority
            await store.set("ok:" + ip, 3600)                        # verified recently: kept alive under overload
    except StoreDown:
        pass
    token, csrf = issue_session(ua, ip)
    METRICS.inc("fortress_sessions_total", appeal=str(bool(appeal)).lower())
    resp = JSONResponse({"csrf": csrf})
    resp.set_cookie(COOKIE_NAME, token, max_age=SESSION_TTL, httponly=True,
                    secure=COOKIE_SECURE, samesite="strict", path="/")
    return resp

@app.post(SEC + "/logout")
async def logout(request: Request):
    """Revoke this session server-side until it would have expired, and clear the cookie.
    Not public: the gate requires a valid session AND the CSRF header, so other sites can't log users out."""
    sid = request.scope["state"]["sid"]
    token = cookie_value(request.headers.get("cookie", ""), COOKIE_NAME) or ""
    try:
        ttl = max(1, int(token.split(".", 1)[0]) - int(time.time()) + 1)
    except ValueError:
        ttl = SESSION_TTL
    try:
        await store.set("rev:" + sid, min(ttl, SESSION_TTL + 1))
    except StoreDown:       # can't guarantee the revocation: say so instead of pretending
        return JSONResponse({"detail": "Service unavailable."}, status_code=503)
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(COOKIE_NAME, path="/", secure=COOKIE_SECURE, httponly=True, samesite="strict")
    return resp

@app.get(SEC + "/csrf")
async def csrf_refresh(request: Request):
    """Returning visitors (valid cookie) get their CSRF token back WITHOUT redoing proof-of-work.
    Public on purpose: no cookie is a normal first visit, not an offence. Same-origin read only
    (no CORS headers are ever sent, and forced requests never get a token)."""
    # The gate sets sid only for a valid, NOT revoked, NOT forced session: a logged-out cookie gets nothing.
    if not request.scope["state"].get("sid"):
        return {"csrf": None}
    token = cookie_value(request.headers.get("cookie", ""), COOKIE_NAME) or ""
    return {"csrf": token.split(".", 2)[1] if token.count(".") >= 2 else None}

@app.post("/api/search")
async def search(request: Request):
    ip = client_ip(request.scope)
    try:
        data = await read_json(request)
        q, trap = data.get("q", ""), data.get("hp_confirm")
        if not isinstance(q, str) or (trap is not None and not isinstance(trap, str)):
            raise BadJSON("bad types")
        q = q[:200]
    except Exception:
        return JSONResponse({"detail": "Bad request."}, status_code=400)
    if trap:  # hidden honey field: humans never fill it
        sid = request.scope["state"].get("sid")
        await safe_strike(ip, STRIKE_LIMIT, "honey-field", "/api/search", "s:" + sid if sid else None)
        return JSONResponse({"detail": "Bad request."}, status_code=400)
    # Real protection lives here: validate, then use parameterized queries only.
    return {"echo": q}

BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")    # "Trojan Source" text-direction spoofing
TEXT_CTRL = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]")   # C0 + C1 controls, Unicode line separators

def clean_text(v):
    """Strict validation: must be a str, 1..200 chars, no control or bidi-override characters."""
    if not isinstance(v, str):
        return None
    v = v.strip()
    return v if 1 <= len(v) <= 200 and not TEXT_CTRL.search(v) and not BIDI.search(v) else None

@app.post("/api/notes")
async def add_note(request: Request):
    try:
        data = await read_json(request)
        text = clean_text(data.get("text"))
    except Exception:
        text = None
    if text is None:
        return JSONResponse({"detail": "Bad request."}, status_code=400)
    try:   # per-IP hourly cap: minting many sessions from one address can't multiply the quota
        if await store.incr("nq:%s:%d" % (client_ip(request.scope), int(time.time() // 3600)), 7200) > NOTES_PER_IP_HOUR:
            return JSONResponse({"detail": "Quota reached."}, status_code=429)
    except StoreDown:
        if not FAIL_OPEN:
            return JSONResponse({"detail": "Service unavailable."}, status_code=503)
    result = await notes.add(request.scope["state"]["sid"], text)   # owner comes from the verified session
    if result != "ok":
        return JSONResponse({"detail": "Quota reached."}, status_code=429)
    return {"ok": True}

@app.get("/api/notes")
async def list_notes(request: Request):
    return {"notes": await notes.recent(request.scope["state"]["sid"])}

PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Secure Portal</title>
<style nonce="__N__">body{font-family:system-ui,sans-serif;max-width:32rem;margin:2rem auto;padding:0 1rem}
.hp{position:absolute;left:-9999px}</style></head><body>
<h1>Secure Portal</h1><p id="st">Verifying browser…</p>
<div id="ap" hidden><input id="q" placeholder="Search" maxlength="200">
<input id="hp" class="hp" name="hp_confirm" tabindex="-1" autocomplete="off" aria-hidden="true">
<button id="go">Search</button> <button id="lo">Log out</button><pre id="out"></pre></div>
<script nonce="__N__">
const $=i=>document.getElementById(i);
const lz=b=>{let n=0;for(const x of new Uint8Array(b)){if(x===0){n+=8;continue}return n+Math.clz32(x)-24}return n};
async function solve(c,d){const e=new TextEncoder();
for(let n=0;;n++){if(lz(await crypto.subtle.digest("SHA-256",e.encode(c+":"+n)))>=d)return String(n);}}
let csrf="";
async function start(){
const t=await fetch("/security/csrf");
if(t.ok){const j=await t.json();if(j.csrf){csrf=j.csrf;return;}}   // returning visitor: no proof-of-work
for(let i=0;i<3;i++){                       // retry if the server asks for a harder challenge
const c=await (await fetch("/security/challenge")).json();
const r=await fetch("/security/verify",{method:"POST",headers:{"Content-Type":"application/json"},
body:JSON.stringify({challenge:c.challenge,nonce:await solve(c.challenge,c.difficulty),env:{wd:navigator.webdriver===true,hl:/Headless/.test(navigator.userAgent)}})});
const j=await r.json();if(r.ok){csrf=j.csrf;return;}if(!j.retry)throw 0;}
throw 0;}
start().then(()=>{$("st").textContent="Verified.";$("ap").hidden=false;}).catch(()=>{$("st").textContent="Verification failed.";});
$("lo").onclick=async()=>{await fetch("/security/logout",{method:"POST",
headers:{"Content-Type":"application/json","X-CSRF-Token":csrf},body:"{}"});location.reload();};
$("go").onclick=async()=>{const r=await fetch("/api/search",{method:"POST",
headers:{"Content-Type":"application/json","X-CSRF-Token":csrf},
body:JSON.stringify({q:$("q").value,hp_confirm:$("hp").value})});
$("out").textContent=r.ok?(await r.json()).echo:"Error "+r.status;};
</script></body></html>"""

PAGE = PAGE.replace('"/security/', '"%s/' % SEC)

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return HTMLResponse(PAGE.replace("__N__", request.scope["state"]["nonce"]))
