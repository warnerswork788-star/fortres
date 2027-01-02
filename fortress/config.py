"""Fortress: config. Part of the fortress package; see fortress_app.py for the documentation."""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
import stat
import sys
import threading
import time
import json
from urllib.parse import urlsplit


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


_ll = os.getenv("LOG_LEVEL", "INFO").strip()
# Accept any case ("warning"), a number ("20") or a name; fall back to INFO on anything unknown, so a casual
# LOG_LEVEL never crashes the process at startup (logging._checkLevel is case-sensitive and raises).
_lvl = int(_ll) if _ll.isdigit() else logging.getLevelName(_ll.upper())
logging.basicConfig(level=_lvl if isinstance(_lvl, int) else logging.INFO)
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

from . import secrets_source   # noqa: E402  secrets may come from env (default), a file, or Vault
_secret = secrets_source.resolve("SERVER_SECRET")
if len(_secret) < 32:
    sys.exit("SERVER_SECRET must be set (32+ chars). Refusing to start.")
SECRET = _secret.encode("utf-8", "surrogatepass")
# Length isn't strength: a long but low-entropy secret (repeated characters, an obvious placeholder) is guessable,
# and SERVER_SECRET keys every session cookie and ban signature -- guess it and an attacker forges them. Warn (not
# refuse: the operator set it deliberately, as with ALLOWED_HOSTS='*') so a weak secret can't pass unnoticed.
_WEAK_SECRETS = {"changeme", "secret", "password", "please-change-me", "your-secret-here", "test", "0" * 32}

def _looks_weak(s):
    return len(set(s)) < 8 or s.strip().lower() in _WEAK_SECRETS

if _looks_weak(_secret):
    log.warning("SERVER_SECRET looks weak (few distinct characters or a known placeholder). It keys every session "
                "and ban signature; a guessable value lets an attacker forge them. Use 32+ random characters, e.g. "
                "`python -c \"import secrets; print(secrets.token_urlsafe(48))\"`.")

# Key rotation: SERVER_SECRET is always the PRIMARY -- everything is signed with it. SERVER_SECRET_OLD may list
# one or more RETIRED secrets (comma-separated) that are no longer used to sign but are still accepted when
# verifying session cookies and proof-of-work challenges. This lets a leaked or ageing secret be rotated out
# with no downtime: set the new value in SERVER_SECRET, move the previous one into SERVER_SECRET_OLD, and
# already-issued cookies keep working until they expire (SESSION_TTL); drop the old value once they have. A
# retired key that is weak or short is still forgeable, so each is held to the same bar as the primary.
_old_secrets = [x.strip() for x in secrets_source.resolve("SERVER_SECRET_OLD").split(",") if x.strip()]
for _o in _old_secrets:
    if len(_o) < 32:
        sys.exit("Each SERVER_SECRET_OLD entry must be 32+ chars (a retired key can still forge cookies). "
                 "Refusing to start.")
    if _looks_weak(_o):
        log.warning("A SERVER_SECRET_OLD entry looks weak. Retired keys still verify cookies and challenges; a "
                    "guessable one lets an attacker forge them. Drop it as soon as its cookies have expired.")
# Verification keyring: primary first, then retired keys, de-duplicated, order preserved. Signing always uses
# SECRET (SECRETS[0]); verification tries each until one matches (constant-time per compare).
SECRETS = []
for _s in [_secret] + _old_secrets:
    _b_s = _s.encode("utf-8", "surrogatepass")
    if _b_s not in SECRETS:
        SECRETS.append(_b_s)

# Multi-tenancy (Gate 1) -- OFF by default. When MULTI_TENANT is unset, nothing below changes: there is one
# implicit tenant (the process globals) and every stored key and signature is exactly as it was. When on, each
# request is resolved to a tenant by its validated Host (see fortress/tenancy.py) and isolated from every other
# tenant in BOTH the store (key namespace t:<id>:...) and the crypto (that tenant's own signing keyring), so one
# tenant's bans, limits, sessions and challenges can never touch -- or be forged for -- another's.
MULTI_TENANT = _flag("MULTI_TENANT", False)
TENANTS_FILE = os.getenv("TENANTS_FILE", "").strip()
if MULTI_TENANT and not TENANTS_FILE:
    sys.exit("MULTI_TENANT=1 requires TENANTS_FILE (a JSON list of tenants).")
# Signed, epoch-fenced config bundles. When CONFIG_SIGNING_KEY is set, TENANTS_FILE must be a signed bundle
# {"epoch": N, "tenants": [...], "sig": "..."}: Fortress verifies the HMAC and refuses any bundle whose epoch is
# older than the last one applied (monotonic fence) -- so a stale or compromised control-plane node can't roll
# policy back to a pre-revocation state. OFF by default (a plain tenants array still works). Secret, so sourced
# like the others.
CONFIG_SIGNING_KEY = secrets_source.resolve("CONFIG_SIGNING_KEY")
if CONFIG_SIGNING_KEY and len(CONFIG_SIGNING_KEY) < 32:
    sys.exit("CONFIG_SIGNING_KEY must be at least 32 characters.")

# Optional PKCS#11 / HSM-backed signer (fortress/hsm.py). When PKCS11_MODULE points at a PKCS#11 provider .so
# (SoftHSM for testing, a real HSM/Cloud-KMS PKCS#11 bridge in production), Fortress can sign artifacts with an
# HMAC-SHA256 key that never leaves the token. Off by default; the per-request keyed MAC does NOT use it (far too
# slow) -- it is for low-frequency, high-value signing (release/config/audit artifacts). See docs/HSM.md.
PKCS11_MODULE = os.environ.get("PKCS11_MODULE", "")
PKCS11_TOKEN_LABEL = os.environ.get("PKCS11_TOKEN_LABEL", "")
PKCS11_KEY_LABEL = os.environ.get("PKCS11_KEY_LABEL", "fortress-sign")
PKCS11_PIN = secrets_source.resolve("PKCS11_PIN")

# Optional Vault Transit signer (fortress/vault_transit.py). A KMS-style alternative to the HSM signer: the MAC
# is computed by HashiCorp Vault's transit engine, so the signing key never leaves Vault. Off by default; uses
# httpx (already a core dep), not on the per-request hot path. VAULT_TOKEN is a secret, sourced like the others.
VAULT_ADDR = os.environ.get("VAULT_ADDR", "")
VAULT_TOKEN = secrets_source.resolve("VAULT_TOKEN")
VAULT_TRANSIT_MOUNT = os.environ.get("VAULT_TRANSIT_MOUNT", "transit")
VAULT_TRANSIT_KEY = os.environ.get("VAULT_TRANSIT_KEY", "fortress-sign")
try:
    VAULT_TIMEOUT = float(os.environ.get("VAULT_TIMEOUT", "5"))
except ValueError:
    VAULT_TIMEOUT = 5.0

# Gateway mode: set UPSTREAM_URL and Fortress guards ANY web app (any language) by forwarding only requests
# that pass the gate. Your app must be reachable ONLY through Fortress (private network / firewall).
UPSTREAM_URL = os.getenv("UPSTREAM_URL", "").strip()
GATEWAY = bool(UPSTREAM_URL)
if GATEWAY:
    try:
        _u = urlsplit(UPSTREAM_URL)
        _ = _u.port                              # raises ValueError on a bad port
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
if FORWARD_AUTH not in ("", "nginx", "traefik", "caddy", "envoy"):
    sys.exit("FORWARD_AUTH must be nginx, traefik, caddy or envoy (Kubernetes ingress-nginx: nginx; Istio: envoy).")
if FORWARD_AUTH and GATEWAY:
    sys.exit("Use either UPSTREAM_URL (Fortress forwards traffic) or FORWARD_AUTH (your proxy asks Fortress), not both.")
EDGE = GATEWAY or bool(FORWARD_AUTH)          # Fortress guards another app (gateway or forward-auth)
if MULTI_TENANT and FORWARD_AUTH:
    # Forward-auth decisions are made before any tenant is bound, so sessions signed with a tenant's key never
    # verify there: v31 started, then refused every tenant's visitors. Refuse the combination instead.
    sys.exit("MULTI_TENANT=1 needs gateway mode (UPSTREAM_URL plus a per-tenant upstream_url); it is not supported "
             "with FORWARD_AUTH.")
SESSION_RATE_MAX = _int("SESSION_RATE_MAX", 1200 if EDGE else 120, 1)   # per session per minute, all IPs
BAN_TTL = _int("BAN_TTL", 3600, 1)
STRIKE_LIMIT = _int("STRIKE_LIMIT", 10, 1)
STRIKE_TTL = _int("STRIKE_TTL", 600, 1)
MAX_BODY = _int("MAX_BODY_BYTES", 65536, 1, 64 * 1024 * 1024)
POW_BITS = _int("POW_BITS", 4 * _int("POW_DIFFICULTY", 4, 1, 8), 1, 32)   # leading zero bits (16 = ~65k hashes)
SESSION_TTL = _int("SESSION_TTL", 28800 if EDGE else 1800, 60)
COOKIE_SECURE = _flag("COOKIE_SECURE", True)
FAIL_OPEN = _flag("FAIL_OPEN", False)

# FIPS mode: run Fortress using only FIPS-approved algorithms. Deploy on a Python/OpenSSL 3 build with the FIPS
# provider enabled (that is the validated module; see docs/FIPS.md) -- this flag makes FORTRESS itself avoid the
# one non-approved primitive it would otherwise use: the bare SHA-1 in the HIBP breached-password range API is
# turned off (the offline common-password list still applies). Session/CSRF/audit HMAC-SHA256, TOTP HMAC-SHA1
# (an approved MAC per SP 800-107) and the asymmetric-only OIDC alg pin are all FIPS-approved already.
FIPS_MODE = _flag("FIPS_MODE", False)
if FAIL_OPEN and EDGE:
    log.warning("FAIL_OPEN=true: if the security store (Redis/SQLite) becomes unavailable, requests are ALLOWED "
                "THROUGH UNCHECKED instead of refused. This trades the gate for availability -- a store outage "
                "becomes an open door. The default (fail-closed, 503 on outage) is safer; only keep FAIL_OPEN if "
                "you have weighed that.")
# Shadow / audit-only mode (canary rollout). When on, Fortress still EVALUATES every verdict but does NOT enforce
# access decisions: a request it would challenge / step up / deny / rate-limit is instead logged as "would-block"
# (type=shadow) and counted (fortress_shadow_allowed_total), then allowed through. Let a security team put the
# gate inline and measure "what would this break?" before flipping to enforce. Protocol-integrity verdicts
# (malformed/smuggling 400, store-down/unavailable 503) are ALWAYS enforced, even in shadow.
SHADOW_MODE = _flag("SHADOW_MODE", False)

# JA4 (TLS) <-> User-Agent consistency: a headless client (Python/Go/curl) wearing a browser User-Agent has a
# non-browser TLS fingerprint. If the terminator passes the client's JA4 in a header (JA4_HEADER, e.g. x-ja4),
# and JA4_UA_CHECK is on, a UA/JA4 mismatch RAISES challenge friction (appeal-level PoW) -- never a hard block,
# so a false positive only costs a harder puzzle. OFF unless both are set. See fortress/fingerprint.py.
JA4_HEADER = os.getenv("JA4_HEADER", "").strip().lower()
JA4_UA_CHECK = _flag("JA4_UA_CHECK", False) and bool(JA4_HEADER)
# JA4 attestation: a JA4 header is only as trustworthy as whoever can set it. When JA4_ATTEST_KEY is set, the
# terminator must sign the fingerprint -- JA4_HEADER value is "<ja4>|<hex HMAC-SHA256(key, ja4)>" -- and Fortress
# IGNORES any JA4 whose signature is missing or wrong. So a client that can inject the header (shared infra,
# header smuggling) can't forge a browser-like JA4 to dodge the JA4<->UA check. Secret, sourced like the others.
JA4_ATTEST_KEY = secrets_source.resolve("JA4_ATTEST_KEY")

# Risk-scored continuous friction budget (fortress/risk.py). When on, Fortress composes client-integrity, the
# JA4<->UA mismatch, hosting/blocked ASN, threat-feed hits, session presence and ROUTE SENSITIVITY into one score
# -> friction tier (high=appeal-level PoW). Reads stay cheap; auth/write/export escalate. OFF by default: when
# off, the individual JA4/client-integrity triggers behave exactly as before.
RISK_SCORING = _flag("RISK_SCORING", False)
RISK_HIGH = _int("RISK_HIGH", 70, 1, 1000)        # score at/above which friction is raised to appeal level
RISK_ELEVATED = _int("RISK_ELEVATED", 40, 1, 1000)   # score at/above which the tier is 'elevated'
RISK_EXPORT_PATHS = tuple(x.strip().lower() for x in os.getenv("RISK_EXPORT_PATHS", "").split(",") if x.strip())

# AI training / RAG scrapers as their own policy class (fortress/crawlers.py::ai_scraper_claim). These bots
# self-identify by User-Agent; govern them on their own terms instead of a generic bot block. off (default, no
# change) | allow (classify + count only; still gated) | limit (AI_SCRAPER_RATE requests/min per IP, else 429) |
# tarpit (delay AI_SCRAPER_TARPIT seconds) | block (403). AI_SCRAPER_UAS extends the built-in token list.
AI_SCRAPER_POLICY = os.getenv("AI_SCRAPER_POLICY", "off").strip().lower()
if AI_SCRAPER_POLICY not in ("off", "allow", "limit", "tarpit", "block"):
    sys.exit("AI_SCRAPER_POLICY must be off|allow|limit|tarpit|block.")
AI_SCRAPER_UAS = tuple(x.strip() for x in os.getenv("AI_SCRAPER_UAS", "").split(",") if x.strip())
AI_SCRAPER_RATE = _int("AI_SCRAPER_RATE", 60, 1, 100000)     # requests/min/IP for the 'limit' policy
try:
    AI_SCRAPER_TARPIT = float(os.environ.get("AI_SCRAPER_TARPIT", "1.0"))
except ValueError:
    AI_SCRAPER_TARPIT = 1.0
AI_SCRAPER_TARPIT = max(0.0, min(AI_SCRAPER_TARPIT, 30.0))

# Agent governance (fortress/agents.py): recognise non-human clients as a first-class identity with a budget,
# not just a block. AGENTS is a JSON registry {id: {"ua": <substring>, "budget_day": N}}; AGENT_PASSPORT turns on
# signed bearer passports presented in AGENT_PASSPORT_HEADER; AGENT_BUDGET_DAY is the default per-agent daily cap
# (0 = unlimited). Off unless AGENTS or AGENT_PASSPORT is set. See docs/AGENTS.md.
try:
    AGENTS = json.loads(os.getenv("AGENTS", "") or "{}")
    if not isinstance(AGENTS, dict):
        raise ValueError("AGENTS must be a JSON object {id: {...}}")
except ValueError as e:
    sys.exit("AGENTS: %s" % e)
AGENT_PASSPORT = _flag("AGENT_PASSPORT", False)
AGENT_PASSPORT_HEADER = (os.getenv("AGENT_PASSPORT_HEADER", "x-fortress-agent").strip().lower()
                         or "x-fortress-agent")
AGENT_BUDGET_DAY = _int("AGENT_BUDGET_DAY", 0, 0)

# Access portal (ZTNA app launcher): APPS is a JSON array of applications the signed-in user may be entitled to
# reach -- [{"name","url","description"?,"require"?{groups/roles/emails/domains/authenticated}}]. The portal at
# SEC/apps shows each user only the apps their identity satisfies (same rule engine as per-route policy). Off
# (404) unless APPS is set. See docs/ACCESS_PORTAL.md.
try:
    APPS = json.loads(os.getenv("APPS", "") or "[]")
    if not isinstance(APPS, list) or not all(isinstance(a, dict) and a.get("name") and a.get("url") for a in APPS):
        raise ValueError('APPS must be a JSON array of {"name","url", optional "description"/"require"}')
except ValueError as e:
    sys.exit("APPS: %s" % e)

# CAE step-up: on these high-sensitivity routes an OIDC identity older than CAE_FRESH_SECONDS must re-verify at
# the IdP before the route is served, so a claims change bounds to the budget instead of the cookie TTL (async
# revocation is already per-request). OFF unless CAE_STEPUP_PATHS is set. See docs/CAE.md.
CAE_STEPUP_PATHS = tuple(x.strip().lower() for x in os.getenv("CAE_STEPUP_PATHS", "").split(",") if x.strip())
CAE_FRESH_SECONDS = _int("CAE_FRESH_SECONDS", 300, 1, 86400)

# Browser client-integrity signals (fortress/client_integrity.py). When on, Fortress serves a tiny collector at
# <SEC>/ci.js that posts passive automation/headless tells to <SEC>/ci; a likely-automation verdict RAISES
# challenge friction (a harder PoW) for that client's unauthenticated requests -- never a hard block. Heuristic,
# advisory: it only ever adds friction. Off by default.
CLIENT_INTEGRITY = _flag("CLIENT_INTEGRITY", False)
CLIENT_INTEGRITY_TTL = _int("CLIENT_INTEGRITY_TTL", 1800, 60, 86400)      # how long a bot verdict sticks (s)
CLIENT_INTEGRITY_BOT_SCORE = _int("CLIENT_INTEGRITY_BOT_SCORE", 50, 10, 500)  # score at/above which = "bot"
if SHADOW_MODE and EDGE:
    log.warning("SHADOW_MODE=true: AUDIT-ONLY. Access decisions (challenges, MFA/SSO step-ups, bans, policy, rate "
                "limits) are LOGGED as would-block but NOT enforced -- the gate is effectively open for those. "
                "Use only for a canary rollout; turn it off to actually protect the app.")
BIND_IP = _flag("BIND_IP", False)
# OpenTelemetry tracing. When OTEL_TRACES=1, Fortress emits a `fortress.gate` span per request carrying the
# policy DECISION (verdict, status, tenant, shadow, authenticated) and joining the caller's distributed trace
# (W3C traceparent) when present -- so engineers see in Datadog/Tempo/Honeycomb exactly why a request was blocked
# or slow at the gate. Export uses the standard OTEL_EXPORTER_OTLP_ENDPOINT. OFF by default; optional dependency.
OTEL = _flag("OTEL_TRACES", False)
OTEL_ENDPOINT = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
OTEL_SERVICE = os.getenv("OTEL_SERVICE_NAME", "fortress").strip() or "fortress"
if OTEL:
    try:
        import opentelemetry.sdk.trace as _otel_check          # noqa: F401 - presence check only
    except Exception:
        sys.exit("OTEL_TRACES=1 needs the optional OpenTelemetry packages. "
                 "Run: pip install -r requirements-otel.txt  (or unset OTEL_TRACES).")
TRUST_UNIX = _flag("TRUST_UNIX_SOCKET", False)
GLOBAL_RATE_MAX = _int("GLOBAL_RATE_MAX", 500, 1)     # unauthenticated requests/sec, all IPs combined
GLOBAL_MINT_SOFT = _int("GLOBAL_MINT_SOFT", 300, 1)   # sessions minted/min before PoW gets harder
ATTACK_SOFT = _int("ATTACK_SOFT", 200, 1)             # strikes/min (attack pressure) before PoW gets harder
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
# Store circuit breaker: after STORE_CB_FAILS consecutive store failures a worker short-circuits store calls for
# STORE_CB_COOLDOWN seconds (serving the FAIL_OPEN/closed decision locally) instead of making every request pay
# STORE_TIMEOUT against a dead backend and hammering it -- so a Redis blip degrades gracefully, per worker,
# without a thundering herd. A probe after the cooldown closes the breaker on first success. 0 disables.
STORE_CB_FAILS = _int("STORE_CB_FAILS", 5, 0, 1000)
try:
    STORE_CB_COOLDOWN = float(os.environ.get("STORE_CB_COOLDOWN", "3"))
except ValueError:
    STORE_CB_COOLDOWN = 3.0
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
READY = SEC + "/readyz" if EDGE else "/readyz"    # readiness (store reachable), vs HEALTH = liveness (process up)
ADMIN_PATH = SEC + "/admin/"             # admin API: ADMIN_TOKEN + ADMIN_NETWORKS
SCIM_PATH = (os.getenv("SCIM_PATH", SEC + "/scim/v2").strip() or SEC + "/scim/v2").rstrip("/")  # SCIM 2.0 receiver
METRICS_PATH = SEC + "/metrics"           # served only with METRICS_TOKEN, to a scraper presenting it
AUTHZ_PATH = SEC + "/authz"               # standalone authorization API (PDP): served only with AUTHZ_TOKEN
AUTHZ_TOKEN = os.getenv("AUTHZ_TOKEN", "").strip()    # enables the PDP endpoint (needs a POLICY_FILE loaded too)
# Usage-metering ingestion API (multi-tenant): a trusted backend POSTs its own business metrics (tokens, jobs,
# GB, ...) to METER_PATH with METER_TOKEN; RATE_CARD {metric: price_per_unit} drives the costed billing export.
METER_PATH = SEC + "/meter"
METER_TOKEN = os.getenv("METER_TOKEN", "").strip()
try:
    RATE_CARD = json.loads(os.getenv("RATE_CARD", "") or "{}")
    if not isinstance(RATE_CARD, dict):
        raise ValueError("RATE_CARD must be a JSON object {metric: price_per_unit}")
except ValueError as e:
    sys.exit("RATE_CARD: %s" % e)
# Decision webhooks (programmable data-plane hook): push signed, redacted gate-decision events to WEBHOOK_URL so
# external automation can react. WEBHOOK_EVENTS optionally restricts which event types are sent (default: all);
# WEBHOOK_SIGNING_KEY signs each delivery (else SERVER_SECRET). Off unless WEBHOOK_URL is set. See docs/WEBHOOKS.md.
WEBHOOK_URL = os.getenv("WEBHOOK_URL", "").strip()
WEBHOOK_EVENTS = frozenset(x.strip() for x in os.getenv("WEBHOOK_EVENTS", "").split(",") if x.strip())
WEBHOOK_SIGNING_KEY = os.getenv("WEBHOOK_SIGNING_KEY", "").strip()

# LLM / AI gateway (fortress/ai_gateway.py): route model-provider calls through the gate so AI traffic is
# governed like everything else -- model allowlist, prompt-injection screening, metering, egress screening.
# Off unless AI_GATEWAY_TOKEN and AI_UPSTREAM are set. AI_UPSTREAM_KEY is the provider key (sent to the provider,
# never returned to the caller). See docs/AI_GATEWAY.md.
AI_GATEWAY_PATH = SEC + "/ai"
AI_GATEWAY_TOKEN = os.getenv("AI_GATEWAY_TOKEN", "").strip()
AI_UPSTREAM = os.getenv("AI_UPSTREAM", "").strip()
AI_UPSTREAM_KEY = os.getenv("AI_UPSTREAM_KEY", "").strip()
AI_ALLOWED_MODELS = frozenset(x.strip() for x in os.getenv("AI_ALLOWED_MODELS", "").split(",") if x.strip())
AI_PROMPT_GUARD = os.getenv("AI_PROMPT_GUARD", "flag").strip().lower()
if AI_PROMPT_GUARD not in ("off", "flag", "block"):
    sys.exit("AI_PROMPT_GUARD must be off|flag|block.")
_OWN = {SEC + "/challenge", SEC + "/verify", SEC + "/csrf"} | ({SEC + "/page"} if EDGE else set())
PUBLIC = _OWN | {HEALTH, READY} | (set() if EDGE else {"/", "/robots.txt"})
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
GATEWAY_SECRET = secrets_source.resolve("GATEWAY_SECRET")
# Your app on a unix socket can't be reached from any network at all: nobody can go around the gate.
UPSTREAM_SOCKET = os.getenv("UPSTREAM_UNIX_SOCKET", "").strip()
if UPSTREAM_SOCKET and not hasattr(socket, "AF_UNIX"):
    # Unix-domain sockets don't exist on this platform (e.g. Windows). Fail clearly at startup instead of an
    # AttributeError on the first proxied request. Everything else runs cross-platform; use a TCP UPSTREAM_URL.
    sys.exit("UPSTREAM_UNIX_SOCKET needs Unix-domain sockets, which this platform lacks. Use a TCP UPSTREAM_URL.")
if UPSTREAM_SOCKET and not GATEWAY:
    sys.exit("UPSTREAM_UNIX_SOCKET needs UPSTREAM_URL too (its host is sent as the Host header, e.g. http://app).")

# mTLS to the backend (gateway mode, https upstream). The X-Fortress-Auth header proves a request came through
# Fortress only to an app that is already reachable; mutual TLS proves it at the transport, so an app on a shared
# network cannot be reached by anyone who does not hold a client certificate Fortress trusts. UPSTREAM_CLIENT_CERT
# (+ _KEY) is the certificate Fortress presents; UPSTREAM_CA verifies the backend against a private CA. Turning
# verification off is for development only and is refused in production.
_UPSTREAM_TLS = GATEWAY and urlsplit(UPSTREAM_URL).scheme == "https"
UPSTREAM_CA = os.getenv("UPSTREAM_CA", "").strip()
UPSTREAM_CLIENT_CERT = os.getenv("UPSTREAM_CLIENT_CERT", "").strip()
UPSTREAM_CLIENT_KEY = os.getenv("UPSTREAM_CLIENT_KEY", "").strip()
UPSTREAM_TLS_VERIFY = _flag("UPSTREAM_TLS_VERIFY", True)
for _label, _path in (("UPSTREAM_CA", UPSTREAM_CA), ("UPSTREAM_CLIENT_CERT", UPSTREAM_CLIENT_CERT),
                      ("UPSTREAM_CLIENT_KEY", UPSTREAM_CLIENT_KEY)):
    if _path and not os.path.isfile(_path):
        sys.exit("%s is set to %r, which is not a readable file." % (_label, _path))
if (UPSTREAM_CA or UPSTREAM_CLIENT_CERT or not UPSTREAM_TLS_VERIFY) and not _UPSTREAM_TLS:
    sys.exit("UPSTREAM_CA / UPSTREAM_CLIENT_CERT / UPSTREAM_TLS_VERIFY apply only to an https UPSTREAM_URL.")
if UPSTREAM_CLIENT_KEY and not UPSTREAM_CLIENT_CERT:
    sys.exit("UPSTREAM_CLIENT_KEY needs UPSTREAM_CLIENT_CERT (the certificate that goes with the key).")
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

# Per-stream abuse controls for long-lived SSE / gRPC responses (see fortress/stream.py). Mirrors the WS guards.
STREAM_IDLE_TIMEOUT = _int("STREAM_IDLE_TIMEOUT", 300, 0)     # seconds with no bytes from the backend (0 = off)
STREAM_MAX_DURATION = _int("STREAM_MAX_DURATION", 0, 0)       # hard wall-clock ceiling per stream (0 = unlimited)
STREAM_MAX_BYTES = _int("STREAM_MAX_BYTES", 0, 0)            # most bytes relayed in one stream (0 = unlimited)
STREAM_CONCURRENCY_MAX = _int("STREAM_CONCURRENCY_MAX", 0, 0)  # concurrent SSE/gRPC streams per identity (0 = off)
STREAM_TENANT_MAX = _int("STREAM_TENANT_MAX", 0, 0)      # concurrent SSE/gRPC streams per TENANT on this worker (0 = off)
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
        log.warning("GATEWAY_SECRET is not set: your app cannot tell a request that came through Fortress from one "
                    "sent straight to it, so anyone who can reach the app's address bypasses the gate entirely. Set "
                    "GATEWAY_SECRET (32+ random chars) and have your app reject requests without a matching "
                    "X-Fortress-Auth header.")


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
# Headers the gate decides on may appear once: with two copies the gate would judge one while your app reads the
# other (found by fuzzing: a second User-Agent rode along with a valid session). Browsers never repeat these.
NO_DUPLICATES = {"host", "content-length", "content-type", "x-csrf-token", "transfer-encoding", "user-agent", "origin",
                 "referer", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user", "upgrade",
                 "sec-websocket-key", "sec-websocket-version", "x-forwarded-host"}
CTRL = re.compile(r"[\x00-\x1f\x7f]")
CTRL_ALL = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")   # incl. bidi tricks
CL_RE = re.compile(r"[0-9]{1,12}")          # ASCII digits only (str.isdigit() accepts '²' etc.)

# Login protection (gateway mode): Fortress reads the account name from sign-in requests to LOGIN_PATHS and your
# app's answer, then limits failed sign-ins per account (password guessing spread over many addresses) and per
# visitor (one visitor trying many accounts: credential stuffing). Places that already signed in to an account
# (same session or address) keep access while it is locked, so an attacker can't lock its owner out.
LOGIN_PATHS = tuple(x.strip() for x in os.getenv("LOGIN_PATHS", "").split(",") if x.strip())
for _p in LOGIN_PATHS:
    if not _OPEN_RE.fullmatch(_p):
        sys.exit("LOGIN_PATHS entries must be plain paths like /login (got %r)." % _p)
if LOGIN_PATHS and not GATEWAY:
    sys.exit("LOGIN_PATHS needs gateway mode (UPSTREAM_URL): Fortress must see the sign-in request and your app's "
             "answer.")
LOGIN_FIELDS = tuple(x.strip() for x in os.getenv("LOGIN_FIELDS", "username,email,login,user").split(",")
                     if x.strip())
try:
    LOGIN_FAIL_STATUS = frozenset(int(x) for x in os.getenv("LOGIN_FAIL_STATUS", "400,401,403,422").split(",")
                                  if x.strip())
except ValueError:
    sys.exit("LOGIN_FAIL_STATUS must be HTTP status codes, e.g. 401,403 (add 200 if your app answers a wrong "
             "password with 200).")
if not LOGIN_FAIL_STATUS or any(not 100 <= s <= 599 for s in LOGIN_FAIL_STATUS):
    sys.exit("LOGIN_FAIL_STATUS must be HTTP status codes between 100 and 599.")
LOGIN_WINDOW = _int("LOGIN_WINDOW", 900, 60, 86400)          # seconds the failure counts below cover
LOGIN_ACCOUNT_MAX = _int("LOGIN_ACCOUNT_MAX", 10, 1)         # failures per account before it is locked for new places
LOGIN_VISITOR_MAX = _int("LOGIN_VISITOR_MAX", 20, 1)         # failures per visitor (any accounts) before a ban
LOGIN_MAX_BODY = 65536                                       # sign-in forms are small; larger ones are refused

# Breached-password screening (gateway mode). On a request that SETS a password (sign-up, change-password) to a
# REGISTER_PATHS path, Fortress reads the password field and refuses to forward the request if the password is
# known-breached or trivially weak -- NIST SP 800-63B's "screen new passwords against known-compromised lists".
# Login is never screened (refusing a breached-but-real password there would lock the legitimate owner out).
# k-anonymity: only the first 5 hex chars of the password's SHA-1 ever leave the box (the HIBP range API);
# the password itself never does. A built-in common-password list catches the worst offenders with no network.
BREACH_CHECK = _flag("BREACH_CHECK", False)
REGISTER_PATHS = tuple(x.strip() for x in os.getenv("REGISTER_PATHS", "").split(",") if x.strip())
for _p in REGISTER_PATHS:
    if not _OPEN_RE.fullmatch(_p):
        sys.exit("REGISTER_PATHS entries must be plain paths like /signup (got %r)." % _p)
if REGISTER_PATHS and not BREACH_CHECK:
    sys.exit("REGISTER_PATHS is set but BREACH_CHECK is off. Set BREACH_CHECK=true to screen passwords on those "
             "paths, or unset REGISTER_PATHS.")
if BREACH_CHECK and not REGISTER_PATHS:
    sys.exit("BREACH_CHECK=true needs REGISTER_PATHS (the sign-up / change-password paths to screen).")
if BREACH_CHECK and not GATEWAY:
    sys.exit("BREACH_CHECK needs gateway mode (UPSTREAM_URL): Fortress must see the password-setting request.")
PASSWORD_FIELDS = tuple(x.strip() for x in os.getenv(
    "PASSWORD_FIELDS", "password,passwd,pass,new_password,newPassword,password1").split(",") if x.strip())
BREACH_API = os.getenv("BREACH_API", "https://api.pwnedpasswords.com/range/").strip()
if BREACH_CHECK and not (BREACH_API.startswith("https://") or BREACH_API.startswith("http://")):
    sys.exit("BREACH_API must be an http(s) URL ending in the range path, e.g. https://api.pwnedpasswords.com/range/")
BREACH_MIN_COUNT = _int("BREACH_MIN_COUNT", 1, 1)            # reject a password seen in >= this many breaches
BREACH_MIN_LENGTH = _int("BREACH_MIN_LENGTH", 8, 1, 1024)   # NIST floor: refuse shorter new passwords
BREACH_FAIL_OPEN = _flag("BREACH_FAIL_OPEN", True)          # HIBP unreachable -> allow (availability) vs refuse
BREACH_TIMEOUT = _int("BREACH_TIMEOUT", 3, 1, 30)           # seconds to wait for the HIBP range API

# Second factor at the gate (TOTP, RFC 6238). TOTP_SECRETS is a comma-separated list of base32 secrets (one per
# authorised person, provisioned as an authenticator `otpauth://` URI). When set, a request to a TOTP_PATHS path
# needs a valid 6-digit code on top of a valid browser session; Fortress then issues a short-lived, session-bound
# MFA cookie so the code is entered once per step-up. Fortress keeps no user database -- the operator holds the
# secrets. Enforced in gateway/forward-auth mode (Fortress must sit in the request path).
TOTP_SECRETS = tuple(x.strip() for x in os.getenv("TOTP_SECRETS", "").split(",") if x.strip())
TOTP_PATHS = tuple(x.strip() for x in os.getenv("TOTP_PATHS", "").split(",") if x.strip())
for _p in TOTP_PATHS:
    if not _OPEN_RE.fullmatch(_p):
        sys.exit("TOTP_PATHS entries must be plain paths like /admin (got %r)." % _p)
TOTP_DIGITS = _int("TOTP_DIGITS", 6, 6, 8)
TOTP_STEP = _int("TOTP_STEP", 30, 10, 120)                  # seconds per code
TOTP_TTL = _int("TOTP_TTL", 43200, 60)                      # how long an MFA step-up lasts (default 12h)
TOTP_TRY_MAX = _int("TOTP_TRY_MAX", 10, 1)                  # code attempts per session before a short lockout
if TOTP_SECRETS:
    for _s in TOTP_SECRETS:
        try:
            __import__("base64").b32decode(_s.upper() + "=" * (-len(_s) % 8))
        except Exception:
            sys.exit("Each TOTP_SECRETS entry must be base32 (an authenticator secret). Refusing to start.")

    if not EDGE:
        sys.exit("TOTP_SECRETS needs gateway or forward-auth mode: Fortress must be in the request path to "
                 "enforce the second factor.")
    if not TOTP_PATHS:
        sys.exit("TOTP_SECRETS is set but TOTP_PATHS is empty: name the paths that require the second factor, "
                 "e.g. TOTP_PATHS=/admin,/settings (use '/' to protect everything behind the gate).")
elif TOTP_PATHS:
    sys.exit("TOTP_PATHS is set but TOTP_SECRETS is empty: add the authenticator secret(s) to enable the "
             "second factor, or unset TOTP_PATHS.")

# Second factor at the gate (WebAuthn / passkeys) -- phishing-resistant, stronger than TOTP. OFF unless
# WEBAUTHN_RP_ID is set. Like TOTP, operator-provisioned with NO user database: WEBAUTHN_CREDENTIALS is a
# comma-separated allowlist of registered authenticators, each "<credential_id_b64url>:<cose_public_key_b64url>"
# (mint entries at SEC/webauthn/register -- they are inert until you add them here). A request to a WEBAUTHN_PATHS
# path then needs a valid session PLUS a WebAuthn assertion from an allowlisted credential, after which the same
# session-bound MFA cookie is issued (so WebAuthn and TOTP are interchangeable strong factors). WebAuthn needs the
# optional 'webauthn' package (requirements-webauthn.txt); the core install stays lean without it.
WEBAUTHN_RP_ID = os.getenv("WEBAUTHN_RP_ID", "").strip()
WEBAUTHN = bool(WEBAUTHN_RP_ID)
WEBAUTHN_RP_NAME = os.getenv("WEBAUTHN_RP_NAME", "Fortress").strip() or "Fortress"
WEBAUTHN_ORIGIN = os.getenv("WEBAUTHN_ORIGIN", "").strip()
WEBAUTHN_CREDENTIALS = tuple(x.strip() for x in os.getenv("WEBAUTHN_CREDENTIALS", "").split(",") if x.strip())
WEBAUTHN_PATHS = tuple(x.strip() for x in os.getenv("WEBAUTHN_PATHS", "").split(",") if x.strip())
WEBAUTHN_TTL = _int("WEBAUTHN_TTL", TOTP_TTL, 60)           # how long a WebAuthn step-up lasts
WEBAUTHN_TRY_MAX = _int("WEBAUTHN_TRY_MAX", 10, 1)          # assertion attempts per session before a lockout
if WEBAUTHN:
    if not (WEBAUTHN_ORIGIN.startswith("https://")
            or WEBAUTHN_ORIGIN.startswith("http://localhost")
            or WEBAUTHN_ORIGIN.startswith("http://127.0.0.1")):
        sys.exit("WEBAUTHN_RP_ID needs WEBAUTHN_ORIGIN -- the exact browser origin, e.g. https://app.example.com "
                 "(http:// is allowed only for localhost).")
    if not EDGE:
        sys.exit("WEBAUTHN_RP_ID needs gateway or forward-auth mode: Fortress must be in the request path to "
                 "enforce the second factor.")
    for _p in WEBAUTHN_PATHS:
        if not _p.startswith("/") or any(c in _p for c in " \t?#"):
            sys.exit("WEBAUTHN_PATHS entries must be plain paths like /admin (got %r)." % _p)
    for _c in WEBAUTHN_CREDENTIALS:
        if _c.count(":") != 1 or not all(_c.split(":")):
            sys.exit("Each WEBAUTHN_CREDENTIALS entry must be '<credential_id_b64url>:<public_key_b64url>'.")
    try:
        import webauthn as _webauthn_check          # noqa: F401 - presence check only
    except Exception:
        sys.exit("WEBAUTHN_RP_ID is set but the optional 'webauthn' package is not installed. "
                 "Run: pip install -r requirements-webauthn.txt  (or unset WEBAUTHN_RP_ID).")
MFA_COOKIE_NAME = "__Host-zt_mfa" if COOKIE_SECURE else "zt_mfa"

# DPoP (RFC 9449) sender-constrained sessions: bind a session to a client-held key so a stolen cookie is useless.
# OFF unless DPOP_PATHS lists path prefixes to protect (e.g. "/api,/account"); needs the optional authlib dep.
DPOP_PATHS = tuple(p.strip() for p in os.getenv("DPOP_PATHS", "").split(",") if p.strip())
DPOP_LEEWAY = _int("DPOP_LEEWAY", 30, 1)          # seconds a proof's iat may differ from now (replay window)
DPOP_COOKIE = "__Host-zt_dpop" if COOKIE_SECURE else "zt_dpop"

# --- OIDC / SSO forward-auth (gateway mode) --------------------------------------------------------------------
# Delegate the first factor to an identity provider (Entra ID / Okta / Google / any OIDC IdP). An unauthenticated
# visitor to an OIDC_PATHS path is redirected to the IdP; on return Fortress validates the id_token and mints a
# normal session. OFF unless OIDC_ISSUER is set. Confidential client (client secret); optional dep: authlib.
OIDC_ISSUER = os.getenv("OIDC_ISSUER", "").strip().rstrip("/")
OIDC = bool(OIDC_ISSUER)
OIDC_CLIENT_ID = os.getenv("OIDC_CLIENT_ID", "").strip()
OIDC_CLIENT_SECRET = os.getenv("OIDC_CLIENT_SECRET", "")
OIDC_REDIRECT_URL = os.getenv("OIDC_REDIRECT_URL", "").strip()     # full https URL of SEC/oidc/callback on your gate
OIDC_SCOPES = " ".join((os.getenv("OIDC_SCOPES", "openid email profile")).split())
OIDC_PATHS = tuple(x.strip() for x in os.getenv("OIDC_PATHS", "/").split(",") if x.strip())
OIDC_ALLOWED_EMAILS = tuple(x.strip().lower() for x in os.getenv("OIDC_ALLOWED_EMAILS", "").split(",") if x.strip())
OIDC_ALLOWED_DOMAINS = tuple(x.strip().lower().lstrip("@") for x in os.getenv("OIDC_ALLOWED_DOMAINS", "").split(",") if x.strip())
OIDC_ALLOWED_SUBS = tuple(x.strip() for x in os.getenv("OIDC_ALLOWED_SUBS", "").split(",") if x.strip())
OIDC_STATE_TTL = _int("OIDC_STATE_TTL", 600, 60)                   # how long a login round-trip may take
OIDC_POST_LOGOUT_URL = os.getenv("OIDC_POST_LOGOUT_URL", "").strip()
if OIDC:
    if not GATEWAY:
        sys.exit("OIDC_ISSUER needs gateway mode (UPSTREAM_URL): the login redirect + callback flow is served by "
                 "Fortress itself. Forward-auth OIDC is not supported yet.")
    if not (OIDC_ISSUER.startswith("https://")
            or OIDC_ISSUER.startswith("http://localhost")
            or OIDC_ISSUER.startswith("http://127.0.0.1")):
        sys.exit("OIDC_ISSUER must be an https:// URL (the provider's issuer identifier); "
                 "http:// is allowed only for localhost.")
    if not (OIDC_CLIENT_ID and OIDC_CLIENT_SECRET):
        sys.exit("OIDC_ISSUER needs OIDC_CLIENT_ID and OIDC_CLIENT_SECRET (confidential client).")
    if not OIDC_REDIRECT_URL.startswith("https://") or (SEC + "/oidc/callback") not in OIDC_REDIRECT_URL:
        sys.exit("OIDC_REDIRECT_URL must be the full https URL ending in %s/oidc/callback, registered at your IdP."
                 % SEC)
    for _p in OIDC_PATHS:
        if not _p.startswith("/") or any(c in _p for c in " \t?#"):
            sys.exit("OIDC_PATHS entries must be plain paths like /app (got %r)." % _p)
    try:
        import authlib as _authlib_check               # noqa: F401 - presence check only
    except Exception:
        sys.exit("OIDC_ISSUER is set but the optional 'authlib' package is not installed. "
                 "Run: pip install -r requirements-oidc.txt  (or unset OIDC_ISSUER).")
    # The login callback + logout must be reachable without a Fortress session (the user has none yet).
    _OIDC_OWN = {SEC + "/oidc/callback", SEC + "/oidc/logout"}
    _OWN = _OWN | _OIDC_OWN
    PUBLIC = PUBLIC | _OIDC_OWN
    APPEAL_PATHS = APPEAL_PATHS | _OIDC_OWN

# --- Authorization policy engine (ZTNA) ------------------------------------------------------------------------
# Once Fortress knows WHO a visitor is (the OIDC identity cookie), policy rules decide WHETHER that identity may
# reach a path+method. Rules live in a JSON POLICY_FILE. OFF unless POLICY_FILE is set. Unlisted paths are allowed
# by default (policy adds restrictions on top of the gate); POLICY_DEFAULT=deny flips that to default-deny.
POLICY_FILE = os.getenv("POLICY_FILE", "").strip()
POLICY = bool(POLICY_FILE)
POLICY_DEFAULT = os.getenv("POLICY_DEFAULT", "allow").strip().lower()
POLICY_GROUPS_CLAIM = os.getenv("POLICY_GROUPS_CLAIM", "groups").strip() or "groups"
POLICY_ROLES_CLAIM = os.getenv("POLICY_ROLES_CLAIM", "roles").strip() or "roles"

# --- Deployment profiles ---------------------------------------------------------------------------------------
# Explicit minimal profiles so an operator carries only the risk they need. A profile REFUSES to start if a
# feature outside it is switched on -- the active surface is bounded by configuration, not just left off by
# default. Enforced here for the config-level feature flags; SCIM/CAE are gated transitively (they need OIDC).
#   full      (default)  everything is permitted.
#   edge-lite            bot-defense CDN edge only: NO identity/access stack (OIDC, MFA, policy, DPoP),
#                        NO multi-tenancy/metering/control-plane. Keeps challenge/PoW, bans, crawler checks,
#                        fingerprinting, egress guard, SIEM, audit, redaction, stream guard.
#   iap                  identity-aware proxy: identity + access stack ON, but single-tenant (NO multi-tenancy).
FORTRESS_PROFILE = os.getenv("FORTRESS_PROFILE", "full").strip().lower() or "full"
if FORTRESS_PROFILE not in ("full", "edge-lite", "iap"):
    sys.exit("FORTRESS_PROFILE must be 'full', 'edge-lite' or 'iap'.")
_PROFILE_FORBIDS = {
    "edge-lite": [("OIDC (OIDC_ISSUER)", OIDC), ("MFA/TOTP (TOTP_PATHS)", bool(TOTP_PATHS)),
                  ("MFA/WebAuthn (WEBAUTHN_RP_ID)", WEBAUTHN), ("policy (POLICY_FILE)", POLICY),
                  ("DPoP (DPOP_PATHS)", bool(DPOP_PATHS)), ("multi-tenancy (MULTI_TENANT)", MULTI_TENANT)],
    "iap": [("multi-tenancy (MULTI_TENANT)", MULTI_TENANT)],
    "full": [],
}
_profile_violations = [name for name, on in _PROFILE_FORBIDS[FORTRESS_PROFILE] if on]
if _profile_violations:
    sys.exit("FORTRESS_PROFILE=%s does not include: %s. Unset them, or use FORTRESS_PROFILE=full."
             % (FORTRESS_PROFILE, ", ".join(_profile_violations)))
ID_COOKIE_NAME = "__Host-zt_id" if COOKIE_SECURE else "zt_id"
ID_COOKIE_TTL = _int("ID_COOKIE_TTL", SESSION_TTL, 60)
if POLICY:
    if not EDGE:
        sys.exit("POLICY_FILE needs gateway or forward-auth mode: Fortress must be in the request path to enforce "
                 "authorization.")
    if POLICY_DEFAULT not in ("allow", "deny"):
        sys.exit("POLICY_DEFAULT must be 'allow' or 'deny'.")
    def _bad(msg):
        raise ValueError(msg)
    try:
        with open(POLICY_FILE, encoding="utf-8") as _pf:
            _pol = json.load(_pf)
        _rules = _pol["rules"] if isinstance(_pol, dict) else _pol
        if not (isinstance(_rules, list) and _rules):
            _bad("policy must contain a non-empty 'rules' list")
        for _r in _rules:
            if not (isinstance(_r, dict) and isinstance(_r.get("path"), str) and _r["path"].startswith("/")):
                _bad("each rule needs a 'path' starting with '/'")
            if not isinstance(_r.get("methods", ["*"]), list):
                _bad("'methods' must be a list")
            if not isinstance(_r.get("require", {}), dict):
                _bad("'require' must be an object")
            if not isinstance(_r.get("shadow", False), bool):
                _bad("'shadow' must be true or false")
    except FileNotFoundError:
        sys.exit("POLICY_FILE %r does not exist." % POLICY_FILE)
    except (ValueError, KeyError) as _e:
        sys.exit("POLICY_FILE %r is invalid: %s" % (POLICY_FILE, _e))

# --- Egress guard ----------------------------------------------------------------------------------------------
# Which destinations Fortress itself may connect to (mainly tenant upstream_urls set via the control-plane admin
# API). Link-local / cloud-metadata addresses are ALWAYS refused (SSRF). EGRESS_ALLOW is an optional allowlist of
# hostnames and/or CIDRs; when set, an upstream must match it. Ordinary private backends stay allowed by default.
EGRESS_ALLOW = tuple(x.strip() for x in os.getenv("EGRESS_ALLOW", "").split(",") if x.strip())

# --- SIEM export -----------------------------------------------------------------------------------------------
# Forward every security event to a central SIEM / log pipeline over syslog (UDP or TCP). Fortress becomes a
# first-class sensor: the same events it logs are shipped as CEF, RFC5424 syslog, or JSON lines. OFF unless
# SIEM_SYSLOG=host:port is set. Shipping is best-effort on a background thread -- it never blocks or breaks the
# request path (a dead collector drops events, it does not refuse traffic).
SIEM_SYSLOG = os.getenv("SIEM_SYSLOG", "").strip()
SIEM = bool(SIEM_SYSLOG)
SIEM_FORMAT = os.getenv("SIEM_FORMAT", "cef").strip().lower()
SIEM_PROTO = os.getenv("SIEM_PROTO", "udp").strip().lower()
SIEM_FACILITY = _int("SIEM_FACILITY", 16, 0, 23)          # syslog facility (local0 = 16)
SIEM_HOST = SIEM_PORT = None
if SIEM:
    if SIEM_FORMAT not in ("cef", "rfc5424", "json"):
        sys.exit("SIEM_FORMAT must be 'cef', 'rfc5424' or 'json'.")
    if SIEM_PROTO not in ("udp", "tcp"):
        sys.exit("SIEM_PROTO must be 'udp' or 'tcp'.")
    _hp = SIEM_SYSLOG.rsplit(":", 1)
    if len(_hp) != 2 or not _hp[0] or not _hp[1].isdigit() or not (0 < int(_hp[1]) < 65536):
        sys.exit("SIEM_SYSLOG must be host:port, e.g. siem.internal:514.")
    SIEM_HOST, SIEM_PORT = _hp[0], int(_hp[1])

# Redaction of secrets/PII from everything Fortress emits (SIEM, OpenTelemetry spans, structured logs, alerts).
# ON by default -- a log pipeline is a copy of your traffic, so bearer tokens / OAuth codes / reset tokens /
# cookies must not ride along into it. Set LOG_REDACT=0 only in a locked-down dev box. LOG_REDACT_EXTRA is a
# comma-separated list of extra field-name substrings to treat as sensitive. See fortress/redact.py.
LOG_REDACT = _flag("LOG_REDACT", True)
LOG_REDACT_EXTRA = os.getenv("LOG_REDACT_EXTRA", "").strip()

# Tamper-evident audit log. When AUDIT_LOG is a writable path, every security event is also appended there as a
# keyed hash-chained JSON line: each record carries the MAC of the one before it, so a line cannot be edited,
# reordered or removed without breaking the chain -- detectable by `python -m tools.verify_audit`. The chain is
# keyed with SERVER_SECRET, so an attacker who gains write access to the file still cannot forge a valid
# continuation. The chain is per process (uvicorn workers each keep their own), so the path is suffixed with a
# short instance id; point AUDIT_LOG at a directory's file and expect one file per worker.
AUDIT_LOG = os.getenv("AUDIT_LOG", "").strip()
# External transparency anchoring: periodically append the audit chain's signed HEAD (seq + head MAC) to an
# append-only witness at AUDIT_ANCHOR_FILE -- ideally a WORM / object-lock bucket in a DIFFERENT trust domain.
# Then even an attacker who gains write access to the audit log and re-MACs it (they have the key) cannot match
# the heads already published to the immutable witness: `python -m tools.verify_anchor` flags the divergence.
# OFF unless AUDIT_ANCHOR_FILE is set; needs AUDIT_LOG on. One anchor every AUDIT_ANCHOR_EVERY records.
AUDIT_ANCHOR_FILE = os.getenv("AUDIT_ANCHOR_FILE", "").strip()
AUDIT_ANCHOR_EVERY = _int("AUDIT_ANCHOR_EVERY", 100, 1)
if AUDIT_ANCHOR_FILE and not AUDIT_LOG:
    sys.exit("AUDIT_ANCHOR_FILE needs AUDIT_LOG (there is no audit chain to anchor without it).")

# Production enforcement: the warnings above let a careless operator ship a bypass anyway. On a real,
# internet-facing deployment (COOKIE_SECURE on and ALLOWED_HOSTS not purely local) the three dangerous
# configs are REFUSED, not just warned -- each with an explicit, documented escape hatch so a deliberate
# choice is still possible. Local/dev (COOKIE_SECURE off, or only local hosts) keeps the warnings and starts.
_local_only = bool(ALLOWED_HOSTS) and all(_is_local_host(h) for h in ALLOWED_HOSTS)
PRODUCTION = COOKIE_SECURE and not _local_only
if PRODUCTION:
    if _looks_weak(_secret):
        sys.exit("SERVER_SECRET is too weak for a production deployment (few distinct characters or a known "
                 "placeholder). It keys every session and ban signature. Refusing to start. Use 32+ random "
                 "characters: python -c \"import secrets; print(secrets.token_urlsafe(48))\"")
    if FAIL_OPEN and not _flag("FAIL_OPEN_ACK", False):
        sys.exit("FAIL_OPEN=true in production: a security-store outage would let every request through "
                 "unchecked (an outage becomes an open door). Refusing to start. The default is fail-closed "
                 "(503 on outage); if you accept the trade-off, set FAIL_OPEN_ACK=true.")
    if GATEWAY and not GATEWAY_SECRET and not _flag("GATEWAY_NO_SECRET_ACK", False):
        sys.exit("Gateway mode in production without GATEWAY_SECRET: your app cannot tell gate traffic from a "
                 "request sent straight to it, so anyone who can reach the app's address bypasses the gate. "
                 "Refusing to start. Set GATEWAY_SECRET (32+ random chars) and have your app reject requests "
                 "without a matching X-Fortress-Auth header; or, if the app is network-isolated, set "
                 "GATEWAY_NO_SECRET_ACK=true.")
    if _UPSTREAM_TLS and not UPSTREAM_TLS_VERIFY and not _flag("UPSTREAM_TLS_VERIFY_ACK", False):
        sys.exit("UPSTREAM_TLS_VERIFY=false in production: Fortress would not verify your backend's TLS "
                 "certificate, so a machine-in-the-middle could impersonate the app. Refusing to start. Use a "
                 "real certificate (UPSTREAM_CA for a private CA); only if you accept the risk, set "
                 "UPSTREAM_TLS_VERIFY_ACK=true.")
