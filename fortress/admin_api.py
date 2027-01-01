"""Fortress: admin_api. Part of the fortress package; see fortress_app.py for the documentation."""
from __future__ import annotations
import hashlib
import ipaddress
import json
import logging
import os
import re
from urllib.parse import parse_qs
from fastapi.responses import JSONResponse
from .config import (ADMIN_PATH, AUDIT_ANCHOR_FILE, AUDIT_LOG, AI_SCRAPER_POLICY, CAE_FRESH_SECONDS, CAE_STEPUP_PATHS, CLIENT_INTEGRITY, CONFIG_SIGNING_KEY, FIPS_MODE, RISK_SCORING, FORTRESS_PROFILE, JA4_ATTEST_KEY, JA4_HEADER, JA4_UA_CHECK, RISK_HIGH, LOG_REDACT, EGRESS_ALLOW, GATEWAY, MULTI_TENANT, OIDC, OTEL, POLICY, SECRETS,
                     SHADOW_MODE, SIEM, STREAM_IDLE_TIMEOUT, STREAM_MAX_DURATION, STREAM_MAX_BYTES,
                     STREAM_CONCURRENCY_MAX, TENANTS_FILE, TOTP_PATHS, WEBAUTHN)
from . import hsm as _hsm
from . import vault_transit as _vault


def _fips_enforcing():
    """True when the OpenSSL provider actually enforces FIPS: a FIPS provider refuses MD5 for security use."""
    try:
        hashlib.md5(b"")  # nosec B324 - probe only; the digest is discarded
        return False
    except ValueError:
        return True


def config_warnings():
    """Settings that look ON but cannot do anything -- the self-diagnosis for the newer subsystems, so an operator
    is never silently unprotected. Pure config reads (no network); also logged once at startup."""
    from . import config as _c
    from . import risk as _risk
    from .feeds import URLS as _feed_urls
    from .networks import HOSTING_ASNS as _hosting
    w = []
    if CAE_STEPUP_PATHS and not OIDC:
        w.append("CAE_STEPUP_PATHS is set but OIDC is off: step-up re-verification never runs")
    if JA4_ATTEST_KEY and not JA4_HEADER:
        w.append("JA4_ATTEST_KEY is set but JA4_HEADER is empty: there is no JA4 to verify")
    if _c._flag("JA4_UA_CHECK", False) and not JA4_HEADER:
        w.append("JA4_UA_CHECK is on but JA4_HEADER is empty: the check is disabled")
    reachable = _risk._W_NOSESSION + max(_risk._SENS.values())   # the best score with no bot signal at all
    if RISK_SCORING and not (CLIENT_INTEGRITY or JA4_UA_CHECK or _hosting or _feed_urls) and RISK_HIGH > reachable:
        w.append("RISK_SCORING is on with no bot signals (CLIENT_INTEGRITY, JA4_UA_CHECK, HOSTING_ASNS, "
                 "BLOCKLIST_URLS): the score can never reach RISK_HIGH, so it never raises friction")
    if FIPS_MODE and not _fips_enforcing():
        w.append("FIPS_MODE is on but the OpenSSL provider is not enforcing FIPS (MD5 is still available): "
                 "this is not a FIPS deployment until it runs on a FIPS-enabled OpenSSL")
    if POLICY and _c.GATEWAY_OPEN_PATHS:
        # Open paths skip the session check but still pass through the policy: a catch-all rule such as
        # {"path": "/", "require": {"authenticated": true}} silently refuses every anonymous webhook.
        from . import policy as _pol
        for o in _c.GATEWAY_OPEN_PATHS:
            probe = o.rstrip("/") or "/"
            if not all(_pol.decide(probe, m, None)[0] for m in ("GET", "POST")):
                w.append("GATEWAY_OPEN_PATHS entry %s is refused to anonymous visitors by POLICY_FILE: add a rule "
                         "such as {\"path\": \"%s\", \"require\": {}} if it must stay open" % (o, probe))
    return w


for _w in config_warnings():    # startup self-diagnosis: say it once, loudly, at boot (selfcheck repeats it)
    logging.getLogger("fortress").warning("config: %s", _w)
from .observability import (ALERTS, security_event)
from . import secrets_source as _secrets_source
from . import fastpath as _fastpath
from . import attest as _attest
from . import dpop as _dpop
from . import tenancy
from .stores import (StoreDown, store)
from .acl import (ACL, ALLOW_IPS, BLOCK_IPS, SCIM_TOKEN, _too_broad)
from .helpers import (BAN_CACHE, normalize_ip)

def _in_nets(ip, nets):
    """Is this EXACT client address inside one of `nets`? Callers pass client_addr(), not client_ip(): client_ip()
    collapses IPv6 to its /64, which ip_address() can't parse, so v31 refused every IPv6 admin -- and a /64 could
    never satisfy a single-host restriction anyway."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return any(a in n for n in nets)


# A session, an API client or a network ban; anything else must be an address.
_WHO_RE = re.compile(r"s:[0-9a-f]{16}|k:[a-z0-9][a-z0-9_-]{0,31}")
ADMIN_FOREVER = 10 * 365 * 86400


async def admin(scope, receive, send, admin_ip):
    """GET  status                      -> bans, blocked and allowed ranges (from the shared store)
       POST unban  {"who": ip | "net:<range>" | "k:<API key name>" | "s:<session id>"}
       POST block  {"cidr": "...", "ttl": seconds (0 or absent = until removed)}
       POST allow  {"cidr": "...", "ttl": ...}
       POST remove {"list": "block"|"allow", "cidr": "..."}
       GET  usage[?period=day|month]      -> per-tenant request counts (multi-tenant billing export)
       GET  billing[?period=day|month]    -> per-tenant usage x RATE_CARD -> costed line items
       GET  selfcheck                     -> component health self-diagnosis (200 healthy / 503 degraded)
       GET  attest                         -> signed runtime compliance attestation (controls + audit-chain)
       GET  tenants                        -> list tenants (no secrets); POST tenant / tenant-remove to manage"""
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
            bans = []                           # every namespace: in multi-tenant mode bans live per tenant
            for ns in tenancy.every_namespace():
                with tenancy.bound(ns):
                    rows = await store.scan("ban:", 1000)
                cut = len(ns.prefix if ns else "") + 4
                for k, t in rows:
                    bans.append(dict({"who": k[cut:], "seconds_left": t}, **({"tenant": ns.id if ns else None}
                                                                              if MULTI_TENANT else {})))
            lists = {"block": [], "allow": []}
            for k, t in await store.scan("acl:", 10000):
                _, kind, net = k.split(":", 2)
                if kind in lists:
                    lists[kind].append({"cidr": net, "seconds_left": None if t > ADMIN_FOREVER // 2 else t})
            return await reply(200, {"bans": bans, "blocked": lists["block"], "allowed": lists["allow"],
                                     "static_blocked": [str(n) for n in BLOCK_IPS],
                                     "static_allowed": [str(n) for n in ALLOW_IPS]})
        if action == "selfcheck" and method == "GET":
            # Self-diagnosis: actively probe the moving parts so an operator/monitor (or a liveness check) can see
            # health and auto-recover (restart via the orchestrator) BEFORE users notice. Read-only; it changes
            # nothing. 200 when healthy, 503 when a core component is down.
            comp = {}
            try:
                await store.set("__selfcheck__", 5)
                comp["store"] = "ok" if await store.exists("__selfcheck__") else "degraded"
                await store.delete("__selfcheck__")
            except StoreDown:
                comp["store"] = "down"
            comp["store_breaker"] = store.breaker_state()               # closed|half-open|open (degrade-safe)
            comp["signing_keys"] = len(SECRETS)
            comp["gateway_mode"] = GATEWAY
            # FIPS: on = FIPS_MODE and the provider enforces it; degraded = FIPS_MODE on a non-FIPS provider
            comp["fips"] = ("on" if _fips_enforcing() else "degraded") if FIPS_MODE else "off"
            comp["fastpath"] = _fastpath.status()       # rust | python | degraded (fell back after a native failure)
            comp["hsm"] = _hsm.status()                                # PKCS#11/HSM-backed signer (off unless configured)
            comp["vault_transit"] = _vault.status()                    # Vault Transit signer (off unless configured)
            comp["client_integrity"] = "on" if CLIENT_INTEGRITY else "off"  # browser automation/headless friction
            try:
                from . import client_integrity as _ci_d
                comp["client_integrity_beacons"] = _ci_d.BEACONS if CLIENT_INTEGRITY else 0   # 0 long after on => not embedded
            except Exception:   # noqa: BLE001
                comp["client_integrity_beacons"] = None
            comp["risk_scoring"] = "on" if RISK_SCORING else "off"        # risk-scored continuous friction budget
            comp["ai_scraper_policy"] = AI_SCRAPER_POLICY                  # AI scraper class: off|allow|limit|tarpit|block
            comp["profile"] = FORTRESS_PROFILE                             # deployment profile: full|edge-lite|iap
            comp["ja4_ua_check"] = "on" if JA4_UA_CHECK else "off"         # JA4(TLS)<->User-Agent consistency friction
            comp["ja4_attest"] = "on" if JA4_ATTEST_KEY else "off"         # require signed JA4 header
            try:
                from . import fingerprint as _fp_d
                comp["ja4_attest_failures"] = _fp_d.ATTEST_FAILURES if JA4_ATTEST_KEY else 0  # rising => not signing
            except Exception:   # noqa: BLE001
                comp["ja4_attest_failures"] = None
            comp["multi_tenant"] = MULTI_TENANT
            comp["tenants"] = len(tenancy.registry.tenants)
            comp["config_version"] = tenancy.registry.config_version() if MULTI_TENANT else "-"
            comp["config_signing"] = "on" if CONFIG_SIGNING_KEY else "off"   # signed + epoch-fenced tenant bundles
            if MULTI_TENANT and CONFIG_SIGNING_KEY:
                comp["config_epoch"] = tenancy._epoch_highwater()            # last applied bundle epoch (rollback fence)
            try:
                from .feeds import Feeds
                comp["blocklist_networks"] = sum(len(v) for v in getattr(Feeds, "lists", {}).values())
            except Exception:   # noqa: BLE001 - diagnostics must never raise
                comp["blocklist_networks"] = None
            # newer subsystems:
            comp["mfa_totp"] = "on" if TOTP_PATHS else "off"
            comp["mfa_webauthn"] = "on" if WEBAUTHN else "off"
            comp["sso_oidc"] = "on" if OIDC else "off"                     # OIDC/SSO forward-auth (gateway mode)
            comp["cae"] = "on" if OIDC else "off"                          # Continuous Access Evaluation (revocation fan-out)
            comp["cae_stepup"] = ("%ds" % CAE_FRESH_SECONDS) if CAE_STEPUP_PATHS else "off"  # fresh-reverify budget on sensitive routes
            comp["scim"] = "on" if (SCIM_TOKEN and OIDC) else "off"        # SCIM 2.0 deprovisioning -> CAE revoke
            comp["dpop"] = ("on" if _dpop.enabled() else                   # DPoP (RFC 9449) sender-constrained sessions
                            ("degraded" if _dpop.DPOP_PATHS and not _dpop.available() else "off"))
            comp["policy"] = "on" if POLICY else "off"                     # per-route authorization (ZTNA)
            comp["siem"] = "on" if SIEM else "off"                         # SIEM export (syslog CEF/RFC5424/JSON)
            comp["log_redaction"] = "on" if LOG_REDACT else "off"          # scrub secrets/PII from logs/SIEM/traces
            comp["stream_guard"] = "on" if (STREAM_IDLE_TIMEOUT or STREAM_MAX_DURATION or STREAM_MAX_BYTES
                                            or STREAM_CONCURRENCY_MAX) else "off"   # SSE/gRPC per-stream limits
            comp["secrets_provider"] = _secrets_source.provider()          # env | file | vault
            comp["egress_allowlist"] = "on" if EGRESS_ALLOW else "off"      # upstream egress allowlist (SSRF guard)
            comp["egress_entries"] = len(EGRESS_ALLOW)
            comp["egress_guard"] = "on"      # the metadata/link-local block (incl. IPv4-mapped/6to4/NAT64) is ALWAYS on
            comp["shadow_mode"] = "on" if SHADOW_MODE else "off"   # audit-only: access decisions logged, NOT enforced
            comp["tracing"] = "on" if OTEL else "off"              # OpenTelemetry gate-decision spans
            # Deeper, actionable signals for the newer subsystems. Diagnostics ONLY -- none of these flip liveness
            # (a misconfigured OIDC or an unreachable SIEM must not take the whole gate down); they let monitoring
            # and the self-repair tooling see trouble early. All guarded: a diagnostic must never raise.
            try:
                from . import oidc as _oidc_d
                # "cold" = enabled but discovery not fetched yet; stays cold if the IdP is unreachable at login.
                comp["oidc_discovery"] = ("loaded" if _oidc_d.OIDC_ISSUER in _oidc_d._meta_cache else "cold") \
                    if OIDC else "-"
                # JWKS cache state: "loaded" means the keys for id_token verification are in hand; the exporter's
                # self-heal refetches them on a key-rotation miss. "cold" while enabled = not fetched/unreachable.
                comp["oidc_jwks"] = ("loaded" if _oidc_d.OIDC_ISSUER in _oidc_d._jwks_cache else "cold") \
                    if OIDC else "-"
            except Exception:   # noqa: BLE001
                comp["oidc_discovery"] = comp["oidc_jwks"] = None
            try:
                from . import policy as _pol_d
                comp["policy_rules"] = len(_pol_d.RULES) if POLICY else 0    # 0 while policy on => misconfig
                comp["policy_shadow_rules"] = sum(1 for r in _pol_d.RULES if r.get("shadow")) if POLICY else 0
            except Exception:   # noqa: BLE001
                comp["policy_rules"] = comp["policy_shadow_rules"] = None
            try:
                from . import siem as _siem_d
                comp["siem_dropped"] = _siem_d.dropped() if SIEM else 0      # rising => collector unreachable
            except Exception:   # noqa: BLE001
                comp["siem_dropped"] = None
            comp["audit_log"] = "on" if AUDIT_LOG else "off"
            comp["audit_anchor"] = "on" if AUDIT_ANCHOR_FILE else "off"     # external transparency anchoring
            comp["metering"] = "on" if MULTI_TENANT else "off"            # per-tenant usage/quota (multi-tenant)
            # control plane: can tenant changes be persisted? A read-only tenants file (onboarding-by-API turned
            # off on purpose, e.g. a :ro mount) is a valid MODE, not a fault; a MISSING file means the registry
            # lost its backing store -> degraded.
            if MULTI_TENANT:
                comp["control_plane"] = ("writable" if os.access(TENANTS_FILE, os.W_OK)
                                         else "readonly" if os.path.exists(TENANTS_FILE) else "missing")
            # configured backends in gateway mode: the default upstream + distinct per-tenant upstreams
            try:
                tenant_ups = {t.upstream_url for t in tenancy.registry.tenants if t.upstream_url}
                comp["upstreams"] = (1 if GATEWAY else 0) + len(tenant_ups)
            except Exception:   # noqa: BLE001
                comp["upstreams"] = None
            try:
                comp["config_warnings"] = config_warnings()    # inert/misconfigured settings (diagnostic only)
            except Exception:   # noqa: BLE001
                comp["config_warnings"] = None
            # core-down conditions only (so a transient feed/backend issue doesn't flap liveness): the store and
            # at least one signing key must be present, and the multi-tenant table must not have lost its file.
            healthy = (comp["store"] == "ok" and comp["signing_keys"] >= 1
                       and comp.get("control_plane") != "missing")
            return await reply(200 if healthy else 503, {"ok": healthy, "components": comp})
        if action == "attest" and method == "GET":
            # Signed runtime compliance attestation: which controls are enforced + audit-chain integrity. An
            # auditor/monitoring client pulls this and verifies the signature offline (`fortress attest verify`).
            return await reply(200, _attest.build())
        if action == "tenants" and method == "GET":
            # Control-plane readout: every tenant, WITHOUT secrets. The dashboard is a separate client of this.
            # config_version is the fleet-convergence fingerprint: poll every instance and confirm they match.
            return await reply(200, {"multi_tenant": MULTI_TENANT,
                                     "config_version": tenancy.registry.config_version() if MULTI_TENANT else "-",
                                     "tenants": [t.to_dict() for t in tenancy.registry.tenants]})
        if action == "usage" and method == "GET":
            # Billing export: per-tenant request counts for the current day or month. A billing pipeline polls
            # this with the admin token and meters/invoices from it -- no billing SDK or key lives in the gate.
            from . import metering
            want = parse_qs(scope.get("query_string", b"").decode("latin1")).get("period", ["month"])[0]
            period = want if want in ("day", "month") else "month"
            return await reply(200, {"period": period, "usage": await metering.snapshot(tenancy.registry, period)})
        if action == "billing" and method == "GET":
            # Costed export: per-tenant usage for every rate-card metric (plus `req`), with a cost computed from
            # RATE_CARD. The invoicing pipeline polls this; custom metrics are reported via POST /.fortress/meter.
            from . import metering
            from .config import RATE_CARD
            want = parse_qs(scope.get("query_string", b"").decode("latin1")).get("period", ["month"])[0]
            period = want if want in ("day", "month") else "month"
            rows = await metering.billing(tenancy.registry, period, RATE_CARD) if MULTI_TENANT else {}
            return await reply(200, {"period": period, "rates": RATE_CARD, "billing": rows})
        if method != "POST":
            return await reply(405, {"detail": "Method not allowed."})
        if action == "cae-revoke":
            # Continuous Access Evaluation: an IdP / SSF receiver / SCIM webhook posts a revoked subject here (with
            # the admin token). Fortress evicts that subject's sessions fleet-wide at once. Needs OIDC.
            from . import cae
            if not cae.enabled():
                return await reply(400, {"detail": "CAE needs OIDC (OIDC_ISSUER) so sessions carry a subject."})
            subject = data.get("subject") or data.get("sub")
            if not isinstance(subject, str) or not subject.strip():
                return await reply(400, {"detail": "subject (the OIDC sub or email to revoke) is required."})
            ttl = data.get("ttl")
            if ttl is not None and (not isinstance(ttl, int) or isinstance(ttl, bool) or ttl < 1):
                return await reply(400, {"detail": "ttl must be a positive whole number of seconds."})
            used = await cae.revoke(subject.strip(), ttl)
            done = "revoked subject for %d s (CAE)" % used
            security_event("admin", logging.WARNING, "admin from %s: %s", admin_ip, done, admin=admin_ip,
                           action="cae-revoke")
            ALERTS.notify("cae-revoke", "a subject's sessions were revoked (by %s)" % admin_ip, admin=admin_ip)
            return await reply(200, {"ok": True, "done": done, "ttl": used})
        if action == "unban":
            who = str(data.get("who", ""))
            extra = []
            if not _WHO_RE.fullmatch(who):
                try:
                    if who.startswith("net:"):          # a banned network, as listed by status
                        net = ipaddress.ip_network(who[4:])
                        who = "net:" + str(net)
                        extra = ["pb:" + str(net)]
                    elif "/" in who:                     # an IPv6 /64, as bans record IPv6 visitors
                        net = ipaddress.ip_network(who)
                        if net.version != 6 or net.prefixlen != 64:
                            raise ValueError
                        who = str(net)
                    else:                               # an IPv6 address lifts the ban on its /64
                        who = normalize_ip(who) or str(ipaddress.ip_address(who))
                except ValueError:
                    return await reply(400, {"detail": "who must be an IP address, net:<range>, k:<key name> or "
                                                       "s:<session id>."})
            # Lift it everywhere it can be: the global namespace and, in multi-tenant mode, every tenant's (v31 ran
            # unbound only, so in multi-tenant mode an unban reached no tenant).
            for ns in tenancy.every_namespace():
                with tenancy.bound(ns):
                    for k in extra + ["ban:" + who, "st:" + who]:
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
        elif action in ("tenant", "tenant-remove", "reload"):
            if not MULTI_TENANT:
                return await reply(400, {"detail": "Multi-tenancy is not enabled (set MULTI_TENANT=1)."})
            if action == "reload":
                # Fleet config push: re-read TENANTS_FILE (updated out-of-band by GitOps / a ConfigMap / a shared
                # volume) and swap the live table in, no restart. Returns the new config_version for convergence.
                try:
                    ver = tenancy.reload()
                except (ValueError, OSError) as e:
                    return await reply(400, {"detail": "reload refused (config unchanged): %s" % e})
                security_event("admin", logging.WARNING, "admin from %s: reloaded tenants", admin_ip,
                               admin=admin_ip, action="reload", config_version=ver)
                return await reply(200, {"ok": True, "done": "reloaded tenants",
                                         "config_version": ver, "tenants": len(tenancy.registry.tenants)})
            if action == "tenant":
                try:                           # the POST body IS the tenant entry (id, hostnames, secret, ...)
                    t = tenancy.registry.upsert(data)
                except ValueError as e:
                    return await reply(400, {"detail": str(e)})
                tenancy.registry.save(TENANTS_FILE)
                done = "upserted tenant %s" % t.id
            else:
                tid = str(data.get("id", ""))
                if tenancy.registry.remove(tid) is None:
                    return await reply(404, {"detail": "No such tenant."})
                tenancy.registry.save(TENANTS_FILE)
                done = "removed tenant %s" % tid
        else:
            return await reply(404, {"detail": "Unknown admin action."})
    except StoreDown:
        return await reply(503, {"detail": "Security store unavailable."})
    security_event("admin", logging.WARNING, "admin from %s: %s", admin_ip, done, admin=admin_ip, action=done)
    ALERTS.notify("admin-change", "%s (by %s)" % (done, admin_ip), admin=admin_ip)
    return await reply(200, {"ok": True, "done": done})
