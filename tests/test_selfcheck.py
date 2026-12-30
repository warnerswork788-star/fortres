"""Self-diagnostic admin endpoint (GET <ADMIN_PATH>selfcheck): actively probes the store and reports component
health so an operator/monitor (or a liveness check) can see trouble and auto-recover (orchestrator restart)
before users do. Read-only, admin-gated."""
import ipaddress
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_security import client, patch  # noqa: E402

ADMIN_T = "S" * 40


def _admin(monkeypatch, nets="10.9.0.0/16"):
    patch(monkeypatch, "ADMIN_TOKEN", ADMIN_T)
    patch(monkeypatch, "ADMIN_NETWORKS", [ipaddress.ip_network(nets)])
    return {"authorization": "Bearer " + ADMIN_T}


def test_selfcheck_reports_healthy(monkeypatch):
    auth = _admin(monkeypatch)
    r = client(ip="10.9.0.5").get("/security/admin/selfcheck", headers=auth)
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["ok"] is True
    c = j["components"]
    assert c["store"] == "ok"
    assert isinstance(c["config_warnings"], list)               # inert/misconfigured settings (diagnostic)
    assert isinstance(c["ja4_attest_failures"], int) and isinstance(c["client_integrity_beacons"], int)
    assert c["store_breaker"] in ("closed", "half-open", "probing", "open")   # store circuit breaker (degrade-safe)
    assert c["signing_keys"] >= 1
    assert "multi_tenant" in c and "tenants" in c
    # newer subsystems are reported:
    assert c["mfa_totp"] in ("on", "off")
    assert c["audit_log"] in ("on", "off")
    assert c["metering"] == "off"            # single-tenant test env
    assert "upstreams" in c
    assert "control_plane" not in c          # only present in multi-tenant mode
    # deeper access-platform signals are reported (diagnostics, never flipping liveness):
    assert c["mfa_webauthn"] in ("on", "off")
    assert c["sso_oidc"] in ("on", "off") and c["oidc_discovery"] in ("loaded", "cold", "-")
    assert c["policy"] in ("on", "off") and isinstance(c["policy_rules"], int)
    assert isinstance(c["policy_shadow_rules"], int)           # count of audit-only policy rules
    assert c["siem"] in ("on", "off") and isinstance(c["siem_dropped"], int)
    assert c["secrets_provider"] in ("env", "file", "vault")
    assert c["egress_allowlist"] in ("on", "off") and isinstance(c["egress_entries"], int)
    assert c["egress_guard"] == "on"                           # SSRF block is unconditional
    assert c["oidc_jwks"] in ("loaded", "cold", "-")           # JWKS self-heal readiness
    assert c["shadow_mode"] == "off"                           # enforce by default in the test env
    assert c["tracing"] in ("on", "off")                       # OpenTelemetry gate-decision spans
    assert c["ja4_ua_check"] in ("on", "off")
    assert c["ja4_attest"] in ("on", "off")                    # signed JA4 header attestation                  # JA4(TLS)<->User-Agent consistency friction
    assert c["fastpath"] in ("rust", "python", "degraded")                 # optional CIDR-match accelerator
    assert c["fips"] in ("on", "off", "degraded")                          # FIPS-approved algorithms only
    assert c["hsm"] in ("pkcs11", "off", "degraded")                       # PKCS#11/HSM-backed signer
    assert c["vault_transit"] in ("vault", "off", "degraded")              # Vault Transit signer
    assert c["client_integrity"] in ("on", "off")
    assert c["risk_scoring"] in ("on", "off")
    assert c["ai_scraper_policy"] in ("off","allow","limit","tarpit","block")  # AI scraper class                  # risk-scored friction budget              # browser automation/headless friction
    assert c["cae"] in ("on", "off")
    assert c["cae_stepup"] == "off" or c["cae_stepup"].endswith("s")   # CAE step-up freshness budget                           # Continuous Access Evaluation (revocation fan-out)
    assert c["profile"] in ("full", "edge-lite", "iap")        # deployment profile
    assert c["scim"] in ("on", "off")                          # SCIM 2.0 deprovisioning -> CAE revoke
    assert c["dpop"] in ("on", "off", "degraded")              # DPoP (RFC 9449) sender-constrained sessions
    assert c["audit_anchor"] in ("on", "off")                  # external transparency anchoring
    assert c["config_signing"] in ("on", "off")                # signed + epoch-fenced tenant bundles
    assert c["log_redaction"] in ("on", "off")                 # secret/PII scrubbing on logs/SIEM/traces
    assert c["stream_guard"] in ("on", "off")                  # SSE/gRPC per-stream abuse controls


def test_selfcheck_requires_admin(monkeypatch):
    # no admin token on the request -> not dispatched as admin -> never returns a healthy selfcheck
    r = client(ip="10.9.0.6").get("/security/admin/selfcheck")
    assert not (r.status_code == 200 and isinstance(r.json(), dict) and r.json().get("ok") is True)


# ---- multi-tenant selfcheck (real gateway subprocess, since MULTI_TENANT is read at import) ----------------
import json as _json  # noqa: E402
import socket  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402

import httpx  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_ADMIN = "selfcheck-admin-0123456789abcdefghijklmnop"


def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def _wait(port, t=12):
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close(); return True
        except OSError:
            time.sleep(0.15)
    return False


def test_selfcheck_multi_tenant_reports_new_subsystems():
    pa, pg = _free_port(), _free_port()
    echo = subprocess.Popen([sys.executable, "-c",
        "import uvicorn\n"
        "async def app(s,r,sd):\n"
        " if s['type']!='http':\n  return\n"
        " while (await r()).get('more_body'):\n  pass\n"
        " await sd({'type':'http.response.start','status':200,'headers':[(b'content-length',b'2')]})\n"
        " await sd({'type':'http.response.body','body':b'ok'})\n"
        "uvicorn.run(app,host='127.0.0.1',port=%d,log_level='critical')" % pa])
    tf = os.path.join(tempfile.mkdtemp(), "tenants.json")
    with open(tf, "w") as f:
        _json.dump([{"id": "t1", "hostnames": ["t1.local"], "upstream_url": "http://127.0.0.1:%d" % pa,
                     "secret": "t1-tenant-signing-secret-0123456789"}], f)
    env = dict(os.environ, SERVER_SECRET="root-secret-0123456789abcdefghijklmnop", COOKIE_SECURE="false",
               MULTI_TENANT="1", TENANTS_FILE=tf, LOG_LEVEL="ERROR", FORTRESS_DATA_DIR=os.path.dirname(tf),
               GATEWAY_SECRET="g" * 32, UPSTREAM_URL="http://127.0.0.1:%d" % pa, ADMIN_TOKEN=_ADMIN,
               TOTP_SECRETS="JBSWY3DPEHPK3PXP", TOTP_PATHS="/admin")
    gw = subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1",
                           "--port", str(pg), "--no-proxy-headers", "--no-server-header"], cwd=ROOT, env=env)
    try:
        assert _wait(pg), "gateway did not start"
        with httpx.Client() as c:
            r = c.get("http://127.0.0.1:%d/.fortress/admin/selfcheck" % pg,
                      headers={"authorization": "Bearer " + _ADMIN})
            assert r.status_code == 200, r.text
            comp = r.json()["components"]
            assert comp["multi_tenant"] is True and comp["tenants"] == 1
            assert comp["control_plane"] == "writable"
            assert comp["metering"] == "on"
            assert comp["mfa_totp"] == "on"
            assert comp["upstreams"] >= 1
    finally:
        for p in (echo, gw):
            p.terminate()
        for p in (echo, gw):
            try:
                p.wait(5)
            except Exception:
                p.kill()
