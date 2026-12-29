"""Deployment profiles (FORTRESS_PROFILE): edge-lite / iap / full refuse to start with out-of-profile features
enabled, so an operator's active surface is bounded by configuration -- not merely left off by default."""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = dict(os.environ, SERVER_SECRET="test-fortress-server-secret-0123456789abcdef", ALLOWED_HOSTS="127.0.0.1",
            UPSTREAM_URL="http://127.0.0.1:9", GATEWAY_SECRET="g" * 32)

# a VALID tenants file, so MULTI_TENANT clears tenancy's own TENANTS_FILE requirement and reaches the profile gate
_TENANTS = os.path.join(tempfile.mkdtemp(), "tenants.json")
open(_TENANTS, "w").write(json.dumps([{"id": "acme", "hostnames": ["acme.example.com"],
                                       "upstream_url": "http://127.0.0.1:9", "secret": "acme-secret-key-0123456789abcdef"}]))


def _import(env_overrides):
    """Import fortress.config in a subprocess with the given env; return (exit_code, stderr)."""
    env = dict(BASE, **env_overrides)
    p = subprocess.run([sys.executable, "-c", "import fortress.config"], cwd=ROOT, env=env,
                       capture_output=True, text=True)
    return p.returncode, (p.stderr or "") + (p.stdout or "")


def test_full_profile_allows_everything():
    rc, err = _import({"FORTRESS_PROFILE": "full", "MULTI_TENANT": "1", "TENANTS_FILE": _TENANTS,
                       "DPOP_PATHS": "/api", "AUDIT_LOG": "/tmp/fp-a.log"})
    assert rc == 0, err


def test_bad_profile_name_refused():
    rc, err = _import({"FORTRESS_PROFILE": "banana"})
    assert rc != 0 and "FORTRESS_PROFILE must be" in err


def test_edge_lite_refuses_oidc():
    import pytest
    pytest.importorskip("authlib")   # without authlib, config exits on OIDC before the profile check runs
    rc, err = _import({"FORTRESS_PROFILE": "edge-lite", "OIDC_ISSUER": "https://idp.example.com",
                       "OIDC_CLIENT_ID": "c", "OIDC_CLIENT_SECRET": "s",
                       "OIDC_REDIRECT_URL": "https://x/.fortress/oidc/callback"})
    assert rc != 0 and "edge-lite does not include" in err and "OIDC" in err


def test_edge_lite_refuses_multi_tenant_and_dpop():
    rc, err = _import({"FORTRESS_PROFILE": "edge-lite", "MULTI_TENANT": "1", "TENANTS_FILE": _TENANTS})
    assert rc != 0 and "multi-tenancy" in err
    rc2, err2 = _import({"FORTRESS_PROFILE": "edge-lite", "DPOP_PATHS": "/api"})
    assert rc2 != 0 and "DPoP" in err2
    rc3, err3 = _import({"FORTRESS_PROFILE": "edge-lite", "POLICY_FILE": "/some/policy.json"})
    assert rc3 != 0 and "policy" in err3


def test_edge_lite_allows_bot_defense_features():
    # challenge/bans/crawlers/egress/audit/redaction are the edge's job -> must start cleanly
    rc, err = _import({"FORTRESS_PROFILE": "edge-lite", "AUDIT_LOG": "/tmp/a.log", "EGRESS_ALLOW": "api.x.com",
                       "LOG_REDACT": "1"})
    assert rc == 0, err


def test_iap_allows_oidc_but_refuses_multi_tenant():
    import pytest
    pytest.importorskip("authlib")   # the "allows OIDC" half needs authlib present to validate OIDC config
    rc, err = _import({"FORTRESS_PROFILE": "iap", "OIDC_ISSUER": "https://idp.example.com",
                       "OIDC_CLIENT_ID": "c", "OIDC_CLIENT_SECRET": "s",
                       "OIDC_REDIRECT_URL": "https://x/.fortress/oidc/callback"})
    assert rc == 0, err
    rc2, err2 = _import({"FORTRESS_PROFILE": "iap", "MULTI_TENANT": "1", "TENANTS_FILE": _TENANTS})
    assert rc2 != 0 and "multi-tenancy" in err2
