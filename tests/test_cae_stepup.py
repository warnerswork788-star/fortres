"""CAE staleness budget + step-up: async revocation is per-request (sub-second fan-out), and high-sensitivity
routes additionally demand a FRESH identity -- an OIDC identity older than CAE_FRESH_SECONDS must re-verify, so a
claims change is bounded to the budget on those routes, not the cookie TTL."""
import importlib
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)


def _reload(**env):
    for k, v in env.items():
        os.environ[k] = v
    import fortress.config
    importlib.reload(fortress.config)
    import fortress.cae as cae
    importlib.reload(cae)
    return cae


def test_stepup_off_by_default():
    cae = _reload(CAE_STEPUP_PATHS="", CAE_FRESH_SECONDS="300")
    assert cae.staleness_budget() == 0
    assert cae.needs_stepup("/admin/export") is False


def test_needs_stepup_matches_configured_paths():
    cae = _reload(CAE_STEPUP_PATHS="/admin,/export", CAE_FRESH_SECONDS="300")
    assert cae.staleness_budget() == 300
    assert cae.needs_stepup("/admin") is True
    assert cae.needs_stepup("/admin/users") is True
    assert cae.needs_stepup("/export/all.csv") is True
    assert cae.needs_stepup("/public/page") is False


def test_freshness_budget():
    cae = _reload(CAE_STEPUP_PATHS="/admin", CAE_FRESH_SECONDS="300")
    now = int(time.time())
    assert cae.fresh({"iat": now}, now) is True
    assert cae.fresh({"iat": now - 299}, now) is True
    assert cae.fresh({"iat": now - 301}, now) is False      # older than the budget -> must re-verify
    assert cae.fresh({"iat": 0}, now) is False              # no timestamp -> fail safe (force re-auth)
    assert cae.fresh({}, now) is False


def test_identity_cookie_carries_iat():
    _reload(CAE_STEPUP_PATHS="/admin", CAE_FRESH_SECONDS="300")
    import fortress.policy as policy
    importlib.reload(policy)
    sid = "sess-123"
    tok = policy.issue_identity(sid, {"sub": "u1", "email": "u@x.com", "groups": ["g"], "roles": []}, 3600)
    got = policy.identity_of(tok, sid)
    assert got is not None and got["sub"] == "u1"
    assert abs(got["iat"] - int(time.time())) <= 2          # issued-at round-trips
