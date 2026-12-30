"""Regression (v32 security fix): every matcher that decides whether a protection APPLIES must compare paths in
canonical form, or a request can step out from under a rule with //, /./, ../, a case change, a ;param or a
percent-encoding while the proxy/app in front of the upstream still routes it to the protected resource (nginx
merges slashes by default; Tomcat/Jetty resolve dot-segments and strip ;params; IIS ignores case).

Covers: policy rules (end-to-end through Fortress.gate as an authenticated NON-admin), OIDC-required paths,
DPoP-required paths, CAE step-up paths and risk route-sensitivity. Also pins the opposite direction: matchers
that EXEMPT a path (GATEWAY_OPEN_PATHS, API_KEY_PATHS) keep refusing anything that is not a plain raw path, so
canonicalisation can never widen what is exempt."""
import asyncio
import hashlib
import os
import random
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("TEST_STORE", "memory")
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
os.environ.setdefault("COOKIE_SECURE", "false")
sys.path.insert(0, ROOT)

import fortress_app as F              # noqa: E402  initializes config/store
from fortress import apikeys, cae, dpop, gateway, oidc, policy as P, risk   # noqa: E402
from fortress import helpers as FH    # noqa: E402
from fortress.config import ID_COOKIE_NAME   # noqa: E402

UA = "pytest-pathnorm"
STAFF = {"sub": "u2", "email": "temp@acme.com", "groups": ["staff"], "roles": []}
ADMIN = {"sub": "u1", "email": "boss@acme.com", "groups": ["admins"], "roles": ["owner"]}

# Ways to spell /app/admin/x that a normalising proxy or app still routes to /app/admin/x.
EVASIONS = ["//app/admin/x", "/app//admin/x", "/./app/admin/x", "/app/./admin/x", "/x/../app/admin/x",
            "/APP/ADMIN/x", "/app;v=1/admin/x", "/app/admin;jsessionid=1/x", "/app%2fadmin/x", "/%61pp/admin/x",
            "/%2561pp/admin/x", "http://evil.example/app/admin/x"]

_n = [random.randrange(1, 200)]


def _ip():
    _n[0] += 1
    return "10.77.%d.%d" % (_n[0] // 250 % 250, _n[0] % 250 + 1)


@pytest.fixture()
def rules(monkeypatch):
    monkeypatch.setattr(P, "POLICY", True)
    monkeypatch.setattr(P, "POLICY_DEFAULT", "allow")
    monkeypatch.setattr(P, "RULES", [
        {"path": "/", "require": {"authenticated": True}},
        {"path": "/app/admin", "methods": ["*"], "require": {"groups": ["admins"], "domains": ["acme.com"]}},
    ])


def _gate_as(identity, path):
    """Drive the real gate as a client holding a valid session + a session-bound identity cookie."""
    ip = _ip()
    token, _csrf = FH.issue_session(UA, ip)
    sid = hashlib.sha256(token.encode()).hexdigest()[:16]
    cookie = "%s=%s; %s=%s" % (F.COOKIE_NAME, token, ID_COOKIE_NAME, P.issue_identity(sid, identity, 600))
    h = {"host": "127.0.0.1", "user-agent": UA, "sec-fetch-site": "same-origin", "cookie": cookie}
    ctx = {"upstream": True, "open": False, "addr": ip}
    return asyncio.run(F.Fortress(None).gate(ip, path, "GET", h, set(), ctx))


# ---- policy rules, end to end -----------------------------------------------------------------------------
def test_gate_denies_non_admin_on_the_plain_path(rules):
    assert _gate_as(STAFF, "/app/admin/x") == (403, "Forbidden.")


@pytest.mark.parametrize("path", EVASIONS)
def test_gate_denies_non_admin_on_every_evasion(rules, path):
    # Policy now denies every spelling (403). A '../' spelling is refused even earlier by the suspicious-pattern
    # check (400) -- either way the non-admin never reaches the admin route.
    verdict = _gate_as(STAFF, path)
    assert verdict in ((403, "Forbidden."), (400, "Bad request.")), (path, verdict)


def test_gate_still_admits_admin_and_unrelated_paths(rules):
    assert _gate_as(ADMIN, "/app/admin/x") is None
    assert _gate_as(ADMIN, "//app/admin/x") is None
    assert _gate_as(STAFF, "/app/home") is None            # only the '/' rule applies -> authenticated is enough


def test_longest_prefix_compares_canonical_rule_paths(monkeypatch):
    # a rule written with a trailing slash / different case still wins precedence over the shorter rule
    monkeypatch.setattr(P, "POLICY", True)
    monkeypatch.setattr(P, "RULES", [{"path": "/", "require": {"authenticated": True}},
                                     {"path": "/App/Admin/", "require": {"groups": ["admins"]}}])
    assert P.decide("//app/admin/x", "GET", STAFF) == (False, "rule:/App/Admin/")


# ---- OIDC-required paths ------------------------------------------------------------------------------------
def test_oidc_required_cannot_be_dodged(monkeypatch):
    monkeypatch.setattr(oidc, "OIDC", True)
    monkeypatch.setattr(oidc, "OIDC_PATHS", ["/app"])
    for p in ["/app/x"] + [e.replace("/admin", "") for e in EVASIONS]:
        assert oidc.required(p) is True, p
    assert oidc.required("/public") is False
    assert oidc.required("/apple") is False                # segment boundary, as before


# ---- DPoP-required paths ------------------------------------------------------------------------------------
def test_dpop_required_cannot_be_dodged(monkeypatch):
    monkeypatch.setattr(dpop, "DPOP_PATHS", ["/api/"])
    monkeypatch.setattr(dpop, "_HAVE", True)
    for p in ["/api/x", "//api/x", "/./api/x", "/API/x", "/api;v=1/x", "/x/../api/x", "/%61pi/x"]:
        assert dpop.required(p) is True, p
    assert dpop.required("/public") is False


def test_dpop_star_keeps_string_prefix_semantics(monkeypatch):
    monkeypatch.setattr(dpop, "DPOP_PATHS", ["/api*"])
    monkeypatch.setattr(dpop, "_HAVE", True)
    assert dpop.required("/apiv2/x") is True and dpop.required("//apiv2/x") is True


# ---- CAE step-up paths --------------------------------------------------------------------------------------
def test_cae_stepup_cannot_be_dodged(monkeypatch):
    monkeypatch.setattr(cae, "CAE_STEPUP_PATHS", ("/admin",))
    for p in ["/admin/x", "//admin/x", "/./admin/x", "/ADMIN/x", "/admin;x=1/y", "/%61dmin/x", "/a/../admin/x"]:
        assert cae.needs_stepup(p) is True, p
    assert cae.needs_stepup("/public") is False


# ---- risk route sensitivity -------------------------------------------------------------------------------
def test_risk_sensitivity_cannot_be_dodged():
    for p in ["/login", "//login", "/./login", "/LOGIN", "/login;x=1"]:
        assert risk.route_sensitivity(p, "POST", auth_paths=("/login",)) == "auth", p
    for p in ["/export/all", "//export/all", "/EXPORT/all"]:
        assert risk.route_sensitivity(p, "GET", export_paths=("/export",)) == "export", p


# ---- the opposite direction: exemptions must NOT widen -----------------------------------------------------
@pytest.mark.parametrize("raw", [b"//open/x", b"/./open/x", b"/x/../open/x", b"/open%2fx", b"/OPEN/x"])
def test_open_and_apikey_exemptions_refuse_non_plain_paths(monkeypatch, raw):
    monkeypatch.setattr(gateway, "GATEWAY_OPEN_PATHS", ["/open"])
    monkeypatch.setattr(apikeys, "PATHS", ["/open"])
    path = raw.decode()
    assert gateway._is_open(path, raw) is False, raw
    assert apikeys.path_allowed(path, raw) is False, raw
    assert gateway._is_open("/open/x", b"/open/x") is True     # the plain spelling still is exempt
