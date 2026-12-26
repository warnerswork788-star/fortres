"""Authorization policy engine: rule evaluation + the session-bound identity cookie, including the attacks that
matter for authz -- a forged identity cookie, an identity cookie lifted to another session, an anonymous visitor
reaching a protected path, and longest-prefix rule precedence."""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("TEST_STORE", "memory")
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
os.environ.setdefault("COOKIE_SECURE", "false")
sys.path.insert(0, ROOT)

import fortress_app          # noqa: E402,F401  initializes config/store
from fortress import policy as P   # noqa: E402

ADMIN = {"sub": "u1", "email": "boss@acme.com", "groups": ["admins"], "roles": ["owner"]}
STAFF = {"sub": "u2", "email": "temp@acme.com", "groups": ["staff"], "roles": []}
OUTSIDER = {"sub": "u3", "email": "mal@evil.com", "groups": ["admins"], "roles": ["owner"]}


@pytest.fixture(autouse=True)
def _rules(monkeypatch):
    monkeypatch.setattr(P, "POLICY", True)
    monkeypatch.setattr(P, "POLICY_DEFAULT", "allow")
    monkeypatch.setattr(P, "RULES", [
        {"path": "/app", "require": {"authenticated": True}},
        {"path": "/app/admin", "methods": ["*"], "require": {"groups": ["admins"], "domains": ["acme.com"]}},
        {"path": "/reports", "methods": ["GET"], "require": {"roles": ["owner"]}},
    ])


# ---- identity cookie (signed, session-bound) --------------------------------------------------------------
def test_identity_cookie_roundtrips_and_is_session_bound():
    tok = P.issue_identity("sid-1", ADMIN, 600)
    got = P.identity_of(tok, "sid-1")
    assert got and got["email"] == "boss@acme.com" and "admins" in got["groups"]
    assert P.identity_of(tok, "sid-2") is None            # same cookie, different session -> rejected
    assert P.identity_of(tok[:-3] + "zzz", "sid-1") is None  # tampered signature -> rejected
    assert P.identity_of("", "sid-1") is None


def test_expired_identity_cookie_is_rejected():
    tok = P.issue_identity("sid-1", ADMIN, 600)
    payload = tok.split(".", 1)[0]
    # forge an expired payload and re-sign is impossible without the key; an old cookie simply fails on exp:
    old = P.issue_identity("sid-1", ADMIN, -5)
    assert P.identity_of(old, "sid-1") is None and payload                      # expired -> None


# ---- rule evaluation --------------------------------------------------------------------------------------
def test_group_and_domain_rule():
    assert P.decide("/app/admin/settings", "POST", ADMIN)[0] is True
    assert P.decide("/app/admin/settings", "POST", STAFF)[0] is False     # not in admins
    assert P.decide("/app/admin/settings", "POST", OUTSIDER)[0] is False  # admins group but wrong domain
    assert P.decide("/app/admin/settings", "POST", None)[0] is False      # anonymous


def test_authenticated_only_rule():
    assert P.decide("/app/home", "GET", STAFF)[0] is True
    assert P.decide("/app/home", "GET", None)[0] is False


def test_longest_prefix_wins():
    # /app (authenticated) and /app/admin (admins+domain) both match /app/admin/* -> the more specific one applies
    allow, why = P.decide("/app/admin/x", "GET", STAFF)
    assert allow is False and why == "rule:/app/admin"


def test_method_scoping():
    assert P.decide("/reports", "GET", ADMIN)[0] is True       # owner role
    assert P.decide("/reports", "GET", STAFF)[0] is False      # no owner role
    # POST /reports matches no rule's methods (rule is GET-only) -> default decision
    assert P.decide("/reports", "POST", None)[0] is True       # default allow


def test_default_deny_mode(monkeypatch):
    monkeypatch.setattr(P, "POLICY_DEFAULT", "deny")
    assert P.decide("/unlisted", "GET", ADMIN)[0] is False
    assert P.decide("/app/home", "GET", STAFF)[0] is True      # still governed by its matching rule
