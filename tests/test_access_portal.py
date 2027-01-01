"""Identity-aware access portal (ZTNA app launcher, fortress/routes.py): each signed-in user sees only the apps
their identity is entitled to (same rule engine as per-route policy); JSON or HTML; app text is HTML-escaped;
404 when no catalog is configured."""
import asyncio
import json
import os
import sys

os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
os.environ.setdefault("TEST_STORE", "memory")
os.environ.setdefault("COOKIE_SECURE", "false")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from starlette.requests import Request     # noqa: E402
from fortress import routes                 # noqa: E402
from fortress.config import SEC             # noqa: E402

CATALOG = [
    {"name": "Admin Console", "url": "https://admin.example.com", "require": {"groups": ["admins"]}},
    {"name": "Reports", "url": "https://reports.example.com", "require": {"roles": ["analyst"]}},
    {"name": "Status", "url": "https://status.example.com"},            # no requirement -> everyone
]


def _req(accept="", sid="s1"):
    hdrs = []
    if accept:
        hdrs.append((b"accept", accept.encode()))
    if sid:
        hdrs.append((b"cookie", b"fid=dummy"))
    return Request({"type": "http", "method": "GET", "path": SEC + "/apps",
                    "headers": hdrs, "state": {"sid": sid, "nonce": "n0"}})


def _run(identity, accept="application/json", sid="s1", monkeypatch=None, catalog=CATALOG):
    monkeypatch.setattr(routes, "APPS", catalog)
    monkeypatch.setattr(routes._policy, "identity_of", lambda tok, s: identity)
    resp = asyncio.new_event_loop().run_until_complete(routes.apps(_req(accept, sid)))
    return resp


def test_404_when_no_catalog(monkeypatch):
    monkeypatch.setattr(routes, "APPS", [])
    resp = asyncio.new_event_loop().run_until_complete(routes.apps(_req("application/json")))
    assert resp.status_code == 404


def test_admin_sees_entitled_apps(monkeypatch):
    resp = _run({"sub": "u1", "email": "a@x.com", "groups": ["admins"], "roles": []}, monkeypatch=monkeypatch)
    body = json.loads(resp.body)
    names = [a["name"] for a in body["apps"]]
    assert names == ["Admin Console", "Status"]                          # admins + the no-requirement app
    assert body["identity"]["groups"] == ["admins"]


def test_analyst_sees_only_their_apps(monkeypatch):
    resp = _run({"sub": "u2", "email": "b@x.com", "groups": [], "roles": ["analyst"]}, monkeypatch=monkeypatch)
    assert [a["name"] for a in json.loads(resp.body)["apps"]] == ["Reports", "Status"]


def test_anonymous_sees_only_unrestricted(monkeypatch):
    resp = _run(None, sid="s1", monkeypatch=monkeypatch)                 # identity_of -> None
    body = json.loads(resp.body)
    assert body["identity"] is None and [a["name"] for a in body["apps"]] == ["Status"]


def test_html_launcher_escapes_app_text(monkeypatch):
    evil = [{"name": "<script>alert(1)</script>", "url": "https://x", "description": "a&b"}]
    resp = _run({"groups": []}, accept="text/html", monkeypatch=monkeypatch, catalog=evil)
    html = resp.body.decode()
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html and "a&amp;b" in html


def test_entitled_filter_directly(monkeypatch):
    monkeypatch.setattr(routes, "APPS", CATALOG)
    assert [a["name"] for a in routes._entitled({"groups": ["admins"], "roles": []})] == ["Admin Console", "Status"]
    assert [a["name"] for a in routes._entitled(None)] == ["Status"]
