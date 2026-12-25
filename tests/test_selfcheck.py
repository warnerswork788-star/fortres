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
    assert c["signing_keys"] >= 1
    assert "multi_tenant" in c and "tenants" in c


def test_selfcheck_requires_admin(monkeypatch):
    # no admin token on the request -> not dispatched as admin -> never returns a healthy selfcheck
    r = client(ip="10.9.0.6").get("/security/admin/selfcheck")
    assert not (r.status_code == 200 and isinstance(r.json(), dict) and r.json().get("ok") is True)
