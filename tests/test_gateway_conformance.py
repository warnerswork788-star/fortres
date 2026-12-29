"""Gateway conformance probe (tools/gateway_conformance.py): pure-check unit tests + a live probe against a real
Fortress gateway asserting a correctly-deployed edge passes."""
import os
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from tools import gateway_conformance as GC   # noqa: E402

GOOD = {"x-content-type-options": "nosniff", "x-frame-options": "DENY", "referrer-policy": "no-referrer",
        "content-security-policy": "default-src 'none'"}


def _levels(findings):
    return {name: level for level, name, _ in findings}


def test_headers_all_present_http():
    lv = _levels(GC.check_headers(200, GOOD, is_https=False))
    assert all(lv[h] == GC.PASS for h in GC._REQUIRED_HEADERS)
    assert lv["server"] == GC.PASS      # none present


def test_missing_header_fails():
    bad = dict(GOOD); del bad["content-security-policy"]
    assert _levels(GC.check_headers(200, bad, False))["content-security-policy"] == GC.FAIL


def test_https_requires_hsts():
    assert _levels(GC.check_headers(200, GOOD, is_https=True))["strict-transport-security"] == GC.FAIL
    ok = dict(GOOD, **{"strict-transport-security": "max-age=63072000"})
    assert _levels(GC.check_headers(200, ok, is_https=True))["strict-transport-security"] == GC.PASS


def test_server_banner_warns():
    assert _levels(GC.check_headers(200, dict(GOOD, server="uvicorn"), False))["server"] == GC.WARN


def test_nosniff_wrong_value_fails():
    assert any(l == GC.FAIL for l, n, _ in GC.check_headers(200, dict(GOOD, **{"x-content-type-options": "off"}), False))


def test_cookie_checks():
    https = GC.check_cookies(["zt=abc; Path=/; SameSite=Lax"], is_https=True)
    lv = _levels(https)
    assert lv["cookie:zt"] == GC.FAIL     # missing HttpOnly AND Secure on https
    ok = GC.check_cookies(["zt=abc; HttpOnly; Secure; SameSite=Lax"], is_https=True)
    assert _levels(ok)["cookie:zt"] == GC.PASS


def test_decision_endpoint_check():
    assert GC.check_decision_endpoint(404, "")[0][0] == GC.PASS
    assert GC.check_decision_endpoint(200, "x-fortress-verified yes")[0][0] == GC.FAIL


# ---- live probe against a real gateway --------------------------------------------------------------------
def _port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def _wait(p, t=12):
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", p), 0.3).close(); return True
        except OSError:
            time.sleep(0.15)
    return False


def test_live_gateway_passes_conformance():
    pg = _port()
    env = dict(os.environ, SERVER_SECRET=os.environ["SERVER_SECRET"], COOKIE_SECURE="false", ALLOWED_HOSTS="127.0.0.1",
               UPSTREAM_URL="http://127.0.0.1:9", GATEWAY_SECRET="g" * 32, STORE="memory", POW_BITS="8",
               LOG_LEVEL="ERROR")
    g = subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1",
                          "--port", str(pg), "--no-server-header"], cwd=ROOT, env=env)
    try:
        assert _wait(pg); time.sleep(0.3)
        findings = GC.probe("http://127.0.0.1:%d" % pg, insecure=False)
        fails = [(n, d) for lvl, n, d in findings if lvl == GC.FAIL]
        assert not fails, fails
        names = {n for _, n, _ in findings}
        assert "content-security-policy" in names and "decision-endpoint" in names
    finally:
        g.terminate()
        try:
            g.wait(5)
        except Exception:
            g.kill()
