"""The Python SDK (sdk/python/fortress_client.py). Two things matter: (1) its signature verifiers interoperate
EXACTLY with the server's signing (webhooks/attest), so a genuine artifact passes and a tamper fails; (2) the
client sends the right request shape and parses the response. (2) is checked against a local mock server."""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
os.environ.setdefault("TEST_STORE", "memory")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "sdk", "python"))

import fortress_client as SDK          # noqa: E402
from fortress import attest, webhooks  # noqa: E402


# ---- signature interop: the SDK verifiers must agree with the server's signers ------------------------------
def test_verify_webhook_interops_with_server_signing():
    webhooks.WEBHOOK_SIGNING_KEY = "hook-key"
    body = json.dumps({"type": "block", "event": {"ip": "1.2.3.4"}}, separators=(",", ":")).encode()
    sig = webhooks._sign(body)                                   # what the server would send
    assert SDK.verify_webhook(body, sig, "hook-key") is True
    assert SDK.verify_webhook(body + b"x", sig, "hook-key") is False     # tampered body
    assert SDK.verify_webhook(body, sig, "wrong-key") is False           # wrong key
    assert SDK.verify_webhook(body, "", "hook-key") is False             # no signature


def test_verify_attestation_interops_with_server_build():
    att = attest.build()                                         # signed with SERVER_SECRET
    key = os.environ["SERVER_SECRET"]
    assert SDK.verify_attestation(att, key) is True
    att2 = json.loads(json.dumps(att))
    k = next(iter(att2["controls"]))
    att2["controls"][k] = not att2["controls"][k]                # tamper one control
    assert SDK.verify_attestation(att2, key) is False
    assert SDK.verify_attestation({"signature": {"signed": False}}, key) is False


# ---- client request/response shape against a local mock gateway ---------------------------------------------
class _Handler(BaseHTTPRequestHandler):
    seen = {}

    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(n) or b"{}")
        _Handler.seen = {"path": self.path, "auth": self.headers.get("Authorization"), "body": body}
        if self.path.endswith("/authz"):
            resp = {"allow": True, "reason": "rule:/reports", "shadow": False}
        elif self.path.endswith("/meter"):
            resp = {"ok": True, "tenant": body.get("tenant"), "metric": body.get("metric"), "daily_total": 1500}
        else:
            resp = {}
        out = json.dumps(resp).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


def _serve():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, "http://127.0.0.1:%d" % srv.server_address[1]


def test_authorize_sends_right_shape_and_parses_decision():
    srv, base = _serve()
    try:
        fc = SDK.FortressClient(base, authz_token="AZ", meter_token="MT")
        d = fc.authorize("/reports/q3", "GET", {"groups": ["analyst"]})
        assert (d.allow, d.reason, d.shadow) == (True, "rule:/reports", False)
        assert _Handler.seen["path"] == "/.fortress/authz"
        assert _Handler.seen["auth"] == "Bearer AZ"
        assert _Handler.seen["body"] == {"resource": "/reports/q3", "action": "GET", "subject": {"groups": ["analyst"]}}
    finally:
        srv.shutdown()


def test_meter_sends_right_shape():
    srv, base = _serve()
    try:
        fc = SDK.FortressClient(base, meter_token="MT")
        r = fc.meter(tenant="acme", metric="tokens", quantity=1500)
        assert r["ok"] is True and r["daily_total"] == 1500
        assert _Handler.seen["path"] == "/.fortress/meter" and _Handler.seen["auth"] == "Bearer MT"
        assert _Handler.seen["body"] == {"tenant": "acme", "metric": "tokens", "quantity": 1500}
    finally:
        srv.shutdown()


def test_missing_token_raises_before_network():
    import pytest
    fc = SDK.FortressClient("http://127.0.0.1:1")
    with pytest.raises(SDK.FortressError):
        fc.authorize("/x")
    with pytest.raises(SDK.FortressError):
        fc.meter("t", "m")
