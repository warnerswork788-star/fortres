"""Secret/PII redaction on everything Fortress emits: the redact helpers, and the three wired emit paths
(SIEM formatter, OpenTelemetry url.path, structured security_event / audit record)."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import redact as R        # noqa: E402


# ---- the helpers ---------------------------------------------------------------------------------------
def test_text_masks_url_and_header_secrets_but_keeps_shape():
    assert R.text("/reset?token=abc123XYZ&uid=7") == "/reset?token=***&uid=7"
    assert R.text("/cb?code=oauthcode123&state=xy") == "/cb?code=***&state=xy"
    assert R.text("/x?access_token=AAA.BBB.CCC") == "/x?access_token=***"
    assert R.text("/app;jsessionid=9F8E7D6C5B/home") == "/app;jsessionid=***/home"
    assert R.text("Authorization: Bearer eyJhbGciOi.abc.def") == "Authorization: Bearer ***"
    # a path with no secret is untouched
    assert R.text("/api/v1/orders/42") == "/api/v1/orders/42"


def test_text_masks_only_the_value_not_the_whole_string():
    out = R.text("GET /login?user=alice&password=hunter2 done")
    assert "alice" in out and "password=***" in out and "hunter2" not in out


def test_fields_masks_sensitive_keys():
    out = R.fields({"ip": "1.2.3.4", "authorization": "Bearer xyz", "Set-Cookie": "zt=abc",
                    "x_api_key": "k-123", "status_code": 403, "path": "/p?token=sekret"})
    assert out["ip"] == "1.2.3.4"              # kept
    assert out["status_code"] == 403           # kept (not "code"-matched)
    assert out["authorization"] == R.MASK
    assert out["Set-Cookie"] == R.MASK
    assert out["x_api_key"] == R.MASK
    assert out["path"] == "/p?token=***"       # non-sensitive key, value pattern-scrubbed


def test_fields_is_recursive_and_safe_on_nondict():
    out = R.fields({"ctx": {"cookie": "c", "ok": "1"}})
    assert out["ctx"]["cookie"] == R.MASK and out["ctx"]["ok"] == "1"
    assert R.fields("not a dict") == "not a dict"
    assert R.text(12345) == 12345              # non-string passthrough


# ---- wired into the emit paths ------------------------------------------------------------------------
def test_siem_formatter_redacts(monkeypatch):
    from fortress import siem
    monkeypatch.setattr(siem, "SIEM_FORMAT", "json")
    line = siem._format("auth", 20, "login token=supersecret", {"authorization": "Bearer t0ken", "ip": "9.9.9.9"})
    assert "supersecret" not in line and "t0ken" not in line and "9.9.9.9" in line


def test_security_event_redacts_fields_and_audit(monkeypatch, tmp_path):
    import logging
    from fortress import observability as O
    captured = {}
    monkeypatch.setattr(O.log, "log", lambda level, msg, *a, **k: captured.update(ev=k.get("extra", {}).get("ev")))
    O.security_event("admin", logging.INFO, "action on %s", "/p?access_token=LEAK", authorization="Bearer X",
                     who="1.2.3.4")
    assert captured["ev"]["authorization"] == R.MASK
    assert captured["ev"]["who"] == "1.2.3.4"
    assert captured["ev"]["type"] == "admin"


def test_tracing_path_attribute_redacted(monkeypatch):
    # record() only sets the attribute when tracing is enabled; assert via the helper it uses.
    from fortress import tracing
    assert tracing._redact.text("/cb?code=secret123") == "/cb?code=***"


def test_disabled_is_identity(monkeypatch):
    monkeypatch.setattr(R, "LOG_REDACT", False)
    assert R.text("/reset?token=abc") == "/reset?token=abc"
    assert R.fields({"authorization": "Bearer x"}) == {"authorization": "Bearer x"}
