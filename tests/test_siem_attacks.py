"""Adversarial attacks on the SIEM exporter. An attacker controls values that end up in security events (IPs,
paths, user-agents). They must not be able to use those to forge or split log records in the SIEM -- classic
log/CEF/syslog injection. Every format must emit exactly one single-line record per event with delimiters
neutralised."""
import json
import logging
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import siem as S   # noqa: E402

# hostile field values: newlines to split a record, a fake syslog PRI frame, CEF pipes, and '=' to forge extensions
EVIL = {"ip": "1.2.3.4\n<34>1 2026-01-01T00:00:00Z evil app - - - FORGED",
        "path": "/a=b|c\r\ninjected",
        "ua": "x\n\n\nnull"}


def _framed(fmt, kind="bad\n|kind", msg="verification\nfailed|now"):
    S.SIEM_FORMAT = fmt
    return S._frame(logging.WARNING, S._format(kind, logging.WARNING, msg, EVIL))


def test_no_format_emits_a_newline_or_cr():
    # a single event must be a single line -- otherwise an attacker splits it into extra (forged) syslog records
    for fmt in ("cef", "rfc5424", "json"):
        line = _framed(fmt)
        assert "\n" not in line and "\r" not in line, (fmt, repr(line))


def test_cef_delimiters_are_escaped():
    S.SIEM_FORMAT = "cef"
    body = S._format("k|ind", logging.ERROR, "a|b", {"u": "x=y", "n": "p\\q"})
    # header fields escape '|'; extension values escape '=' and '\'
    assert body.startswith("CEF:0|Fortress|gateway|1|k\\|ind|a\\|b|")
    assert "u=x\\=y" in body and "n=p\\\\q" in body


def test_json_values_are_safely_encoded():
    S.SIEM_FORMAT = "json"
    body = S._format("ban", logging.INFO, "addr banned", EVIL)
    d = json.loads(body)          # must be valid JSON despite the hostile characters
    assert d["ip"].startswith("1.2.3.4") and "\n" not in json.dumps(d)[:-1].replace("\\n", "")
    assert d["type"] == "ban"


def test_forged_syslog_frame_stays_inline():
    # the attacker's "<34>1 ... FORGED" must remain INSIDE the one record, never start a second one
    line = _framed("rfc5424")
    assert line.count("<132>1 ") == 1        # exactly one PRI header -> one record
    assert "FORGED" in line                  # present, but inert (same line, not a new frame)


def test_emit_never_raises_on_hostile_input(monkeypatch):
    # even enabled with a bogus target, emit() must swallow everything (shipping never touches the request path)
    monkeypatch.setattr(S, "SIEM", True)
    monkeypatch.setattr(S, "_sender", None)
    monkeypatch.setattr(S, "SIEM_HOST", "127.0.0.1")
    monkeypatch.setattr(S, "SIEM_PORT", 1)
    monkeypatch.setattr(S, "SIEM_PROTO", "udp")
    monkeypatch.setattr(S, "SIEM_FORMAT", "cef")
    S.emit("k", logging.WARNING, "m", EVIL)   # must not raise
