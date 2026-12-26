"""SIEM export: wire-format correctness (CEF / RFC5424 / JSON), a real UDP round-trip, and the guarantee that a
dead collector never raises into the caller."""
import json
import os
import socket
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import siem as S   # noqa: E402
import logging   # noqa: E402


def _enable(monkeypatch, host, port, fmt="cef", proto="udp"):
    monkeypatch.setattr(S, "SIEM", True)
    monkeypatch.setattr(S, "SIEM_HOST", host)
    monkeypatch.setattr(S, "SIEM_PORT", port)
    monkeypatch.setattr(S, "SIEM_FORMAT", fmt)
    monkeypatch.setattr(S, "SIEM_PROTO", proto)
    monkeypatch.setattr(S, "SIEM_FACILITY", 16)


def test_cef_format(monkeypatch):
    _enable(monkeypatch, "127.0.0.1", 514, "cef")
    line = S._frame(logging.WARNING, S._format("bad-challenge", logging.WARNING, "verification failed",
                                               {"ip": "203.0.113.9", "path": "/x"}))
    assert line.startswith("<132>1 ")                       # 16*8 + 4 (warning) = 132
    assert "CEF:0|Fortress|gateway|1|bad-challenge|verification failed|5|" in line
    assert "ip=203.0.113.9" in line and "path=/x" in line


def test_cef_escaping(monkeypatch):
    _enable(monkeypatch, "127.0.0.1", 514, "cef")
    body = S._format("k|ind", logging.ERROR, "a=b|c", {"u": "x=y", "n": "line\nbreak"})
    assert "k\\|ind" in body                                 # header pipe escaped
    assert "u=x\\=y" in body and "line break" in body        # '=' escaped, newline scrubbed


def test_rfc5424_and_json(monkeypatch):
    _enable(monkeypatch, "127.0.0.1", 514, "json")
    body = S._format("ban", logging.INFO, "address banned", {"ip": "198.51.100.4"})
    d = json.loads(body)
    assert d["type"] == "ban" and d["ip"] == "198.51.100.4" and d["level"] == "INFO"
    monkeypatch.setattr(S, "SIEM_FORMAT", "rfc5424")
    assert S._format("ban", logging.INFO, "address banned", {"ip": "198.51.100.4"}) == \
        "ban address banned ip=198.51.100.4"


def test_udp_roundtrip(monkeypatch):
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    srv.settimeout(3)
    port = srv.getsockname()[1]
    monkeypatch.setattr(S, "_sender", None)                 # fresh sender thread for this target
    _enable(monkeypatch, "127.0.0.1", port, "cef", "udp")
    try:
        S.emit("bad-challenge", logging.WARNING, "verification failed", {"ip": "203.0.113.9"})
        data = b""
        end = time.time() + 3
        while time.time() < end:
            try:
                data = srv.recvfrom(9000)[0]
                break
            except socket.timeout:
                break
        assert b"CEF:0|Fortress|gateway|1|bad-challenge|" in data and b"ip=203.0.113.9" in data
    finally:
        srv.close()


def test_dead_collector_never_raises(monkeypatch):
    # TCP to a closed port: emit must return immediately and never raise; the background thread swallows the error
    monkeypatch.setattr(S, "_sender", None)
    _enable(monkeypatch, "127.0.0.1", 1, "cef", "tcp")
    S.emit("x", logging.INFO, "y", {"a": "b"})              # must not raise
    time.sleep(0.3)                                          # let the sender thread try and fail quietly
    S.emit("x", logging.INFO, "y", {"a": "b"})              # still fine
