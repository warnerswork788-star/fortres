"""SIEM export: ship every security event to a central collector over syslog, as CEF / RFC5424 / JSON.

Fortress already logs structured security events (and chains them in the audit log); this makes it a first-class
sensor for a SOC by forwarding the same events to a SIEM. Shipping is **best-effort and never in the request
path**: `emit()` only drops a formatted line onto a bounded in-memory queue; a daemon thread drains the queue and
does the socket I/O, reconnecting TCP as needed. A dead or slow collector therefore drops events (and bumps a
counter) but never blocks a request or raises -- exactly like the alert webhook. OFF unless `SIEM_SYSLOG` is set.
"""
import json
import logging
import queue
import socket
import threading
import time

from .config import (SIEM, SIEM_HOST, SIEM_PORT, SIEM_FORMAT, SIEM_PROTO, SIEM_FACILITY)
from . import redact as _redact

log = logging.getLogger("fortress.siem")
_HOSTNAME = socket.gethostname()[:255]
# syslog severity from Python logging level (RFC5424: 0 emerg .. 7 debug)
_SEV = {logging.CRITICAL: 2, logging.ERROR: 3, logging.WARNING: 4, logging.INFO: 6, logging.DEBUG: 7}
# CEF severity 0..10
_CEF_SEV = {logging.CRITICAL: 10, logging.ERROR: 8, logging.WARNING: 5, logging.INFO: 3, logging.DEBUG: 1}


def enabled():
    return bool(SIEM)


def _scrub(v):
    return str(v).replace("\n", " ").replace("\r", " ")


def _cef_escape(v):
    return _scrub(v).replace("\\", "\\\\").replace("=", "\\=")


def _cef_header(v):
    """A CEF header field: backslash FIRST, then pipe (the CEF spec's order). v31 escaped only the pipe, so a request
    path containing a backslash before a pipe broke out of the Name field and forged the Severity field."""
    return _scrub(v).replace("\\", "\\\\").replace("|", "\\|")


def _kv_value(v):
    """An RFC 5424 body value: quoted when it holds whitespace, '=', a quote or a backslash, so a request path with
    an encoded space (".../x ip=6.6.6.6") can't add a forged key=value field for SIEM field extraction."""
    t = _scrub(v)
    return json.dumps(t) if any(c.isspace() or c in '="\\' for c in t) else t


def _format(kind, level, msg, fields):
    """Render one event in the configured wire format (without the syslog PRI framing)."""
    fields, msg = _redact.fields(fields), _redact.text(msg)   # strip secrets/PII before they leave the process
    if SIEM_FORMAT == "json":
        return json.dumps(dict(fields, type=kind, msg=_scrub(msg),
                               level=logging.getLevelName(level)), separators=(",", ":"), default=str)
    if SIEM_FORMAT == "cef":
        ext = " ".join("%s=%s" % (_cef_escape(k), _cef_escape(v)) for k, v in fields.items())
        sev = _CEF_SEV.get(level, 5)
        header = "CEF:0|Fortress|gateway|1|%s|%s|%d|" % (_cef_header(kind), _cef_header(msg), sev)
        return header + ext
    # rfc5424 MSG body: "kind msg key=val ..."
    kv = " ".join("%s=%s" % (k, _kv_value(v)) for k, v in fields.items())
    return ("%s %s %s" % (_scrub(kind), _scrub(msg), kv)).strip()


def _frame(level, body):
    """Wrap a formatted body in an RFC5424 syslog line with the PRI header."""
    pri = SIEM_FACILITY * 8 + _SEV.get(level, 6)
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return "<%d>1 %s %s fortress - - - %s" % (pri, ts, _HOSTNAME, body)


class _Sender(threading.Thread):
    def __init__(self):
        super().__init__(name="fortress-siem", daemon=True)
        self.q = queue.Queue(maxsize=10000)
        self.dropped = 0
        self._sock = None

    def _connect_tcp(self):
        if self._sock is None:
            s = socket.create_connection((SIEM_HOST, SIEM_PORT), timeout=5)
            s.settimeout(5)
            self._sock = s
        return self._sock

    def _send(self, line):
        data = (line + "\n").encode("utf-8", "replace")
        if SIEM_PROTO == "udp":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.sendto(data[:65000], (SIEM_HOST, SIEM_PORT))
        else:
            try:
                self._connect_tcp().sendall(data)
            except OSError:
                if self._sock:
                    try:
                        self._sock.close()
                    finally:
                        self._sock = None
                self._connect_tcp().sendall(data)        # one reconnect attempt

    def run(self):
        while True:
            line = self.q.get()
            try:
                self._send(line)
            except Exception as e:   # noqa: BLE001 - a dead collector must never affect traffic
                log.debug("siem send failed (%s)", type(e).__name__)


_sender = None
_lock = threading.Lock()


def emit(kind, level, msg, fields):
    """Queue one security event for shipping. Non-blocking; drops (and counts) when the queue is full."""
    if not SIEM:
        return
    global _sender
    if _sender is None:
        with _lock:
            if _sender is None:
                _sender = _Sender()
                _sender.start()
    try:
        _sender.q.put_nowait(_frame(level, _format(kind, level, msg, fields)))
    except queue.Full:
        _sender.dropped += 1


def dropped():
    return _sender.dropped if _sender else 0
