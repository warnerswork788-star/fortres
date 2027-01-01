"""Fortress: observability. Part of the fortress package; see fortress_app.py for the documentation."""
from __future__ import annotations
import asyncio
import collections
import logging
import os
import re
import sys
import time
from urllib.parse import urlsplit
from .config import (CTRL_ALL, FAIL_OPEN, UPSTREAM_URL, _int, log)
from . import redact as _redact
from .audit import AUDIT

METRICS_TOKEN = os.getenv("METRICS_TOKEN", "")
if METRICS_TOKEN and len(METRICS_TOKEN) < 32:
    sys.exit("METRICS_TOKEN must be at least 32 characters (it guards the metrics page).")
ALERT_WEBHOOK_URL = os.getenv("ALERT_WEBHOOK_URL", "")
ALERT_BURST = _int("ALERT_BURST", 300, 1)         # refusals per minute (per process) that count as an attack burst
ALERT_MAX = _int("ALERT_MAX", 10, 1, 1000)        # alerts per minute (per process); the rest are counted, not sent
if ALERT_WEBHOOK_URL:
    _au = urlsplit(ALERT_WEBHOOK_URL)
    if not (_au.scheme == "https" or (_au.scheme == "http" and _au.hostname in ("127.0.0.1", "localhost", "::1"))) \
            or not _au.hostname or _au.username or _au.password is not None:
        sys.exit("ALERT_WEBHOOK_URL must be an https:// URL (plain http only for localhost).")


class Metrics:
    """Prometheus counters for THIS process (Prometheus scrapes every instance/pod and adds them up).
    Label values come from code, never from the request, so a client can't create unbounded series."""
    def __init__(self):
        self.c = collections.Counter()
        self.started = time.time()

    def inc(self, metric, n=1, **labels):
        # `metric` (not `name`) so a caller can use a label literally called name= -- the AI-scraper counter does
        # (name=<scraper>), and the old signature made every AI-scraper request raise TypeError in the gate.
        self.c[(metric, tuple(sorted(labels.items())))] += n

    def render(self, gauges):
        help_ = {"fortress_requests_total": "Requests judged by Fortress, by outcome and HTTP status.",
                 "fortress_strikes_total": "Offences recorded, by reason.",
                 "fortress_bans_total": "Temporary bans issued (address or session).",
                 "fortress_sessions_total": "Sessions created by solving the browser check.",
                 "fortress_store_errors_total": "Security store failures (requests refused with 503).",
                 "fortress_upstream_errors_total": "Failures reaching your app (gateway mode).",
                 "fortress_alerts_total": "Alerts sent to ALERT_WEBHOOK_URL, by result.",
                 "fortress_login_total": "Sign-ins seen on LOGIN_PATHS (gateway mode), by result."}
        lines, seen = [], set()
        for (name, labels), v in sorted(self.c.items()):
            if name not in seen:
                seen.add(name)
                lines += ["# HELP %s %s" % (name, help_.get(name, name)), "# TYPE %s counter" % name]
            lab = ",".join('%s="%s"' % (k, str(x).replace("\\", "\\\\").replace('"', '\\"')) for k, x in labels)
            lines.append("%s%s %d" % (name, "{%s}" % lab if lab else "", v))
        for name, (doc, v) in sorted(gauges.items()):
            lines += ["# HELP %s %s" % (name, doc), "# TYPE %s gauge" % name, "%s %s" % (name, v)]
        return "\n".join(lines) + "\n"


METRICS = Metrics()
_SLACK_ESC = str.maketrans({"&": "&amp;", "<": "&lt;", ">": "&gt;"})


def _alert_text(v, limit=200):
    """Attacker-controlled text (paths, reasons) made inert for Slack/Teams/Discord: no <!channel>/@here pings,
    no fake links, no markdown, no control characters, bounded length."""
    v = CTRL_ALL.sub("?", str(v))[:limit].translate(_SLACK_ESC)
    return re.sub(r"[@*_~`|\[\]]", lambda m: "\u02bc" if m.group() == "`" else "\u2024" if m.group() == "@" else " ", v)


class Alerts:
    """Sends security alerts to ALERT_WEBHOOK_URL (Slack-compatible JSON: {"text": ..., "event": ...}).
    Bounded: at most ALERT_MAX per minute per process, one burst alert per 10 minutes, one outage alert per
    kind per 5 minutes. Delivery never delays or fails a visitor's request."""
    def __init__(self):
        self.minute, self.sent, self.dropped = 0, 0, 0
        self.refusals = [0, 0]                  # [minute, count]
        self.last = {}                          # kind -> last alert time (for throttled kinds)
        self.tasks = set()
        self.client = None

    def _allowed(self, now):
        m = int(now // 60)
        if m != self.minute:
            self.minute, self.sent = m, 0
        if self.sent >= ALERT_MAX:
            self.dropped += 1
            METRICS.inc("fortress_alerts_total", result="suppressed")
            return False
        self.sent += 1
        return True

    def notify(self, kind, summary, every=0, **fields):
        if not ALERT_WEBHOOK_URL:
            return
        now = time.time()
        if every and now - self.last.get(kind, 0) < every:
            return
        if not self._allowed(now):
            return
        self.last[kind] = now
        fields = _redact.fields({k: _alert_text(v) for k, v in fields.items()})
        text = _redact.text(":rotating_light: Fortress %s: %s" % (kind, _alert_text(summary, 400)))
        if self.dropped:
            text += " (%d earlier alerts suppressed by ALERT_MAX)" % self.dropped
            self.dropped = 0
        payload = {"text": text, "event": kind, "time": int(now), **fields}
        try:
            t = asyncio.get_running_loop().create_task(self._post(payload))
        except RuntimeError:                    # no event loop (e.g. called at import): skip
            return
        self.tasks.add(t)
        t.add_done_callback(self.tasks.discard)

    async def _post(self, payload):
        import httpx
        self.client = self.client or httpx.AsyncClient(timeout=5, follow_redirects=False, trust_env=False)
        try:
            r = await self.client.post(ALERT_WEBHOOK_URL, json=payload)
            ok = 200 <= r.status_code < 300
            if not ok:
                log.warning("alert webhook answered %s", r.status_code)
        except Exception as e:   # noqa: BLE001 - an unreachable webhook must never affect traffic
            ok = False
            log.warning("alert webhook unreachable (%s)", type(e).__name__)
        METRICS.inc("fortress_alerts_total", result="sent" if ok else "failed")

    def refused(self):
        """Count a refusal; a burst over ALERT_BURST in one minute raises one alert (at most every 10 min)."""
        m = int(time.time() // 60)
        if self.refusals[0] != m:
            self.refusals[:] = [m, 0]
        self.refusals[1] += 1
        if self.refusals[1] == ALERT_BURST:
            self.notify("attack-burst", "%d requests refused in the last minute (this instance)" % ALERT_BURST,
                        every=600, refused_per_minute=ALERT_BURST)


ALERTS = Alerts()


_GAUGES = {}            # name -> (help, function giving the current value); each part registers its own


def gauge(name, help_text, fn):
    _GAUGES[name] = (help_text, fn)


def _gauges():
    return {name: (h, fn()) for name, (h, fn) in _GAUGES.items()}


gauge("fortress_uptime_seconds", "Seconds since this instance started.", lambda: int(time.time() - METRICS.started))


def record_verdict(status):
    """One judged request: allowed (200), challenged (shown the check page) or refused (any other status)."""
    if status == "challenge":
        METRICS.inc("fortress_requests_total", outcome="challenged", status="401")
    elif status in (None, 200):
        METRICS.inc("fortress_requests_total", outcome="allowed", status="200")
    else:
        METRICS.inc("fortress_requests_total", outcome="refused", status=str(status))
        ALERTS.refused()


def store_down():
    METRICS.inc("fortress_store_errors_total")
    security_event("store-down", logging.ERROR, "security store unavailable (FAIL_OPEN=%s)", FAIL_OPEN)
    ALERTS.notify("store-down", "security store unavailable: requests are refused with 503", every=300)


def upstream_down(why):
    METRICS.inc("fortress_upstream_errors_total")
    security_event("upstream-down", logging.ERROR, "upstream unreachable (%s): %s", why, UPSTREAM_URL, why=why)
    ALERTS.notify("upstream-down", "your app can't be reached (%s)" % why, every=300)


def security_event(kind, level, msg, *args, **fields):
    """Log line with structured fields (LOG_FORMAT=json puts them under "event"). When an audit log is
    configured, the same event is appended to the tamper-evident hash chain."""
    ev = _redact.fields(dict(fields, type=kind))   # never log/store/export secrets or PII in event fields
    args = tuple(_redact.text(a) if isinstance(a, str) else a for a in args)
    log.log(level, msg, *args, extra={"ev": ev})
    if AUDIT.enabled:
        AUDIT.record(ev)
    try:
        from . import siem
        if siem.enabled():
            siem.emit(kind, level, (msg % args if args else msg), ev)
    except Exception as _e:   # noqa: BLE001 - SIEM export must never affect the request path
        log.debug("siem emit skipped (%s)", type(_e).__name__)
    try:
        from . import webhooks
        if webhooks.enabled():
            webhooks.emit(kind, level, (msg % args if args else msg), ev)
    except Exception as _e:   # noqa: BLE001 - webhook delivery must never affect the request path
        log.debug("webhook emit skipped (%s)", type(_e).__name__)
