"""Fortress: detection engine (XDR-lite) over the security-event stream.

Fortress already emits a structured, redacted security event for everything notable (the same events the audit
chain, SIEM export and decision webhooks carry). This correlates a SEQUENCE of those events into **incidents** --
credential-stuffing, policy/authz probing, block storms, agent abuse -- by counting matching events grouped by a
key (ip / subject / agent) within a sliding time window and firing when a threshold is crossed.

It is a **pure** function of a list of event dicts (``analyze``), so it is fully testable without a running gate,
and it is used offline by ``tools/detect.py`` over an audit log. Keeping detection pure and out of the request
path is deliberate: no recursion into security_event, no async store in a sync hook, no per-worker surprises.
Automated *response* (auto-ban on a high-severity incident) is a documented next increment, not wired here.

An event is a dict like ``{"type": "policy", "ts": 1700000000, "ip": "1.2.3.4", "decision": "deny"}`` -- exactly
the shape ``tools/detect.py`` extracts from each audit record's ``event`` (plus the record ``ts``).
"""
from __future__ import annotations

# Built-in rules. Each: match events whose `type` is in `types` and whose fields include every key/value in
# `match`, group by the `key` field, and fire when `threshold` such events fall within any `window` seconds.
DEFAULT_RULES = [
    {"name": "credential-stuffing", "types": {"login", "login-fail", "auth-fail", "auth"},
     "match": {}, "key": "ip", "threshold": 10, "window": 300, "severity": "high"},
    {"name": "policy-probe", "types": {"policy", "authz"}, "match": {"decision": "deny"},
     "key": "ip", "threshold": 20, "window": 300, "severity": "medium"},
    {"name": "block-storm", "types": {"block", "suspicious", "shadow"}, "match": {},
     "key": "ip", "threshold": 30, "window": 300, "severity": "medium"},
    {"name": "agent-abuse", "types": {"agent"}, "match": {"action": "budget"},
     "key": "agent", "threshold": 5, "window": 3600, "severity": "low"},
]


def _matches(ev, rule):
    if ev.get("type") not in rule["types"]:
        return False
    for k, v in rule.get("match", {}).items():
        if ev.get(k) != v:
            return False
    return ev.get(rule["key"]) is not None


def _peak_window(timestamps, window):
    """Given sorted timestamps, return (max events in any `window`-second span, first_ts, last_ts of that span)."""
    best, i = 0, 0
    best_lo = best_hi = timestamps[0] if timestamps else None
    for j, t in enumerate(timestamps):
        while t - timestamps[i] > window:
            i += 1
        if j - i + 1 > best:
            best, best_lo, best_hi = j - i + 1, timestamps[i], t
    return best, best_lo, best_hi


def analyze(events, rules=None):
    """Correlate `events` (dicts with at least `type` and `ts`) into incidents. Pure; returns a list sorted by
    severity then count, most serious first."""
    rules = rules if rules is not None else DEFAULT_RULES
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    incidents = []
    for rule in rules:
        groups = {}
        for ev in events:
            if not isinstance(ev, dict) or not _matches(ev, rule):
                continue
            ts = ev.get("ts")
            if isinstance(ts, (int, float)):
                groups.setdefault(ev[rule["key"]], []).append(ts)
        for key, ts_list in groups.items():
            ts_list.sort()
            count, lo, hi = _peak_window(ts_list, rule["window"])
            if count >= rule["threshold"]:
                incidents.append({"rule": rule["name"], "severity": rule["severity"], "key_field": rule["key"],
                                  "key": key, "count": count, "window": rule["window"],
                                  "first_ts": lo, "last_ts": hi, "threshold": rule["threshold"]})
    incidents.sort(key=lambda d: (sev_rank.get(d["severity"], 9), -d["count"]))
    return incidents
