"""Detection engine (fortress/detect.py): correlate events into incidents by type + key + sliding window. Pure,
so fully testable on crafted event sequences -- thresholds, grouping, windowing, match-filters, severity order."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fortress import detect   # noqa: E402


def _ev(t, ts, **kw):
    return dict({"type": t, "ts": ts}, **kw)


def test_credential_stuffing_fires_over_threshold():
    evs = [_ev("login", 1000 + i, ip="1.2.3.4") for i in range(10)]     # 10 in <300s from one ip
    inc = detect.analyze(evs)
    assert len(inc) == 1 and inc[0]["rule"] == "credential-stuffing"
    assert inc[0]["key"] == "1.2.3.4" and inc[0]["count"] == 10 and inc[0]["severity"] == "high"


def test_below_threshold_is_quiet():
    assert detect.analyze([_ev("login", 1000 + i, ip="1.2.3.4") for i in range(9)]) == []


def test_window_is_sliding_not_total():
    # 10 login events but spread 60s apart -> span 540s, never 10 within any 300s window -> no incident
    evs = [_ev("login", 1000 + i * 60, ip="9.9.9.9") for i in range(10)]
    assert detect.analyze(evs) == []
    # but 10 within a 120s burst -> fires
    evs2 = [_ev("login", 5000 + i * 10, ip="9.9.9.9") for i in range(10)]
    assert any(i["rule"] == "credential-stuffing" for i in detect.analyze(evs2))


def test_grouping_is_per_key():
    evs = [_ev("login", 1000 + i, ip="1.1.1.1") for i in range(10)] + \
          [_ev("login", 1000 + i, ip="2.2.2.2") for i in range(3)]      # only the first ip crosses
    inc = detect.analyze(evs)
    assert [i["key"] for i in inc] == ["1.1.1.1"]


def test_match_filter_policy_probe_needs_deny():
    allows = [_ev("policy", 1000 + i, ip="3.3.3.3", decision="allow") for i in range(25)]
    assert detect.analyze(allows) == []                                 # allows don't count
    denies = [_ev("policy", 1000 + i, ip="3.3.3.3", decision="deny") for i in range(20)]
    inc = detect.analyze(denies)
    assert len(inc) == 1 and inc[0]["rule"] == "policy-probe" and inc[0]["severity"] == "medium"


def test_agent_abuse_rule():
    evs = [_ev("agent", 1000 + i * 10, agent="bot", action="budget") for i in range(5)]
    inc = detect.analyze(evs)
    assert len(inc) == 1 and inc[0]["rule"] == "agent-abuse" and inc[0]["key"] == "bot"


def test_incidents_sorted_by_severity():
    evs = ([_ev("login", 1000 + i, ip="a") for i in range(10)] +        # high
           [_ev("agent", 1000 + i * 10, agent="g", action="budget") for i in range(5)])   # low
    sevs = [i["severity"] for i in detect.analyze(evs)]
    assert sevs == ["high", "low"]


def test_ignores_malformed_and_timeless_events():
    evs = [_ev("login", 1000 + i, ip="1.2.3.4") for i in range(9)] + \
          ["not a dict", {"type": "login", "ip": "1.2.3.4"}]            # 1 junk, 1 without ts
    assert detect.analyze(evs) == []                                    # still only 9 valid -> below threshold
