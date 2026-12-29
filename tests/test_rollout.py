"""Canary / auto-rollback control logic (tools/rollout.py): metrics parsing, the health verdict, and the watch
loop rolling back on the first breach."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tools import rollout as R   # noqa: E402


def _metrics(total_200=0, s403=0, s502=0, store_err=0):
    lines = ["# HELP fortress_requests_total x", "# TYPE fortress_requests_total counter"]
    if total_200:
        lines.append('fortress_requests_total{outcome="allowed",status="200"} %d' % total_200)
    if s403:
        lines.append('fortress_requests_total{outcome="refused",status="403"} %d' % s403)
    if s502:
        lines.append('fortress_requests_total{outcome="refused",status="502"} %d' % s502)
    lines.append("fortress_store_errors_total %d" % store_err)
    return "\n".join(lines) + "\n"


def test_parse_and_snapshot():
    snap = R.snapshot(_metrics(total_200=1000, s403=10, s502=5, store_err=2))
    assert snap == {"total": 1015, "http_5xx": 5, "denied": 10, "store_err": 2}


def test_verdict_healthy():
    base = R.snapshot(_metrics(total_200=1000, s403=10))
    cur = R.snapshot(_metrics(total_200=1500, s403=15))     # +500 reqs, +0 5xx, deny steady
    ok, why = R.verdict(base, cur)
    assert ok, why


def test_verdict_rolls_back_on_5xx_spike():
    base = R.snapshot(_metrics(total_200=1000))
    cur = R.snapshot(_metrics(total_200=1100, s502=40))     # +140 reqs, 40 are 5xx (~29%)
    ok, why = R.verdict(base, cur)
    assert not ok and "5xx rate" in why


def test_verdict_rolls_back_on_store_errors():
    base = R.snapshot(_metrics(total_200=1000, store_err=0))
    cur = R.snapshot(_metrics(total_200=1200, store_err=3))
    ok, why = R.verdict(base, cur)
    assert not ok and "store" in why


def test_verdict_deny_spike():
    base = R.snapshot(_metrics(total_200=1000, s403=10))     # baseline deny rate ~1%
    cur = R.snapshot(_metrics(total_200=1100, s403=110))     # +200 reqs, +100 denies = 50% (>3x)
    ok, why = R.verdict(base, cur)
    assert not ok and "deny" in why


def test_verdict_quiet_window_not_judged():
    base = R.snapshot(_metrics(total_200=1000))
    cur = R.snapshot(_metrics(total_200=1005, s502=2))       # only 7 new reqs -> below min_requests
    ok, why = R.verdict(base, cur)
    assert ok and "insufficient traffic" in why


def test_watch_rolls_back_at_first_breach():
    # baseline, then a healthy poll, then a 5xx spike -> rollback
    feeds = iter([_metrics(total_200=1000),                 # baseline
                  _metrics(total_200=1200),                 # poll 1: healthy
                  _metrics(total_200=1300, s502=60)])        # poll 2: spike
    clk = [0.0]
    ok, why = R.watch(lambda: next(feeds), window=60, poll=5,
                      _clock=lambda: clk[0], _sleep=lambda s: clk.__setitem__(0, clk[0] + 10))
    assert not ok and "5xx rate" in why


def test_watch_passes_when_healthy():
    feeds = iter([_metrics(total_200=1000)] + [_metrics(total_200=1000 + 300 * i) for i in range(1, 20)])
    clk = [0.0]
    ok, why = R.watch(lambda: next(feeds, _metrics(total_200=9000)), window=30, poll=5,
                      _clock=lambda: clk[0], _sleep=lambda s: clk.__setitem__(0, clk[0] + 10))
    assert ok, why
