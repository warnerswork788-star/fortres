"""The load-test harness itself: a short in-process (ASGI) run must complete and report sane, well-formed
metrics. This exercises the harness in CI without needing an external load tool or a real socket; it is NOT a
performance assertion (absolute numbers are machine-dependent and not gated)."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "loadtest-fortress-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from tools import loadtest   # noqa: E402


def test_asgi_run_reports_sane_metrics():
    from fortress.config import HEALTH
    rep = loadtest.run(asgi=True, duration=1.0, concurrency=8)      # default path: this mode's health route
    assert rep["path"] == HEALTH
    assert 200 <= rep["first_status"] < 400                          # the route exists: the run measured it
    assert rep["requests"] > 0
    assert rep["errors"] == 0
    assert rep["throughput_rps"] > 0
    assert 0.0 <= rep["error_rate"] <= 1.0
    la = rep["latency_ms"]
    assert la["p50"] <= la["p90"] <= la["p95"] <= la["p99"] <= la["max"]
    assert sum(rep["status"].values()) == rep["requests"]      # every served request is accounted for


def test_percentile_helper_edges():
    assert loadtest._percentile([], 0.5) == 0.0
    assert loadtest._percentile([1.0, 2.0, 3.0, 4.0], 0.5) in (2.0, 3.0)
    assert loadtest._percentile([5.0], 0.99) == 5.0


def test_programmatic_entry_requires_mode():
    import pytest
    with pytest.raises(ValueError):
        loadtest.run()           # neither --url nor --asgi


def test_warns_when_the_first_request_is_already_refused():
    # v31's sample hit a path that is not a route in default mode; the harness now says so instead of reporting it
    rep = loadtest.run(asgi=True, path="/not-a-route-in-any-mode", duration=0.3, concurrency=2)
    assert not 200 <= rep["first_status"] < 400
    assert "WARNING" in loadtest._format(rep, "asgi")
