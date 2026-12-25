"""The usage -> billing bridge (billing/usage_sync.py). Runs entirely offline with a fake Fortress client and a
fake reporter -- it never touches Stripe or a real gateway. Verifies the poll parses usage, mapped tenants are
reported with an idempotent action=set key, unmapped tenants are skipped (never billed), and one tenant's
failure doesn't stop the others."""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from billing import usage_sync  # noqa: E402


class _Resp:
    def __init__(self, status, payload=None, text=""):
        self.status_code = status
        self._payload = payload
        self.text = text

    def json(self):
        return self._payload


class _FakeClient:
    """Stand-in for httpx.Client: records the request and returns a canned response."""
    def __init__(self, resp):
        self._resp = resp
        self.calls = []

    def get(self, url, params=None, headers=None):
        self.calls.append((url, params, headers))
        return self._resp

    def close(self):
        pass


class _FakeReporter:
    def __init__(self, fail_for=()):
        self.reported = []
        self._fail_for = set(fail_for)

    def report(self, item_id, quantity, idempotency_key, timestamp):
        if item_id in self._fail_for:
            raise RuntimeError("boom")
        self.reported.append((item_id, quantity, idempotency_key, timestamp))
        return "ur_" + item_id


def test_fetch_usage_parses_payload():
    c = _FakeClient(_Resp(200, {"period": "month", "usage": {"a": 5, "b": 0}}))
    out = usage_sync.fetch_usage("https://gw.example.com", "tok", "month", client=c)
    assert out == {"a": 5, "b": 0}
    url, params, headers = c.calls[0]
    assert url.endswith("/.fortress/admin/usage")
    assert params == {"period": "month"} and headers["authorization"] == "Bearer tok"


def test_fetch_usage_raises_on_non_200():
    c = _FakeClient(_Resp(403, None, "Forbidden."))
    with pytest.raises(RuntimeError, match="usage poll failed"):
        usage_sync.fetch_usage("https://gw.example.com", "tok", client=c)


def test_sync_reports_mapped_skips_unmapped(monkeypatch):
    monkeypatch.setattr(usage_sync, "fetch_usage", lambda *a, **k: {"tenant-a": 100, "tenant-b": 7, "ghost": 9})
    rep = _FakeReporter()
    results = usage_sync.sync("https://gw", "tok", {"tenant-a": "si_A", "tenant-b": "si_B"}, rep,
                              period="month", timestamp=1_765_000_000)
    by = {r["tenant"]: r for r in results}
    assert by["tenant-a"]["status"] == "reported" and by["tenant-a"]["quantity"] == 100
    assert by["tenant-b"]["status"] == "reported"
    assert by["ghost"]["status"] == "skipped-unmapped"              # never billed a tenant we didn't map
    items = {c[0] for c in rep.reported}
    assert items == {"si_A", "si_B"}
    # idempotency key pins (period, bucket, tenant) so a re-run sets the same total, never double-bills
    keys = {c[0]: c[2] for c in rep.reported}
    assert keys["si_A"] == "fortress:month:202512:tenant-a"         # bucket from the fixed timestamp (UTC)


def test_sync_one_failure_does_not_stop_others(monkeypatch):
    monkeypatch.setattr(usage_sync, "fetch_usage", lambda *a, **k: {"t1": 1, "t2": 2})
    rep = _FakeReporter(fail_for={"si_1"})
    results = usage_sync.sync("https://gw", "tok", {"t1": "si_1", "t2": "si_2"}, rep, period="day")
    st = {r["tenant"]: r["status"] for r in results}
    assert st == {"t1": "error", "t2": "reported"}                  # t2 still billed despite t1 failing
    assert ("si_2", 2) == rep.reported[0][:2]


def test_load_map_validates(tmp_path):
    good = tmp_path / "m.json"
    good.write_text(json.dumps({"a": "si_a"}))
    assert usage_sync.load_map(str(good)) == {"a": "si_a"}
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"a": 123}))
    with pytest.raises(ValueError):
        usage_sync.load_map(str(bad))


def test_dry_run_reporter_makes_no_external_call(monkeypatch):
    monkeypatch.setattr(usage_sync, "fetch_usage", lambda *a, **k: {"a": 42})
    results = usage_sync.sync("https://gw", "tok", {"a": "si_a"}, usage_sync.DryRunReporter(), timestamp=1_765_000_000)
    assert results[0]["status"] == "reported" and results[0]["ref"] == "dry-run"
