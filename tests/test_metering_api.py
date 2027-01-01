"""Usage-metering API (fortress/metering.py arbitrary metrics + fortress/usage_api.py ingestion): record a
tenant's own business metrics, read them back isolated per tenant, and price them into a billing export."""
import asyncio
import json
import os
import secrets
import sys

os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
os.environ.setdefault("TEST_STORE", "memory")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fortress import metering, tenancy   # noqa: E402
from fortress import usage_api            # noqa: E402

DOC = json.dumps([
    {"id": "acme", "hostnames": ["acme.example.com"], "secret": "acme-primary-secret-key-0123456789ab"},
    {"id": "globex", "hostnames": ["globex.example.com"], "secret": "globex-primary-secret-key-0123456789"},
])


def _reg():
    by_id, by_host = tenancy._parse(DOC)
    return tenancy.Registry(by_id, by_host)


def _m():
    return "tokens_" + secrets.token_hex(4)          # unique metric per test -> counts start at 0


def test_record_and_read_isolated_per_tenant():
    r, metric = _reg(), _m()

    async def go():
        tok = tenancy.use(r.get("acme"))
        try:
            assert await metering.record(metric, 1500) == 1500
            assert await metering.record(metric, 500) == 2000          # accumulates
            assert await metering.usage_of(metric, "day") == 2000
        finally:
            tenancy.reset(tok)
        tok = tenancy.use(r.get("globex"))
        try:
            assert await metering.usage_of(metric, "day") == 0          # other tenant is isolated
        finally:
            tenancy.reset(tok)
    asyncio.new_event_loop().run_until_complete(go())


def test_invalid_metric_is_a_noop():
    r = _reg()

    async def go():
        tok = tenancy.use(r.get("acme"))
        try:
            assert await metering.record("bad:metric", 5) == 0          # ':' rejected
            assert await metering.record("ok", 0) == 0                  # qty < 1
        finally:
            tenancy.reset(tok)
    asyncio.new_event_loop().run_until_complete(go())


def test_cost_against_rate_card():
    assert metering.cost({"tokens": 1000, "req": 50}, {"tokens": 0.002, "req": 0.01}) == 2.5
    assert metering.cost({"unpriced": 999}, {"tokens": 1.0}) == 0.0


def test_billing_export_costs_each_tenant():
    r, metric = _reg(), _m()

    async def go():
        for tid, qty in (("acme", 1000), ("globex", 4000)):
            tok = tenancy.use(r.get(tid))
            try:
                await metering.record(metric, qty)
            finally:
                tenancy.reset(tok)
        rows = await metering.billing(r, "day", {metric: 0.001}, extra_metrics=[metric])
        assert rows["acme"]["usage"][metric] == 1000 and rows["acme"]["cost"] == 1.0
        assert rows["globex"]["usage"][metric] == 4000 and rows["globex"]["cost"] == 4.0
    asyncio.new_event_loop().run_until_complete(go())


# ---- ingestion handler ----
def _call(body, monkeypatch, registry):
    monkeypatch.setattr(usage_api, "MULTI_TENANT", True)
    monkeypatch.setattr(tenancy, "registry", registry, raising=False)
    scope = {"type": "http", "path": "/x", "method": "POST", "headers": []}
    sent = []

    async def receive():
        return {"type": "http.request", "body": json.dumps(body).encode(), "more_body": False}

    async def send(m):
        sent.append(m)

    asyncio.new_event_loop().run_until_complete(usage_api.meter(scope, receive, send))
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    data = json.loads(b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body") or b"{}")
    return status, data


def test_ingestion_records_for_named_tenant(monkeypatch):
    r, metric = _reg(), _m()
    st, d = _call({"tenant": "acme", "metric": metric, "quantity": 7}, monkeypatch, r)
    assert st == 200 and d["ok"] is True and d["daily_total"] == 7 and d["tenant"] == "acme"


def test_ingestion_rejects_unknown_tenant_and_bad_input(monkeypatch):
    r = _reg()
    assert _call({"tenant": "nope", "metric": "tokens"}, monkeypatch, r)[0] == 404
    assert _call({"tenant": "acme", "metric": "bad:metric"}, monkeypatch, r)[0] == 400
    assert _call({"metric": "tokens"}, monkeypatch, r)[0] == 400           # missing tenant


def test_ingestion_requires_multi_tenant(monkeypatch):
    monkeypatch.setattr(usage_api, "MULTI_TENANT", False)
    scope = {"type": "http", "path": "/x", "method": "POST", "headers": []}
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"{}", "more_body": False}

    async def send(m):
        sent.append(m)

    asyncio.new_event_loop().run_until_complete(usage_api.meter(scope, receive, send))
    assert next(m["status"] for m in sent if m["type"] == "http.response.start") == 409
