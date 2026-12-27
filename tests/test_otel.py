"""OpenTelemetry gate-decision spans. Uses an in-memory span exporter (no collector): emit a span for an allow
and a deny, assert the policy-decision attributes are present, that a blocked request records an error status for
5xx, that an inbound W3C traceparent is joined (same trace id), and that it's a no-op / never raises when off."""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)
pytest.importorskip("opentelemetry.sdk.trace")

from fortress import tracing as T   # noqa: E402
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter   # noqa: E402


@pytest.fixture
def spans(monkeypatch):
    exp = InMemorySpanExporter()
    monkeypatch.setattr(T, "OTEL", True)
    monkeypatch.setattr(T, "_tracer", None)
    monkeypatch.setattr(T, "_propagator", None)
    T._init_test(exp)
    return exp


def _scope(headers=None):
    return {"type": "http", "headers": [(k.encode(), v.encode()) for k, v in (headers or {}).items()]}


def test_allow_span_attributes(spans):
    T.record(_scope(), "GET", "/app/page", None, {"sid": "s1"}, 1)
    s = spans.get_finished_spans()
    assert len(s) == 1
    a = dict(s[0].attributes)
    assert s[0].name == "fortress.gate"
    assert a["fortress.verdict"] == "allow" and a["url.path"] == "/app/page"
    assert a["http.request.method"] == "GET" and a["fortress.authenticated"] is True


def test_deny_span_records_status_and_verdict(spans):
    T.record(_scope(), "POST", "/admin", (403, "Forbidden."), {}, 1)
    a = dict(spans.get_finished_spans()[0].attributes)
    assert a["fortress.verdict"] == "deny" and a["http.response.status_code"] == 403
    assert a["fortress.authenticated"] is False


def test_challenge_verdict_is_named(spans):
    T.record(_scope(), "GET", "/", ("challenge",), {}, 1)
    assert dict(spans.get_finished_spans()[0].attributes)["fortress.verdict"] == "challenge"


def test_5xx_sets_error_status(spans):
    from opentelemetry.trace import StatusCode
    T.record(_scope(), "GET", "/", (503, "Service unavailable."), {}, 1)
    assert spans.get_finished_spans()[0].status.status_code == StatusCode.ERROR


def test_joins_inbound_trace(spans):
    tid = "4bf92f3577b34da6a3ce929d0e0e4736"
    tp = "00-%s-00f067aa0ba902b7-01" % tid
    T.record(_scope({"traceparent": tp}), "GET", "/app", None, {"sid": "x"}, 1)
    span = spans.get_finished_spans()[0]
    assert format(span.context.trace_id, "032x") == tid    # same distributed trace as the caller


def test_disabled_is_noop(monkeypatch):
    monkeypatch.setattr(T, "OTEL", False)
    T.record(_scope(), "GET", "/", (403, "x"), {}, 1)       # must not raise and must emit nothing
    assert T.enabled() is False
