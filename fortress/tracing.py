"""OpenTelemetry tracing (optional).

When ``OTEL_TRACES=1`` Fortress emits one span per request -- ``fortress.gate`` -- that records the gate's
**decision** (verdict, HTTP status, tenant, shadow/enforce, authenticated) and its latency, and **joins the
caller's distributed trace** when a W3C ``traceparent`` header is present. The result: in Datadog / Grafana Tempo
/ Honeycomb you can see exactly why a request was blocked or slow *at the gate*, in line with the app's own spans.

Design: a single synchronous ``record()`` emits the span (with an explicit start time captured before the gate
ran, so the span's duration is the real decision latency). There is no span kept open across the proxy, so there
is no lifecycle to leak. Export is via the standard OTLP/HTTP exporter and a batch processor, so a dead collector
never blocks or breaks a request. Everything is wrapped: tracing must never affect traffic. OFF by default;
optional dependency (``requirements-otel.txt``). The `_init_test` hook lets the test suite capture spans in
memory without a collector.
"""
import logging

from .config import OTEL, OTEL_ENDPOINT, OTEL_SERVICE, SHADOW_MODE
from . import redact as _redact

log = logging.getLogger("fortress.tracing")
_tracer = None
_propagator = None


def enabled():
    return bool(OTEL)


def _init():
    global _tracer, _propagator
    if _tracer is not None:
        return _tracer
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
    provider = TracerProvider(resource=Resource.create({"service.name": OTEL_SERVICE}))
    exporter = OTLPSpanExporter(endpoint=OTEL_ENDPOINT) if OTEL_ENDPOINT else OTLPSpanExporter()
    provider.add_span_processor(BatchSpanProcessor(exporter))
    _tracer = provider.get_tracer("fortress")
    _propagator = TraceContextTextMapPropagator()
    return _tracer


def _init_test(exporter):
    """Test hook: route spans to an in-memory exporter (SimpleSpanProcessor) instead of a collector."""
    global _tracer, _propagator
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    _tracer = provider.get_tracer("fortress-test")
    _propagator = TraceContextTextMapPropagator()


def record(scope, method, path, verdict, ctx, start_ns):
    """Emit the gate-decision span. No-op unless OTEL is on; never raises (tracing must not affect traffic)."""
    if not OTEL:
        return
    try:
        from opentelemetry.trace import SpanKind, Status, StatusCode
        tracer = _init()
        carrier = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
        parent = _propagator.extract(carrier)              # join the caller's trace if it sent traceparent
        span = tracer.start_span("fortress.gate", context=parent, kind=SpanKind.SERVER, start_time=start_ns)
        code = verdict[0] if verdict else None
        if code is None:
            vd, status = "allow", None
        elif isinstance(code, str):                        # challenge / totp / webauthn / redirect
            vd, status = code, None
        else:                                              # numeric: 401/403/429/400/503...
            vd, status = "deny", code
        span.set_attribute("http.request.method", str(method)[:16])
        span.set_attribute("url.path", _redact.text(str(path))[:1024])   # drop tokens/codes in the query string
        span.set_attribute("fortress.verdict", vd)
        span.set_attribute("fortress.shadow", bool(SHADOW_MODE))
        span.set_attribute("fortress.authenticated", bool(ctx.get("sid")))
        if isinstance(status, int):
            span.set_attribute("http.response.status_code", status)
        try:
            from . import tenancy
            t = tenancy.current()
            if t is not None:
                span.set_attribute("fortress.tenant", t.id)
        except Exception as _e:   # noqa: BLE001 - tenant tag is best-effort; never skip ending the span
            log.debug("otel tenant tag skipped (%s)", type(_e).__name__)
        if isinstance(status, int) and status >= 500:
            span.set_status(Status(StatusCode.ERROR, "gate %s" % status))
        span.end()
    except Exception as e:   # noqa: BLE001 - a tracing failure must never affect the request path
        log.debug("otel span skipped (%s)", type(e).__name__)
