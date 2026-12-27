# OpenTelemetry tracing

Fortress can emit **OpenTelemetry spans for its gate decisions**, so platform engineers see — right inside
Datadog, Grafana Tempo, Honeycomb, or any OTLP backend — *why* a request was blocked or slow at the gate, in
line with the application's own spans.

**Off by default.** Enable with `OTEL_TRACES=1`. Optional dependency (`requirements-otel.txt`).

## What it emits

One span per request, named **`fortress.gate`** (`SERVER` kind), whose duration is the gate's decision latency
and whose attributes describe the decision:

| Attribute | Meaning |
|---|---|
| `fortress.verdict` | `allow` · `challenge` · `totp` · `webauthn` · `redirect` · `deny` |
| `http.response.status_code` | the status for a numeric deny (401/403/429/400/503) |
| `fortress.authenticated` | whether the request carried a valid session |
| `fortress.shadow` | whether the gate was in audit-only mode |
| `fortress.tenant` | the resolved tenant id (multi-tenant mode) |
| `http.request.method`, `url.path` | the request |

A `5xx` decision sets the span status to **ERROR**. If the caller sent a W3C **`traceparent`**, the span
**joins that distributed trace** — so Fortress's decision appears as part of the end-to-end request alongside the
upstream app's spans.

## Enable it

```bash
pip install -r requirements-otel.txt
export OTEL_TRACES=1
export OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318   # standard OTel env (OTLP/HTTP)
export OTEL_SERVICE_NAME=fortress                               # optional (default: fortress)
```

Export goes through the standard OTLP/HTTP exporter and a **batch processor**, so a slow or dead collector never
blocks or breaks a request — the whole tracing path is best-effort and fail-safe, like the SIEM exporter.
`selfcheck` reports `tracing: on|off`.

## Honest limits

- This first increment emits the **gate-decision span** (verdict + decision latency), joining an inbound trace
  when present. It does **not** yet wrap the entire upstream proxy in a parent span or inject context downstream
  to the app — so upstream spans chain under the caller's trace, not under Fortress's span. Full request-duration
  spans + downstream context injection, and spans for the forward-auth and WebSocket paths, are the natural next
  step (`docs/ROADMAP.md`, item 4).
- Metrics (Prometheus) and logs/SIEM remain the primary high-cardinality signals; tracing adds the per-request
  "why/when" view for the gate decision specifically.
