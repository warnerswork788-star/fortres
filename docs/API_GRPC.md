# Fronting APIs, gRPC-Web and streaming services

Fortress isn't only for browser apps. In gateway mode it fronts **REST/JSON APIs, gRPC-Web services, Server-Sent
Events (SSE) and long-poll / server-streaming** endpoints — anything that rides HTTP/1.1 — with machine auth
instead of the human proof-of-work challenge.

## How non-browser clients authenticate

Give the client an **API key** (`X-Fortress-Key`). A request carrying a valid key is handled as a machine
client: it **bypasses the browser challenge** entirely and gets its own per-key rate limits and bans. Scope keys
to path prefixes with `API_KEY_PATHS` (e.g. `/api/,/grpc/`). mTLS and an established session also work; an API
path reached with no credential gets a terse `401`/`403`, **not** an HTML challenge page.

```bash
export UPSTREAM_URL=http://127.0.0.1:8080
python tools/fortress_admin.py new-key my-service        # prints API_KEYS=my-service=<hash> and the secret key
export API_KEYS='my-service=<hash>'
export API_KEY_PATHS='/api/,/grpc/'
```

## Streaming is not buffered

The gateway relays the upstream response **chunk by chunk** (`more_body`) as it arrives — it never waits for the
whole body. So **SSE, gRPC-Web server-streaming, chunked/transfer-encoded responses and long-poll work**: clients
see each event as the backend emits it. Verified in `tests/test_streaming_passthrough.py` (chunks spaced in time
arrive spread out through the gate, and a `application/grpc-web+proto` request/response passes through intact).

## What works, and what doesn't (honest)

| Protocol | Through Fortress (L7 ASGI gateway)? |
|---|---|
| REST / JSON over HTTP/1.1 | ✅ yes |
| **gRPC-Web** (unary + server-streaming) | ✅ yes — it rides HTTP/1.1; trailers travel in the body |
| Server-Sent Events / chunked / long-poll | ✅ yes — streamed unbuffered |
| WebSocket | ✅ yes (see the WebSocket relay) |
| **Native gRPC** (HTTP/2 with HTTP trailers, client/bidi streaming) | ❌ no — needs HTTP/2 end-to-end |
| **Raw TCP / arbitrary L4 + SNI routing** | ❌ no — that is layer 4, not an L7 HTTP gateway |

**Why the two ❌ rows:** Fortress is an **ASGI (HTTP/1.1) application**. Native gRPC needs HTTP/2 with real HTTP
trailers end-to-end, and raw TCP/SNI routing is a layer-4 concern — neither fits an L7 HTTP gateway, and bolting
a raw socket listener into the ASGI app would be a shallow, worse version of a real L4 proxy.

**The right pattern for those:** keep Fortress as the **L7 auth/verification layer** and pair it with a
layer-4/HTTP-2 proxy (Envoy, HAProxy, NGINX stream, or a cloud L4 load balancer) for native-gRPC/raw-TCP
services — exactly the "integrate, don't reinvent" approach in `docs/ROADMAP.md`. For the very
common gRPC-*Web* case (browsers, and many service clients), Fortress fronts it directly today.

## Per-stream abuse controls (SSE & gRPC-Web)

A streaming response stays open — an SSE `text/event-stream` or a gRPC `application/grpc*` body — holding an
upstream connection and a relay task for its whole life. That is a resource an abuser can exhaust: open many
streams and never close them, or wedge one open on a backend that stalls. WebSockets already have idle/rate/
per-session guards; `fortress/stream.py` brings the same discipline to SSE/gRPC responses (gateway mode):

| Knob | Default | Meaning |
|---|---|---|
| `STREAM_IDLE_TIMEOUT` | `300` | Seconds with **no bytes from the backend** before the stream is closed (`0` = off). |
| `STREAM_MAX_DURATION` | `0` | Hard wall-clock ceiling per stream, seconds (`0` = unlimited). |
| `STREAM_MAX_BYTES` | `0` | Most bytes relayed in a single stream (`0` = unlimited). |
| `STREAM_CONCURRENCY_MAX` | `0` | Most simultaneous SSE/gRPC streams **per identity** (session, else IP) on one worker; a client over the cap is refused with `429` **before** the body starts (`0` = off). |

The controls apply **only** to SSE/gRPC responses (detected by `Content-Type`), so ordinary downloads — even
slow, chunked ones — are never cut off. When a limit trips mid-stream the client sees a clean end-of-body, and
the upstream read is closed promptly; the relay task never hangs. `selfcheck` reports `stream_guard` (`on` when
any control is set). The concurrency counter is **per-worker and in-process** on purpose: a stream's relay task
lives in one worker, so that is where the resource is spent and where the cap protects (like `WS_PER_SESSION`).

**Honest scope.** These are resource/abuse limits on the *transport* of a stream, not semantic inspection of
gRPC messages or SSE events (Fortress does not parse protobuf frames). Native-gRPC-over-HTTP/2 still belongs
behind an H2 proxy as described above; these controls cover the gRPC-Web and SSE responses Fortress fronts today.
