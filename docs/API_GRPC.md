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
services — exactly the "integrate, don't reinvent" approach in `docs/PLATFORM_ROADMAP` (Tier 2). For the very
common gRPC-*Web* case (browsers, and many service clients), Fortress fronts it directly today.
