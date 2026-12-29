# Front-door HTTP/2 & HTTP/3 hardening

Fortress is an **ASGI app served over HTTP/1.1** (uvicorn + the custom `GuardedH11Protocol` slowloris guard). It
does **not** terminate HTTP/2 or HTTP/3. In every supported deployment a **front door** does — nginx, Envoy, or
Istio (which runs on Envoy) — and that front door is where the H2/H3 *frame-level* mitigations belong:

- **HTTP/2 rapid reset (CVE-2023-44487)** — a flood of `HEADERS`+`RST_STREAM` that creates and cancels streams
  faster than concurrency limits alone catch. Mitigated by capping concurrent streams **and** recycling
  connections, plus a patched terminator binary.
- **CONTINUATION flood / HPACK bomb** — unbounded header frames/fields. Mitigated by header count/size limits.
- **HTTP/3 (QUIC) 0-RTT replay** — early-data requests are replayable. Only idempotent requests should be
  accepted at 0-RTT, or disable early data.

Re-implementing an H2/H3 stack inside Fortress would duplicate the terminator and add attack surface for no gain.
Instead Fortress ships a **conformance lint** so the required front-door settings are verified in review and CI:

```
python -m tools.h2_conformance [--type nginx|envoy|istio|auto] <config> [<config> ...]
```

REQUIRED findings fail the run (exit 1); RECOMMENDED findings warn (exit 0). It is a **configuration** lint — it
checks the directives are present with safe values; it cannot see the terminator's software **version**, so
patch nginx (≥ 1.25.3) / Envoy (≥ 1.26) for CVE-2023-44487 regardless. It ignores `#` comments, so a setting
named only in a comment does **not** count as present.

## Required settings

| Terminator | Required | Recommended |
|---|---|---|
| **nginx** | `http2_max_concurrent_streams` ≤ 128; `client_header_timeout`; `client_body_timeout` | `keepalive_requests`; `large_client_header_buffers`; for HTTP/3, review `ssl_early_data` (0-RTT replay) |
| **Envoy** | `http2_protocol_options.max_concurrent_streams` ≤ 128; `common_http_protocol_options.max_requests_per_connection` | `max_headers_count`; `stream_idle_timeout`/`request_timeout`; bootstrap `overload_manager` |
| **Istio** | an EnvoyFilter/Gateway applying the Envoy H2 limits above | bound proxy `concurrency` |

The shipped examples `examples/nginx.conf` and `examples/envoy.yaml` already pass the required checks, and CI
(`static` job) + a unit test (`tests/test_h2_conformance.py`) keep them that way.

## Honest scope

This lints **configuration**, not live behaviour, and it does not replace load-testing your edge. It encodes the
settings that close the known H2/H3 abuse classes for the three supported terminators; other terminators
(HAProxy, Caddy, cloud L7 LBs) expose equivalent knobs — apply the same principles (cap concurrent streams,
recycle connections, bound header memory, guard 0-RTT) and run the lint with `--type` closest to your config.

## JA4 header attestation (signed TLS fingerprint)

`JA4_HEADER` is only as trustworthy as whoever can set it. If a client can reach Fortress directly, or inject
headers through shared infra, it could spoof a browser-like JA4 to dodge the JA4↔UA friction check. Set
`JA4_ATTEST_KEY` (a shared secret) and have the **terminator sign** the fingerprint; Fortress ignores any JA4
whose signature is missing or wrong (`selfcheck: ja4_attest: on`).

**Header format:** `JA4_HEADER: <ja4>|<hex HMAC-SHA256(JA4_ATTEST_KEY, <ja4>)>`

**OpenResty / nginx (Lua):**
```lua
local ja4 = ...                          -- the JA4 you computed at the TLS layer
local sig = ngx.hmac_sha256(os.getenv("JA4_ATTEST_KEY"), ja4)   -- or resty.hmac
proxy_set_header X-JA4 (ja4 .. "|" .. to_hex(sig))
```
**Envoy (Lua filter):** compute `HMAC-SHA256(key, ja4)` and set `request_handle:headers():add("x-ja4", ja4.."|"..hex)`.

The signature covers only the JA4 string (not per-request state), which is enough to defeat header forgery/
injection — the realistic threat behind a terminator. For stronger binding, terminate TLS at a component that
passes attested metadata over mTLS. Without `JA4_ATTEST_KEY`, the header is trusted as-is (the terminator is
assumed to set it and strip client-supplied copies), which is the existing behaviour.
