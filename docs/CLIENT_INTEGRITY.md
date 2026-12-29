# Browser client-integrity signals (optional)

`CLIENT_INTEGRITY=1` turns on a lightweight, **heuristic** bot/headless check. Fortress serves a tiny collector
at `<SEC>/ci.js`; browsers run it and POST passive automation tells to `<SEC>/ci`. Fortress scores them and, for a
likely-automation verdict, **raises challenge friction** (a harder proof-of-work) for that client's
*unauthenticated* requests — exactly like the JA4↔UA check, and **never a hard block**.

## Signals (all passive, collected client-side)
`navigator.webdriver`; a **software WebGL** renderer (SwiftShader / llvmpipe / Mesa offscreen); a `HeadlessChrome`
UA token; no plugins **and** no languages; a zero-size outer window; a Chrome UA with no `window.chrome`; zero
`hardwareConcurrency`. Each adds points; at/above `CLIENT_INTEGRITY_BOT_SCORE` (default 50) the client is flagged
`bot` for `CLIENT_INTEGRITY_TTL` seconds (default 1800). `selfcheck` reports `client_integrity`.

## Add the collector to your pages
```html
<script src="/.fortress/ci.js" async></script>
```

## Trust model (read this)
This is **advisory and heuristic** — a determined attacker can forge a clean blob. It is deliberately designed so
that:
- it **only ever adds friction**, never removes any other defence;
- forging *clean* signals merely avoids the extra puzzle — every other gate (rate limits, bans, PoW, JA4↔UA,
  honeypots) still applies;
- forging *bad* signals only hurts the sender;
- the server **never tells the client its verdict** (the `/ci` response is always `{"ok":true}`), so the response
  can't be used to tune evasion.

So it raises the cost of cheap headless automation without being a single point of failure. It is **not** a
CAPTCHA and not a substitute for the PoW/rate/ban layers; it feeds them.

## Config
| env | default | meaning |
|-----|---------|---------|
| `CLIENT_INTEGRITY` | off | enable the collector, endpoint and friction |
| `CLIENT_INTEGRITY_BOT_SCORE` | 50 | score at/above which a client is flagged `bot` |
| `CLIENT_INTEGRITY_TTL` | 1800 | how long (s) a bot verdict raises friction |

**Verified:** the shipped collector is run in **real headless Chromium** in the test suite (`tests/test_client_integrity.py`
+ `tests/ci_collect.js`) and the resulting real-browser blob scores as `bot`; the pure scorer and the store
round-trip are unit-tested; a real human-Chrome blob scores `ok`.
