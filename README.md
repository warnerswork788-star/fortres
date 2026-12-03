# fortres

A security gateway you can put in front of **any** website or API, whatever language it is written in, plus a
hardened FastAPI example app. It is also a hardened FastAPI web app: proof-of-work browser verification, signed sessions with CSRF protection,
rate limiting, temporary bans, honeypots, strict security headers, and a small notes API as an
example of a safe data layer. See the header of `fortress_app.py` for every security fix and the
known limits.

## Quick start

Requires Python 3.11+.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

export SERVER_SECRET=$(python -c "import secrets;print(secrets.token_hex(32))")
export ALLOWED_HOSTS=example.com          # your real hostname(s), comma-separated (required)
export TRUSTED_PROXIES=10.0.0.0/8        # only if behind a reverse proxy / CDN

uvicorn fortress_app:app --http fortress_app:GuardedH11Protocol --host 0.0.0.0 --port 8000 \
    --no-proxy-headers --no-server-header --timeout-keep-alive 5 --limit-concurrency 200
```

`--http fortress_app:GuardedH11Protocol` matters: it closes connections that don't send a complete request
within `HEADER_TIMEOUT` seconds and caps open connections per client IP (`CONN_PER_IP_MAX`), which stops
slow/idle-connection floods (slowloris) that would otherwise lock out every visitor. Request bodies that stall
for `BODY_TIMEOUT` seconds get 408. A large botnet can still exhaust connections; a CDN/reverse proxy in front
(Render, Cloudflare, nginx) absorbs that.

Then open `http://<host>:8000/`. Run it behind HTTPS in production (the session cookie is
`Secure` + `__Host-` prefixed). For plain-HTTP local testing only:

```bash
COOKIE_SECURE=false ALLOWED_HOSTS=127.0.0.1 SERVER_SECRET=$(python -c "import secrets;print(secrets.token_hex(32))") \
    uvicorn fortress_app:app --http fortress_app:GuardedH11Protocol --port 8000
```

## Protect any website (gateway mode)

Set `UPSTREAM_URL` to your existing app and run Fortress in front of it. Your app needs no code changes.

```bash
export SERVER_SECRET=$(python -c "import secrets;print(secrets.token_hex(32))")
export ALLOWED_HOSTS=example.com,www.example.com
export UPSTREAM_URL=http://127.0.0.1:3000          # where your app listens (Node, PHP, Java, Go, WordPress...)
export GATEWAY_SECRET=$(python -c "import secrets;print(secrets.token_hex(32))")   # optional, recommended
uvicorn fortress_app:app --http fortress_app:GuardedH11Protocol --host 0.0.0.0 --port 8000 \
    --no-proxy-headers --no-server-header --timeout-keep-alive 5 --limit-concurrency 200
```

What happens:

- A visitor without a session sees "Checking your browser" for about a second, then your page. Returning
  visitors go straight through. Scanners, scripts and bots that can't run the check never reach your app.
- Every request is checked first: bans, rate limits, honeypots, request smuggling, oversized or slow
  requests, attack patterns, Host spoofing, cross-site form posts (CSRF).
- Your app receives the real visitor address in `X-Forwarded-For`/`X-Real-IP` (fakes are removed),
  `X-Fortress-Verified: 1`, and, if you set `GATEWAY_SECRET`, `X-Fortress-Auth: <secret>`.

**Important:** your app must be reachable *only* through Fortress. Bind it to `127.0.0.1` or a private
network, or firewall it; then optionally reject requests whose `X-Fortress-Auth` header is not your secret.

| Variable | Default | Meaning |
|---|---|---|
| `UPSTREAM_URL` | — | Turns on gateway mode: the app to protect, e.g. `http://app:3000` |
| `GATEWAY_SECRET` | none | 32+ characters sent to your app as `X-Fortress-Auth` |
| `GATEWAY_OPEN_PATHS` | none | Comma-separated paths that skip the browser check (webhooks, public APIs), e.g. `/webhooks/stripe,/api/public/`. All other checks still apply |
| `GATEWAY_METHODS` | all common | Allowed methods (`GET,HEAD,POST,PUT,PATCH,DELETE,OPTIONS`) |
| `GATEWAY_MAX_BODY_BYTES` | `10485760` | Largest upload (10 MB) |
| `GATEWAY_TIMEOUT` | `60` | Seconds to wait for your app |
| `HONEYPOTS` | built-in list | Trap paths that ban on sight; override if one is a real page of yours |

The gate's own endpoints live under `/.fortress/` (health check: `/.fortress/healthz`).
Not supported yet: WebSockets.

## Docker

```bash
docker build -t fortres .
docker run -d -p 8000:8000 \
  -e SERVER_SECRET=<32+ random chars> -e ALLOWED_HOSTS=example.com \
  -e UPSTREAM_URL=http://your-app:3000 -v fortress-data:/data fortres
```

The image runs as an unprivileged user and keeps its state in `/data`. Put HTTPS in front of it (your load
balancer, Caddy, nginx or Cloudflare) and set `TRUSTED_PROXIES` to that proxy's address range.
`docker-compose.example.yml` shows Fortress in front of an app that has no public port.
Without `UPSTREAM_URL` the container runs the built-in example app.

## Deploy on Render

This repository includes a `render.yaml` Blueprint.

1. On render.com: **New** → **Blueprint** → pick this repository → **Apply**.
2. Render generates `SERVER_SECRET` and sets up the proxy settings for you. When it asks for
   `ALLOWED_HOSTS`, leave it empty (your `*.onrender.com` address is always allowed automatically),
   or enter extra names such as your custom domain, comma-separated.
3. Open the address Render shows. "Verifying browser…" should change to "Verified."

Notes: the free plan sleeps when idle (first visit takes ~30–60 s) and its disk is temporary, so saved
notes are lost on restart or redeploy. For permanent notes, use a paid plan with a persistent disk and
set `FORTRESS_DATA_DIR` to its mount path. Every push to `main` redeploys automatically.

After a deploy, open **Logs** and look for the line `client-ip check: ... chosen=visitor`. That confirms each
visitor gets their own bans and limits. If it says `chosen=cloudflare-edge`, tell whoever maintains this app.

## Accounts, logout and bans

- **Logout:** `POST /security/logout` (with the `X-CSRF-Token` header) revokes the session on the server
  immediately; the page has a "Log out" button.
- **Wrongful bans:** a banned IP can still open the page; the browser then solves a harder proof-of-work
  (a few seconds) to get a new session. Limited to `APPEAL_MAX` (10) per IP per hour.

## Several workers or servers

| Setup | Setting |
|---|---|
| One or several workers, one machine | default (`STORE=sqlite`, nothing to set) |
| Several machines | `STORE=redis` + `REDIS_URL=redis://...` (and `pip install redis`) |

## Important settings

| Variable | Default | Meaning |
|---|---|---|
| `SERVER_SECRET` | — (required) | 32+ random characters; rotating it logs everyone out |
| `ALLOWED_HOSTS` | — (required) | Accepted `Host` names; `*` disables the check |
| `TRUSTED_PROXIES` | none | CIDRs of your proxies; only then is `X-Forwarded-For` used |
| `COOKIE_SECURE` | `true` | `false` only for plain-HTTP development |
| `FAIL_OPEN` | `false` | Keep serving if the store (Redis) is down |
| `FORTRESS_DATA_DIR` | `~/.local/share/fortress` | Owner-only folder for SQLite files |
| `POW_BITS` | `16` | Proof-of-work difficulty (leading zero bits) |
| `RATE_LIMIT_MAX` / `RATE_LIMIT_WINDOW` | `60` / `10` | Requests per window per IP |
| `HEADER_TIMEOUT` / `BODY_TIMEOUT` | `10` / `10` | Seconds allowed for request headers / between body chunks |
| `CONN_PER_IP_MAX` | `32` | Open connections per client IP (trusted proxies exempt) |
| `APPEAL_MAX` | `10` | Re-verifications per banned IP per hour |
| `TRUST_CLOUDFLARE` | `true` | Tell visitors apart when Cloudflare sits in front of your proxy (Render does); safe to leave on |
| `SESSION_TTL` / `SESSION_RATE_MAX` | `1800` / `120` (gateway: `28800` / `1200`) | Session lifetime (s) / requests per session per minute |
| `STORE` | `sqlite` | `sqlite` (default, any number of workers on one machine), `redis`, or `memory` (one worker) |

The full list is in the docstring at the top of `fortress_app.py`.

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q                       # memory store
TEST_STORE=sqlite pytest -q     # sqlite store
```

### Fuzzing, static analysis and dependency audit

```bash
pip install -r requirements-dev.txt bandit pip-audit
HYPOTHESIS_PROFILE=deep pytest -q tests/test_fuzz.py   # 20,000 random inputs per parser
bandit -r fortress_app.py                             # static security analysis
pip-audit -r requirements.txt                         # known vulnerabilities in dependencies
```

Dependencies in `requirements.txt` are pinned to audited, tested versions. The slowloris protection relies on
uvicorn internals: re-run the attack harness before upgrading uvicorn (the app also logs an error at startup
if the internals it needs are missing).

### Attack harness

`attacks/run_attacks.py` starts the real server and runs 400+ attacks against it over HTTP and raw
sockets (session forgery, CSRF, proof-of-work bypass, replay races, ban evasion, request smuggling,
slowloris, injection, header policy, overload, proxy/Cloudflare address spoofing, and 36 attacks on gateway mode). Each attack passes when the app defends correctly.

```bash
python attacks/run_attacks.py            # memory + sqlite stores (~10 minutes)
```

## Disclaimer

Defense in depth, not a guarantee. For a system that matters, also get a professional
penetration test.
