# fortres

A hardened FastAPI web app: proof-of-work browser verification, signed sessions with CSRF protection,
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
| `SESSION_TTL` | `1800` | Session lifetime (seconds) |
| `POW_BITS` | `16` | Proof-of-work difficulty (leading zero bits) |
| `RATE_LIMIT_MAX` / `RATE_LIMIT_WINDOW` | `60` / `10` | Requests per window per IP |
| `HEADER_TIMEOUT` / `BODY_TIMEOUT` | `10` / `10` | Seconds allowed for request headers / between body chunks |
| `CONN_PER_IP_MAX` | `32` | Open connections per client IP (trusted proxies exempt) |
| `APPEAL_MAX` | `10` | Re-verifications per banned IP per hour |
| `TRUST_CLOUDFLARE` | `true` | Tell visitors apart when Cloudflare sits in front of your proxy (Render does); safe to leave on |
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

`attacks/run_attacks.py` starts the real server and runs 350+ attacks against it over HTTP and raw
sockets (session forgery, CSRF, proof-of-work bypass, replay races, ban evasion, request smuggling,
slowloris, injection, header policy, overload, proxy/Cloudflare address spoofing). Each attack passes when the app defends correctly.

```bash
python attacks/run_attacks.py            # memory + sqlite stores (~10 minutes)
```

## Disclaimer

Defense in depth, not a guarantee. For a system that matters, also get a professional
penetration test.
