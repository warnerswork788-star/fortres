# fortres

A hardened FastAPI web app: proof-of-work browser verification, signed sessions with CSRF protection,
rate limiting, temporary bans, honeypots, strict security headers, and a small notes API as an
example of a safe data layer. See the header of `fortress_app.py` for every security fix and the
known limits.

## Quick start

Requires Python 3.9+.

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

## Several workers or servers

| Setup | Setting |
|---|---|
| One worker | default (`STORE=memory`) |
| Several workers, one machine | `STORE=sqlite` |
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

The full list is in the docstring at the top of `fortress_app.py`.

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q                       # memory store
TEST_STORE=sqlite pytest -q     # sqlite store
```

### Attack harness

`attacks/run_attacks.py` starts the real server and runs 160+ attacks against it over HTTP and raw
sockets (session forgery, CSRF, proof-of-work bypass, replay races, ban evasion, request smuggling,
slowloris, injection, header policy, overload). Each attack passes when the app defends correctly.

```bash
python attacks/run_attacks.py            # memory + sqlite stores (~10 minutes)
```

## Disclaimer

Defense in depth, not a guarantee. For a system that matters, also get a professional
penetration test.
