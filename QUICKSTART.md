# Fortress: install and use

Fortress stands in front of a website or web app. It checks every visitor before your app sees them. It stops
bots, scanners, scrapers, AI browsing agents, floods and common web attacks, and real people get through.

You need about 15 minutes. Pick **one** of the four ways below. Not sure which? Use **A (Docker)**: it works for
an app written in any language.

> **What Fortress covers:** web traffic (HTTP and WebSockets) to your app. It does not replace keeping your app,
> server and passwords secure, and it doesn't protect SSH, databases or email.

---

## Before you start: make two secrets

Fortress needs two long random values. Run this twice (any machine with Python 3) and save each result somewhere private, such as a
password manager:

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

- the first is your **SERVER_SECRET** (it signs visitor sessions);
- the second is your **GATEWAY_SECRET** (it proves to your app that a request came through Fortress).

Never put them in chat, email, tickets or a git repository. If one leaks, make a new one and restart Fortress.

---

## A. Docker, in front of any app (recommended)

You need Docker with Docker Compose. You don't need to download or build the code: Fortress is published as a
signed image that runs on both x86-64 and ARM (arm64) servers.

1. Download the ready-made setup into a new folder:
   ```bash
   mkdir fortress && cd fortress
   curl -fsSLo docker-compose.yml https://raw.githubusercontent.com/warnerswork788-star/fortres/main/docker-compose.release.yml
   ```
   It runs the image pinned to its exact fingerprint, so it can never change underneath you:
   `ghcr.io/warnerswork788-star/fortres@sha256:19fd7073e59ce4cf630fac133ace46d16048efe6d100347cd4dee1cab5ce1ed5`.
2. (Optional) check that the image was built by this repository's release workflow:
   ```bash
   cosign verify ghcr.io/warnerswork788-star/fortres@sha256:19fd7073e59ce4cf630fac133ace46d16048efe6d100347cd4dee1cab5ce1ed5 \
     --certificate-identity-regexp '^https://github.com/warnerswork788-star/fortres/.github/workflows/release.yml@refs/tags/v' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com
   ```
3. Edit `docker-compose.yml`:
   - under `app:`, replace `image: nginxdemos/hello` with your app's image. Keep it **without** a `ports:` line, so
     the internet can only reach it through Fortress;
   - set `UPSTREAM_URL` to your app's internal address, e.g. `http://app:3000`;
   - set `ALLOWED_HOSTS` to your domain names, e.g. `example.com,www.example.com`;
   - recommended: remove the `#` in front of `LOGIN_PATHS` and set it to the path your sign-in form posts to (e.g.
     `/login`), so password guessing is limited per account; and in front of `BLOCKLIST_URLS: spamhaus-drop`, so
     known-bad networks are refused.

   `TRUSTED_PROXIES` is already set to Docker's internal network, which is where your HTTPS proxy's requests come
   from. Keep it: without it every visitor looks like the same address, so banning one attacker would lock
   everyone out.
4. Start it, with your two secrets:
   ```bash
   SERVER_SECRET=your-first-secret GATEWAY_SECRET=your-second-secret docker compose up -d
   ```
5. Put HTTPS in front of port 8000 on the same machine (Caddy is the simplest: `caddy reverse-proxy --from
   example.com --to 127.0.0.1:8000`), or use your load balancer or Cloudflare.
6. Make your app refuse requests that lack the `X-Fortress-Auth: <GATEWAY_SECRET>` header. README.md has
   one-line examples for Node, Python, PHP and others under "Make sure nobody can go around Fortress".

---

## B. Without Docker (Linux or macOS, Python 3.11+)

```bash
git clone --branch v26 https://github.com/warnerswork788-star/fortres && cd fortres
python3 -m venv .venv
.venv/bin/pip install --require-hashes --no-deps -r requirements.lock

export SERVER_SECRET=your-first-secret
export GATEWAY_SECRET=your-second-secret
export ALLOWED_HOSTS=example.com                 # your domain names, comma-separated
export UPSTREAM_URL=http://127.0.0.1:3000        # where your app listens (only on 127.0.0.1)

.venv/bin/uvicorn fortress_app:app --http fortress_app:GuardedH11Protocol --host 127.0.0.1 --port 8000 \
  --no-proxy-headers --no-server-header --timeout-keep-alive 5 --limit-concurrency 200 --ws-max-size 1048576
```

Then put HTTPS in front of port 8000 (step A5) and add the header check to your app (step A6). With the HTTPS
proxy on the same machine, also `export TRUSTED_PROXIES=127.0.0.1` before starting. **Don't skip this:** without it
every visitor looks like the same address, so banning one attacker would lock everyone out.

On Windows, use A (Docker Desktop) or run these commands inside WSL.

---

## C. You already run nginx, Traefik, Caddy, Envoy, HAProxy, Apache or Kubernetes

Keep your proxy. It asks Fortress about each request before passing it on, the way nginx's `auth_request` works.
Run Fortress as in B but with `FORWARD_AUTH` instead of `UPSTREAM_URL`:

| You use | Set | Copy the config from |
|---|---|---|
| nginx or HAProxy | `FORWARD_AUTH=nginx` | `examples/nginx.conf`, `examples/haproxy/` |
| Traefik | `FORWARD_AUTH=traefik` | `examples/traefik.yml` |
| Caddy | `FORWARD_AUTH=caddy` | `examples/Caddyfile` |
| Envoy or Istio | `FORWARD_AUTH=envoy` | `examples/envoy.yaml` |
| Kubernetes | the Helm chart | `charts/fortress` (`helm install fortress charts/fortress ...`) |

Also set `TRUSTED_PROXIES` to your proxy's address, e.g. `TRUSTED_PROXIES=127.0.0.1`. Apache goes in front
of way B (gateway mode): use `examples/apache.conf`.
`BLOCKLIST_URLS` works in this mode too. Sign-in protection (`LOGIN_PATHS`) needs Fortress to see your app's
answers, so it works only in ways A and B.

---

## D. Inside your app (no proxy at all)

Run Fortress next to your app as in B, with `FORWARD_AUTH=nginx TRUSTED_PROXIES=127.0.0.1` instead of
`UPSTREAM_URL`. Then add the middleware for your language as the **first** thing that handles requests:

| Language | Install | Use |
|---|---|---|
| Python | `pip install "git+https://github.com/warnerswork788-star/fortres#subdirectory=integrations"` | `from fortress_middleware import FortressASGI` then `app = FortressASGI(app)` (Flask: `FortressWSGI`) |
| Node | copy `integrations/fortress.js` | `app.use(require('./fortress')({ url: 'http://127.0.0.1:8000' }))` |
| Go | `go get github.com/warnerswork788-star/fortres/integrations/go@main` | `guard, _ := fortress.New(fortress.Options{URL: "http://127.0.0.1:8000"})` then wrap your handler: `guard(router)` |
| PHP | copy `integrations/fortress.php` | first lines of `index.php`: `require __DIR__.'/fortress.php'; fortress_guard(['url' => 'http://127.0.0.1:8000']);` |
| Ruby (Rack, Rails) | copy `integrations/fortress_rack.rb` | `use FortressRack, url: 'http://127.0.0.1:8000'` |
| Java (Servlet, Spring Boot 3) | `mvn -f integrations/java/pom.xml install` | register `fortress.FortressFilter` first (README.md has the Spring example) |

---

## Check that it works

1. **A bot gets stopped.** `curl -H "Accept: text/html" https://example.com/` answers `401` with the "Checking your
   browser" page, not your app.
2. **A person gets through.** Open the site in your normal browser: a short "Verifying browser…" step, then your app.
3. **Scanners get banned.** `curl https://example.com/.env` answers `404`, and Fortress's log shows `temporary ban`.
   Your own address is now banned for an hour. Test this from a machine you don't need, or restart with a fresh
   data folder afterwards.


---

## Try your settings safely first (shadow mode)

Before you turn on the stricter protections (a new policy, proof-of-work, the AI-scraper trap, tighter rate
limits), you can see **what Fortress _would_ do without actually blocking anyone**:

- **Live canary:** set `SHADOW_MODE=true`. Fortress evaluates every request and logs `shadow: would block ...`
  (with secrets/PII redacted) and a `fortress_shadow_allowed_total` metric, but lets the request through. Safety
  refusals (malformed/smuggling, store-down) are still enforced. Turn it off to actually protect the app.
- **Offline replay:** run a captured request log through the gate with your candidate settings and get a
  per-request "would allow / would block / would step-up" report, without touching your real backend:

  ```bash
  SERVER_SECRET=... <your candidate settings> python tools/shadow_replay.py capture.jsonl
  ```

  Each capture line is `{"method","path","headers","ip"}` or a bare `GET /path`. Great for deciding whether a new
  rule is too aggressive before you ship it.

## Must-do checklist before going live

- [ ] Your app can only be reached through Fortress: no public port, or bound to `127.0.0.1`.
- [ ] Your app refuses requests without the right `X-Fortress-Auth` header (`GATEWAY_SECRET`).
- [ ] HTTPS is in front of Fortress. Don't set `COOKIE_SECURE=false` outside local testing.
- [ ] `ALLOWED_HOSTS` lists exactly your domain names.
- [ ] `TRUSTED_PROXIES` is set to your own proxy or load balancer (and never a whole public range). After
      going live, Fortress's log shows `client-ip check: ... chosen=visitor` when it sees real visitor addresses.
- [ ] Running more than one copy of Fortress, or on a host that wipes its disk on restart? Use Redis
      (`STORE=redis`, `REDIS_URL=...`) so bans are shared and kept.
- [ ] Recommended: `LOGIN_PATHS` set to your sign-in path (gateway mode) and `BLOCKLIST_URLS=spamhaus-drop`.
- [ ] Optional but recommended: alerts (`ALERT_WEBHOOK_URL`) and metrics (`METRICS_TOKEN`). See README.md.
- [ ] Security patches: the image is rebuilt weekly on the newest base image as `ghcr.io/warnerswork788-star/fortres:vN`
      (signed). Follow that tag to get patches automatically, or update the pinned digest yourself. See README.md,
      "Supply chain".

---

## Common questions

- **"I get the check page forever on http://localhost".** Locally, without HTTPS, set `COOKIE_SECURE=false`.
- **"My automated tests are refused".** Fortress refuses automated (headless or WebDriver) browsers on purpose; that's how it stops AI
  browsing agents. For your own test environment only, set `ALLOW_AUTOMATION=true`.
- **"Search engines?"** Verified Google, Bing and others are let through to read pages; fakes are refused.
- **"Webhooks or a public API can't solve the check".** List those paths in `GATEWAY_OPEN_PATHS`, e.g.
  `/webhooks/stripe,/api/public/`. Every other check still applies to them.
- **"Someone was banned by mistake".** Their browser can still solve a harder check to recover, or use the admin
  tool (`ADMIN_TOKEN`, `tools/fortress_admin.py`) to unban them.

Every setting is described in **README.md**. Found a security problem in Fortress? Report it privately; see
**SECURITY.md**. License: Apache-2.0 (**LICENSE**).
