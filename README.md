# fortres

A security gateway you can put in front of **any** website or API, whatever language it is written in. It also includes a
hardened FastAPI example app: proof-of-work browser verification, signed sessions with CSRF protection,
rate limiting, temporary bans, honeypots, strict security headers, and a small notes API as an
example of a safe data layer. See the header of `fortress_app.py` for every security fix and the
known limits.

**Installing Fortress to protect your own app?** Follow [QUICKSTART.md](QUICKSTART.md): a 15-minute guide that
uses the signed release image.

### What's in this repo (core vs. lab)

The tree is large because the test/assurance lab is extensive. To evaluate the actual gateway, you only need the
first group:

| The product | |
|---|---|
| `fortress/` | the gateway: the request `middleware`, `gateway` proxy, auth (`oidc`/`dpop`/`cae`/`totp`/`webauthn`), `acl`/`feeds`/`egress`, `stores`, `pathrules`, `redact`, `audit`, tenancy/metering |
| `fortress_app.py`, `fortress_main.py` | the entrypoints (ASGI app; standalone-binary CLI) |
| `integrations/` | drop-in middleware clients (Python, Node, Go, PHP, Ruby, Java) |
| `accel/` | optional Rust CIDR accelerator (pure-Python fallback always present) |
| `charts/`, `deploy/`, `Dockerfile` | Helm chart and deployment |
| `docs/` | configuration, API, publishing, operations |

| The lab (how it's proven, not shipped to protect you) | |
|---|---|
| `tests/` | the unit/attack/property/parity suites |
| `attacks/` | the pathway-capped pen-test campaign and mock backends |
| `fuzz/` | coverage-guided fuzz harnesses and corpora |
| `tools/` | operator + assurance tooling (`mutate`, `diff_fuzz`, `shadow_replay`, evidence/firewall/policy helpers) |

## Quick start

Requires Python 3.11+.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

export SERVER_SECRET=$(python -c "import secrets;print(secrets.token_hex(32))")
export ALLOWED_HOSTS=example.com          # your real hostname(s), comma-separated (required)
export TRUSTED_PROXIES=10.0.0.0/8        # only if behind a reverse proxy / CDN

uvicorn fortress_app:app --http fortress_app:GuardedH11Protocol --host 0.0.0.0 --port 8000 \
    --no-proxy-headers --no-server-header --timeout-keep-alive 5 --limit-concurrency 200 --ws-max-size 1048576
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
    --no-proxy-headers --no-server-header --timeout-keep-alive 5 --limit-concurrency 200 --ws-max-size 1048576
```

What happens:

- A visitor without a session sees "Checking your browser" for about a second, then your page. Returning
  visitors go straight through. Scanners, scripts and bots that can't run the check never reach your app.
- Every request is checked first: bans, rate limits, honeypots, request smuggling, oversized or slow
  requests, attack patterns, Host spoofing (a malformed `Host` is refused, never forwarded), request targets
  that backends would route differently (a raw `#`, overlong UTF-8), cross-site form posts (CSRF).
- Your app receives the real visitor address in `X-Forwarded-For`/`X-Real-IP` (fakes are removed),
  `X-Fortress-Verified` (`1` for a visitor who passed the check, `key:NAME` for an app or script with an API key,
  `allowlist`, or `0` on open paths), and, if you set `GATEWAY_SECRET`, `X-Fortress-Auth: <secret>`.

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
| `UPSTREAM_UNIX_SOCKET` | none | Reach your app through a socket file instead of the network (cannot be bypassed) |
| `VERIFIED_CRAWLERS` | `true` | Let DNS-verified search engines read pages without the check |
| `SESSION_NAV_MAX` / `SESSION_NAV_BUDGET` | `60` / `500` | Page loads per session per minute / before re-checking |
| `ALLOW_AUTOMATION` | `false` | `true` lets WebDriver/headless browsers get sessions (e.g. for your own tests) |
| `WS_MAX_MESSAGE_BYTES` / `WS_RATE_MAX` / `WS_IDLE_TIMEOUT` | `1048576` / `100` / `300` | WebSocket message size, messages per 10 s, idle seconds |

### Protect your sign-in page (password guessing and credential stuffing)

Attackers guessing passwords spread their tries over thousands of addresses, so a limit per address alone doesn't
stop them. Tell Fortress where your sign-in form posts, and it limits failed sign-ins **per account** as well:

```bash
LOGIN_PATHS=/login            # where your sign-in form or API posts (comma-separated)
```

- **Per account:** after `LOGIN_ACCOUNT_MAX` (10) failed sign-ins in `LOGIN_WINDOW` (15 minutes), from anywhere, the
  account is locked for places that haven't signed in to it before. They get `429` and your app never sees the try.
- **The owner keeps access:** a browser session or address that signed in to the account successfully stays able to
  sign in while it is locked (for 30 days), so an attacker can't lock the real person out from the outside.
- **Per visitor:** a visitor with `LOGIN_VISITOR_MAX` (20) failures in the window, whatever the accounts, is banned
  (credential stuffing: one visitor trying a leaked list of many accounts).
- Fortress reads the account from the form or JSON body field `username`, `email`, `login` or `user`
  (`LOGIN_FIELDS`), however it is typed (case, spaces, look-alike Unicode letters). It stores only a keyed hash of it.
- A failure is your app answering with a status in `LOGIN_FAIL_STATUS` (`400,401,403,422`). If your app answers a
  wrong password with `200` and a right one with a redirect, set `LOGIN_FAIL_STATUS=200`.
- Gateway mode only: Fortress has to see the sign-in request and your app's answer. The body reaches your app
  byte for byte. Metrics: `fortress_login_total{result="failed"|"ok"}`; a locked account is logged as `login-locked`.
| `WS_PER_SESSION` / `WS_PER_IP` | `8` / `32` | Open WebSockets per session / per address (per worker) |

The gate's own endpoints live under `/.fortress/`. **Liveness:** `/.fortress/healthz` is always `200` (the
process is up) — use it for the liveness probe. **Readiness:** `/.fortress/readyz` returns `200` only when the
security store is reachable, else `503` — point your Kubernetes readiness probe / load balancer at it so an
instance whose store is down is drained from rotation without being killed. (Outside gateway mode the paths are
`/healthz` and `/readyz`.)

**WebSockets** work like pages: they need a verified session (or an open path), the page's Origin must be one
of your names (stops cross-site WebSocket hijacking), and each connection is limited in message size, message
rate and idle time, and closed when its session expires or is banned.

**Search engines** (Google, Bing, Apple, Yandex, Baidu, DuckDuckGo) can read your pages without the check, so
your site still appears in search results. They are verified by reverse and forward DNS, never by
User-Agent, so a bot that only *claims* to be Googlebot gets the normal check. Verified crawlers may only
`GET`/`HEAD`; your app sees `X-Fortress-Crawler: googlebot` (`none` for people). Set `VERIFIED_CRAWLERS=false` to turn this off.

**Browser-driving bots and AI agents:** browsers that announce automation (WebDriver, headless) are refused a
session; page loads per session are paced (`SESSION_NAV_MAX`, a person rarely opens more than a page a second);
and every `SESSION_NAV_BUDGET` pages the visitor must pass the check again. Agents that hide their automation
still pay the proof-of-work, are slowed to human speed, and are banned the moment they trip a trap.

### Let apps and scripts in (API keys)

The browser check needs a real browser. Mobile apps, scripts and other servers calling your API can't solve it, so
give each one a key instead of opening a path to everyone:

```bash
python tools/fortress_admin.py new-key billing-sync     # prints the key (give it to the client) and the entry below
API_KEYS=billing-sync=3f1c...e9         # name=hash, comma-separated; Fortress stores only hashes
API_KEY_PATHS=/api/                     # optional: where keys may be used (default: anywhere)
```

The client sends `X-Fortress-Key: fk_...` with every request. It skips the browser check but not the rest:

- **Its own limits:** `API_KEY_RATE_MAX` (600) requests a minute per key, from any number of addresses.
- **Its own bans:** a key that hits trap pages, sends attack patterns or keeps exceeding its limit is banned by
  itself (`unban k:billing-sync` lifts it), so a stolen key can't do much and you see it in the alerts.
- **Wrong keys are offences:** guessing keys gets the address banned like any other attack.
- **Stays in its lane:** with `API_KEY_PATHS`, a key only works under those paths (plain paths only, no encoded or
  `..` tricks), so a stolen key can't be used to scrape your pages.
- **Your app knows who called:** `X-Fortress-Verified: key:billing-sync`. In gateway mode the key itself never
  reaches your app; in plug-in mode your proxy passes the request on as it came, key included.
- A hostile web page can't use a key stored in a visitor's browser: browsers ask your site before sending a custom
  header cross-site, and cross-site requests with a key are refused anyway.

### Attacks spread over many addresses

An attacker renting thousands of addresses stays under every per-address limit. Addresses side by side usually
belong to the same network (one hosting company's block, one customer's range), so Fortress also counts per
network: a `/24` for IPv4, a `/48` for IPv6.

| Setting | Default | What it does |
|---|---|---|
| `NET_RATE_MAX` | `RATE_LIMIT_MAX` × 10 (600) | Requests per `RATE_LIMIT_WINDOW` from visitors without a session, per network. Over it: `429`, never a strike, since the network may be shared with people who did nothing wrong. Visitors with a session don't count. |
| `NET_SESSION_MAX` | `200` | Verification attempts per minute per network |
| `NET_BAN_AFTER` | `5` | After this many addresses of one network are banned within `BAN_TTL`, the whole network is banned for `BAN_TTL`. Visitors there who already hold a session keep it; anyone else can still get in through the harder appeal check, like a banned address. Never applies to private networks or ones holding your `TRUSTED_PROXIES`. `0` turns it off. |

When a sudden wave of new visitors solves the check (`GLOBAL_MINT_SOFT`, 300 a minute), the check itself gets up to
8 times harder for everyone new, so a botnet pays more the bigger it is.

**Network owners (optional).** With a network-owner database, Fortress can also judge visitors by who runs their
network. Download the free `ip2asn-combined.tsv.gz` from [iptoasn.com](https://iptoasn.com/) (updated hourly; refresh
it weekly or so) and set:

```bash
ASN_DB=/data/ip2asn-combined.tsv.gz
HOSTING_ASNS=16509,14618,14061,16276,24940    # e.g. Amazon, DigitalOcean, OVH, Hetzner: a harder check
BLOCK_ASNS=                                             # networks your visitors never come from: refused
HOSTING_BITS=2                                          # how much harder: 2 = 4x the work (max 4)
```

Most bots run on cloud and hosting networks; people rarely browse from them, though company VPNs and some privacy
services do, so look at your own traffic before blocking a network outright. The extra work is checked when the
check is solved too, so a challenge fetched from a home connection can't be solved from a hosting network.

### Behind Apache (or another TLS terminator)

Keep Apache for TLS and put Fortress behind it: `examples/apache.conf` forwards everything to Fortress
(`TRUSTED_PROXIES=127.0.0.1`), which forwards what it allows to your app. It caps uploads and slow clients,
removes spoofing headers, passes WebSockets and forwards paths byte-exact (`nocanon`), so Fortress checks exactly
what your app receives. Tested: all 58 gateway attacks through real Apache 2.4.58 (`PHASES=apache`). Apache still
answers with `Server: Apache` (set `ServerTokens Prod`); your app's own banners are removed.

### Make sure nobody can go around Fortress

Anyone who can reach your app directly skips every check. Use one of these, strongest first:

1. **Unix socket (best):** run your app on a socket file and set `UPSTREAM_UNIX_SOCKET=/run/app.sock` (keep
   `UPSTREAM_URL=http://your-host-name` for the Host header). No network can reach a socket file.
2. **Private network:** no published port for your app (see `docker-compose.example.yml`), or bind it to
   `127.0.0.1`. Fortress warns at startup if `UPSTREAM_URL` resolves to a public address.
3. **Shared secret:** set `GATEWAY_SECRET` and make your app refuse requests without it:

```js
// Node / Express
app.use((req, res, next) => req.get("x-fortress-auth") === process.env.GATEWAY_SECRET ? next() : res.sendStatus(403));
```
```python
# Flask
@app.before_request
def only_through_fortress():
    if not hmac.compare_digest(request.headers.get("X-Fortress-Auth", ""), os.environ["GATEWAY_SECRET"]):
        abort(403)
```
```php
// PHP (top of index.php)
if (!hash_equals(getenv('GATEWAY_SECRET'), $_SERVER['HTTP_X_FORTRESS_AUTH'] ?? '')) { http_response_code(403); exit; }
```
```nginx
# nginx in front of your app
if ($http_x_fortress_auth != "your-gateway-secret") { return 403; }
```

## Plug into the proxy you already have (nginx, Traefik, Caddy, Envoy, HAProxy, Kubernetes)

If you already run nginx, Traefik, Caddy, Envoy (or Istio), HAProxy or a Kubernetes ingress, keep it: it asks Fortress about every request
("forward auth") and only passes the ones Fortress allows. Your routing, TLS and app stay as they are.

1. Run Fortress next to your proxy (not reachable from the internet):
   ```bash
   FORWARD_AUTH=nginx            # or traefik / caddy / envoy (ingress-nginx and HAProxy: nginx; Istio: envoy)
   TRUSTED_PROXIES=127.0.0.1     # the address your proxy connects from (required)
   ALLOWED_HOSTS=example.com SERVER_SECRET=... GATEWAY_SECRET=...   # as usual
   uvicorn fortress_app:app --http fortress_app:GuardedH11Protocol --host 127.0.0.1 --port 8000 --no-proxy-headers --no-server-header
   ```
2. Use the matching ready-made config and change the names and addresses in it:

| Your proxy | Config | Tested here |
|---|---|---|
| nginx | `examples/nginx.conf` | yes, with real nginx 1.24 (20 attacks + browser test) |
| Caddy | `examples/Caddyfile` | yes, with real Caddy 2.6 (20 attacks) |
| Envoy | `examples/envoy.yaml` | yes, with real Envoy 1.36 (20 attacks, plus spellings of the decision path from outside) |
| HAProxy 2.6+ (with Lua) | `examples/haproxy/` (`haproxy.cfg` + `fortress.lua`; Fortress runs with `FORWARD_AUTH=nginx`) | yes, with real HAProxy 2.8 (20 attacks). Chunked uploads are refused (411): HAProxy can't cap a body it streams |
| Traefik | `examples/traefik.yml` | yes, with real Traefik 3.6 (20 attacks + browser test), plus 6 attacks shaped like Traefik's requests including direct internet exposure |
| Kubernetes (ingress-nginx) | `examples/kubernetes.yaml` | yes, emulated: real nginx running what ingress-nginx renders from the shipped manifest (20 attacks + browser test); Fortress's image run with the manifest's pod restrictions (read-only, no capabilities, uid 10001, root-owned volume); no real cluster: this workspace's sandbox can't run Kubernetes (kind failed: no nested containers) |
| Kubernetes with Helm (Traefik with Ingress or Gateway API, Envoy Gateway, Istio, or ingress-nginx) | `charts/fortress` | in CI: `helm lint --strict`, pod hardening and unsafe-value checks (`attacks/check_chart.py`); each rendered chart through the same 20 attacks on real Traefik and on the ingress-nginx emulation; then installed on a real kind cluster with each of the five (attacks over HTTPS, NetworkPolicy probe) |

Each one is also checked to fail closed: with Fortress stopped, nothing reaches your app. The configs also
remove headers a client could use to fool your app, pass WebSockets, and show the
"Checking your browser" page to new visitors. Your app receives `X-Fortress-Verified`, `X-Fortress-Crawler`
(`none` for people) and, with `GATEWAY_SECRET`, `X-Fortress-Auth`.

In this mode your proxy carries the traffic, so its own limits apply to upload size and slow clients (the
example configs set them). Fortress makes every allow/deny decision: bans, rate limits, honeypots, sessions,
CSRF, page pacing, search engines, automation, Host checks and attack patterns.

### Envoy and Istio

Envoy's `ext_authz` filter keeps the visitor's method and puts their path after `/.fortress/auth`, so Fortress
reads the request from there (`FORWARD_AUTH=envoy`). `examples/envoy.yaml` also keeps `/.fortress/auth` itself
unreachable from outside, fails closed if Fortress is down, and gives WebSockets the same checks.
In Istio, use the Helm chart with `ingress.controller=istio` and `ingress.istio.gateways` (your Istio Gateway): it
renders a VirtualService (check pages to Fortress, everything else to your app, request-description headers
removed) and an `AuthorizationPolicy` with `action: CUSTOM` on the gateway pods, so Fortress judges every request
for your host except the check pages. Register Fortress as an `envoyExtAuthzHttp` extension provider in istiod's
mesh config (the install NOTES print the exact snippet; `attacks/kind_istio.yaml` is a working example). Tested on a
real cluster with Istio 1.30 in CI. Istio has no simple per-route upload limit: set one on the gateway (or in your
app) if you need it.

### Helm

```bash
helm install fortress charts/fortress --namespace web --set ingress.controller=traefik \
  --set secrets.serverSecret=$(openssl rand -hex 32) --set secrets.gatewaySecret=$(openssl rand -hex 24) \
  --set fortress.allowedHosts=example.com --set ingress.host=example.com \
  --set ingress.app.service=your-app --set ingress.app.port=80
```

The chart creates Fortress, its Secret and Service, and the two Ingresses: your app behind the check, and the
check pages. It also adds a NetworkPolicy so only the ingress controller's namespace can reach Fortress (`traefik` or
`ingress-nginx`; change it with `networkPolicy.ingressControllerNamespace`).

`ingress.controller` picks who asks Fortress: `traefik` (recommended) gets three Traefik Middlewares on your app's
Ingress (upload limit, removal of forged headers, then Fortress's decision); `ingress-nginx` (the default, for
existing clusters) gets the `auth-url` annotations. ingress-nginx was retired upstream in March 2026 and gets no
more security fixes, so move to Traefik when you can. Traefik needs its CRDs installed (its own Helm chart does
that). With `ingress.tls` set, the chart marks both Ingresses `router.tls` so Traefik serves them over HTTPS
(Traefik takes the certificate from `tls:` but wouldn't otherwise route HTTPS to them).

With the Gateway API instead of Ingress (`ingress.api=gateway`, needs `ingress.controller=traefik` and
Traefik's Gateway provider), the chart renders two HTTPRoutes attached to your Gateway: everything for
`ingress.host` runs the same three Middlewares before your app, and only the exact check pages go straight to
Fortress. TLS is your Gateway listener's:

With Envoy Gateway instead (`ingress.controller=envoy-gateway`, `ingress.api=gateway`), the same two HTTPRoutes
are rendered, the protected one with a `SecurityPolicy` that asks Fortress (ext_authz, fail closed, only Fortress's
`X-Fortress-*` headers passed on) and a header filter removing request-description headers. Set
`ingress.envoyGateway.maxRequestBody` (e.g. `10Mi`) for an upload limit; Envoy Gateway then buffers each request in
full and turns WebSockets off on that route, so it is off by default.

```bash
helm install fortress charts/fortress --namespace web --set ingress.controller=traefik --set ingress.api=gateway \
  --set 'ingress.gateway.parentRefs[0].name=my-gateway' --set 'ingress.gateway.parentRefs[0].sectionName=https' \
  ...   # secrets, hosts and app as above
``` Pods run
non-root, read-only, with no capabilities and no Kubernetes API token.

The chart refuses unsafe settings: a missing or short secret, several copies without Redis, or no host. Set
`image.digest` to pin the image. Every setting is in `charts/fortress/values.yaml`.

## No proxy? Drop it into your app (Python, Node, Go, PHP, Ruby, Java)

If your app is served straight by uvicorn, gunicorn, Node or a PaaS, with nothing in front to plug into, the
`integrations/` folder has one-file middleware that does what nginx's `auth_request` does. None has dependencies
beyond the language's standard library (PHP: the curl extension; Java: the Servlet API). Copy the file into your
project, or install it as a package:

| Language | Install | Then |
|---|---|---|
| Python | `pip install "git+https://github.com/warnerswork788-star/fortres#subdirectory=integrations"` | `from fortress_middleware import FortressASGI` |
| Node | copy `integrations/fortress.js` (or `npm pack` in `integrations/`) | `require('fortres-middleware')` |
| Go | `go get github.com/warnerswork788-star/fortres/integrations/go@main` | `import fortress "github.com/warnerswork788-star/fortres/integrations/go"` |
| PHP | `composer require warnerswork788-star/fortres` (add this repository as a `vcs` repository) | `fortress_guard([...]);` |
| Ruby | `gem 'fortres-middleware', git: 'https://github.com/warnerswork788-star/fortres', glob: 'integrations/*.gemspec'` | `require 'fortress_rack'` |
| Java | `mvn -f integrations/java/pom.xml install` | `io.github.warnerswork788-star:fortres-middleware` |

Every package is built, installed into an empty project and loaded in CI (`packages` job). The registry publish
plumbing is in place — `publish-packages.yml` (PyPI trusted publishing + npm provenance) plus cosign-signed
`SHA256SUMS` for the binaries — but inert until a maintainer enables it per registry; see
[docs/PUBLISHING.md](docs/PUBLISHING.md). Until then, the copy-in / git install above is the way.

Run Fortress next to your app; it never needs a public port:

```bash
FORWARD_AUTH=nginx TRUSTED_PROXIES=127.0.0.1 SERVER_SECRET=... ALLOWED_HOSTS=example.com \
    uvicorn fortress_app:app --host 127.0.0.1 --port 8000
```

Then wrap your app, as the first (outermost) middleware:

```python
from fortress_middleware import FortressASGI, FortressWSGI
app = FortressASGI(app)                          # FastAPI, Starlette, Django ASGI, Quart, Litestar
app.wsgi_app = FortressWSGI(app.wsgi_app)        # Flask
application = FortressWSGI(get_wsgi_application())   # Django WSGI
```

```js
const guard = require('./fortress')({ url: 'http://127.0.0.1:8000' });
app.use(guard);                                  // Express/Connect: before body parsers, static files and routes
server.on('upgrade', (req, socket, head) => guard.upgrade(req, socket, () => wss.handleUpgrade(req, socket, head, cb)));
```

```go
// go get github.com/warnerswork788-star/fortres/integrations/go@main
import fortress "github.com/warnerswork788-star/fortres/integrations/go"

guard, err := fortress.New(fortress.Options{URL: "http://127.0.0.1:8000"})
http.ListenAndServe(":3000", guard(router))      // net/http, Gin, Echo, chi: wrap the outermost handler
```

```php
require __DIR__ . '/fortress.php';               // first lines of index.php (Laravel: public/index.php)
fortress_guard(['url' => 'http://127.0.0.1:8000']);
```

```ruby
require_relative 'fortress_rack'
use FortressRack, url: 'http://127.0.0.1:8000'   # config.ru; Rails: config.middleware.insert_before 0, FortressRack, url: ...
```

```java
// integrations/java/FortressFilter.java (Jakarta Servlet: Spring Boot 3, Tomcat 10+, Jetty 11+), registered first
var reg = new FilterRegistrationBean<>(new FortressFilter("http://127.0.0.1:8000", List.of(), 10L << 20));
reg.setOrder(Ordered.HIGHEST_PRECEDENCE);              // return reg from a @Bean method
```

Every request is judged by Fortress before your code runs:
- **Allowed:** your app runs. `X-Fortress-Verified`, `X-Fortress-Crawler` and `X-Fortress-Auth` come from Fortress, never
  from the client. `X-Forwarded-For`, `X-Real-IP` and (WSGI) `REMOTE_ADDR` are set to the real client.
- **No session yet:** the visitor gets the check page.
- **Refused:** the visitor gets 403, 429 and so on.
- **Fortress unreachable:** the visitor gets 503. The middleware fails closed and never lets a request through unjudged.

Uploads over `max_body` (default 10 MB) get 413, including chunked ones. Headers that could make your app see a
different path, method or client are removed.

If your app sits behind a load balancer or CDN, pass its address ranges as `trusted_proxies=[...]` (Python) or
`trustedProxies: [...]` (Node, Java), `TrustedProxies` (Go), `trusted_proxies` (PHP, Ruby). Only then is
`X-Forwarded-For` believed, and only the address your own proxy saw. WSGI has no WebSockets: serve those through
`FortressASGI` or a proxy. In Go, Ruby and Java a WebSocket handshake is an ordinary request, so it is judged too.

The attack suite runs all forward-auth attacks, plus six aimed at the middleware itself, through each one in a real
server. Two of them check failing closed: with Fortress stopped, and with a fake Fortress that sends damaged answers
(garbage status lines, answers over 2 MiB, answers cut off early, more than 100 headers). Either way the visitor gets 503 and your app is
never reached. The servers: an ASGI app under uvicorn, gunicorn, Express, Go `net/http`, PHP's server (8 workers), Rack under Puma and a
Servlet filter in Jetty 12 (`PHASES=asgi,wsgi,express,go,php,ruby,java`). Every one refuses WebSockets without a
session or from a foreign site; the WSGI, PHP, Rack and Servlet fixtures relay plain HTTP only, so only the check
that a verified WebSocket works is skipped for them.

## Extra hardening (opt-in)

These controls are off until you turn them on, and (except key rotation) need gateway mode.

### Screen out breached passwords on sign-up

Stop people choosing a password that is already in a breach corpus (the one credential-stuffing walks in on).
On a request that **sets** a password, Fortress refuses a known-breached or trivially weak one before your app
sees it — NIST SP 800-63B's screening guidance.

```bash
BREACH_CHECK=true
REGISTER_PATHS=/signup,/account/password     # where passwords are set/changed
```

A built-in common-password list works with no network. For the full corpus, Fortress queries Have I Been Pwned
by **k-anonymity**: only the first five hex characters of the password's SHA-1 ever leave the box — the password
itself never does. `BREACH_MIN_LENGTH` (8) sets a floor; `BREACH_FAIL_OPEN` (true) allows sign-up if HIBP is
unreachable. **Login is never screened** (that would lock out the real owner of a breached-but-real password).

### Add a second factor in front of your app (TOTP)

Put MFA in front of an app that has none. With `TOTP_SECRETS` set, a request to a `TOTP_PATHS` path needs a valid
6-digit authenticator code (RFC 6238) on top of a browser session; Fortress then sets a short-lived,
session-bound MFA cookie, so the code is entered once per step-up, not per request.

```bash
TOTP_SECRETS=JBSWY3DPEHPK3PXP,...            # one base32 secret per authorised person (otpauth:// in any app)
TOTP_PATHS=/admin,/settings                  # paths that require the second factor (use / for everything)
```

Codes are checked in constant time, a ±1 step window absorbs clock skew, and each accepted code is burned so it
can't be replayed. Fortress keeps no user database — you hold the secrets. (WebAuthn/passkeys are stronger but
need a browser authenticator flow; TOTP is the portable baseline.)

### Rotate the signing key with no downtime

`SERVER_SECRET` signs every session cookie and challenge. If it leaks or ages, rotate it without logging everyone
out: set the new value, and keep the old one in `SERVER_SECRET_OLD` (comma-separated, more than one allowed) so
cookies signed with it still verify until they expire. Drop the old value once they have.

```bash
SERVER_SECRET=<new 32+ random chars>
SERVER_SECRET_OLD=<previous secret>          # still accepted for verification; never used to sign
```

### Mutual TLS to your backend

The `X-Fortress-Auth` header proves a request came through Fortress only to an app that is already reachable.
On a shared network, require **mTLS** as well so nothing but Fortress can even open a connection:

```bash
UPSTREAM_URL=https://app:8443
UPSTREAM_CLIENT_CERT=/certs/fortress.crt     # the cert Fortress presents (UPSTREAM_CLIENT_KEY if separate)
UPSTREAM_CA=/certs/ca.crt                     # verify the backend against your private CA
```

Turning verification off (`UPSTREAM_TLS_VERIFY=false`) is for development only and is refused in production.

### Tamper-evident audit log

```bash
AUDIT_LOG=/var/log/fortress/audit            # per-worker file, keyed hash chain
```

Every security event is appended as a keyed, hash-chained JSON line (each record carries the MAC of the previous
one, keyed with `SERVER_SECRET`). A line can't be edited, reordered, removed or forged without breaking the
chain. Check a file with `python -m tools.verify_audit <file>` (non-zero exit on a break) — so someone who gains
write access to the logs still can't quietly rewrite history.

### Request fingerprints (JA4H)

Every forwarded request gets a JA4H fingerprint (the FoxIO standard) exposed to your app as `X-Fortress-JA4H` and
counted in `fortress_fingerprint_total`. It summarises the request *shape*, which differs between a real browser
and an off-the-shelf tool even when the User-Agent is spoofed — useful for SIEM/WAF rules. Fortress doesn't ban
on it (shape-vs-UA heuristics cause false positives); it computes, exposes and measures it.

### Adaptive proof-of-work

The browser check gets harder (up to +3 bits) while the box is under attack — driven by both the session-mint
rate and the recent strike rate (`ATTACK_SOFT`) — and eases off when it stops, so real visitors are taxed only
during a flood. On by default.

## Monitoring, alerts and admin

| Setting | What it does |
|---|---|
| `ALERT_WEBHOOK_URL` | Sends alerts to Slack, Microsoft Teams (workflow webhook), Discord (`.../slack` URL) or any service accepting JSON `{"text": ..., "event": ...}`: each ban, attack bursts (`ALERT_BURST` refusals in a minute, default 300), store outages and your app being unreachable. At most `ALERT_MAX` (default 10) alerts a minute; text from attackers is made harmless (no `@channel`, links or formatting). Must be `https://`. |
| `METRICS_TOKEN` | Serves Prometheus metrics at `/.fortress/metrics` (`/security/metrics` without gateway or plug-in mode) to a scraper sending `Authorization: Bearer <token>` (32+ characters). Without the token the page doesn't exist. Counters are per instance; Prometheus adds them up. |
| `LOG_FORMAT=json` | One JSON object per log line (for Loki, ELK, CloudWatch, Datadog); security events carry fields such as `type`, `ip`, `reason`, `path`. |

| `ADMIN_TOKEN` | Turns on the admin API (32+ characters): list bans, unban, block or allowlist addresses and ranges. Only answers requests carrying the token from `ADMIN_NETWORKS` (default: private networks; `*` = anywhere). Changes reach every instance within 5 seconds and are logged and alerted. |
| `BLOCK_IPS` / `ALLOW_IPS` | Fixed lists (comma-separated addresses/ranges). Blocked: always refused. Allowlisted (your own machines, e.g. uptime monitors): no check, bans or rate limits, but still subject to the Host, request-smuggling and cross-site checks; your app sees `X-Fortress-Verified: allowlist`. These lists, the admin lists and `BLOCKLIST_URLS` are matched against the visitor's exact address, IPv6 included (bans and rate limits group IPv6 by /64). |
| `BLOCKLIST_URLS` | Lists of known-bad addresses, refused outright and kept up to date. `spamhaus-drop` (networks hijacked or run by criminals; recommended), `tor-exits` (Tor exit nodes; this also blocks people who use Tor for privacy), or your own `https://` URLs with one address or range per line. Downloaded again every `BLOCKLIST_REFRESH` seconds (default 21600, 6 hours) in the background. A list that can't be downloaded, comes back empty or shrinks suddenly keeps its last good copy, which is also saved in the data folder for restarts. Entries covering private networks, your `TRUSTED_PROXIES`, your `ALLOW_IPS` or a huge share of the internet are ignored, so a bad list can't lock everyone out. Your allowlists always win. Metric: `fortress_blocklist_entries`. |

Admin from the command line (standard library only):
```bash
export FORTRESS_URL=https://example.com FORTRESS_ADMIN_TOKEN=...
python tools/fortress_admin.py status
python tools/fortress_admin.py unban 203.0.113.7
python tools/fortress_admin.py block 198.51.100.0/24 --ttl 86400
python tools/fortress_admin.py allow 192.0.2.10          # your uptime monitor
python tools/fortress_admin.py remove block 198.51.100.0/24
python tools/fortress_admin.py unban net:45.66.1.0/24    # a banned network; k:NAME for an API key
```

**Block attackers everywhere on the machine (firewall).** Fortress only guards web traffic. To keep a banned attacker
out of SSH, databases, mail and everything else on the same machine, copy Fortress's bans and block lists into the
firewall (nftables, Linux):

```bash
sudo -E python tools/fortress_firewall.py --never 10.0.0.0/8,<your CDN's ranges> --apply --every 60
```

It keeps one table of its own (`inet fortress`) in sync, replaced in a single step each time, so it never touches
your other rules. Without `--apply` it only prints the rules. Only useful where attackers connect to the machine
directly: behind a CDN or load balancer every web visitor arrives from the CDN's addresses, so list those with
`--never` (it is never blocked, whatever Fortress says). Private and other non-public ranges are never blocked.
To remove everything: `nft delete table inet fortress`.

Prometheus example:
```yaml
scrape_configs:
  - job_name: fortress
    metrics_path: /.fortress/metrics
    authorization: {credentials: "<METRICS_TOKEN>"}
    static_configs: [{targets: ["fortress:8000"]}]
```

## Docker

```bash
docker build -t fortres .
docker run -d -p 127.0.0.1:8000:8000 \
  -e SERVER_SECRET=<32+ random chars> -e ALLOWED_HOSTS=example.com \
  -e UPSTREAM_URL=http://your-app:3000 -v fortress-data:/data fortres
```

The image runs as an unprivileged user and keeps its state in `/data`. Put HTTPS in front of it (your load
balancer, Caddy, nginx or Cloudflare) and set `TRUSTED_PROXIES` to that proxy's address range. `127.0.0.1:` keeps
port 8000 on this machine (Docker's published ports get past firewalls such as `ufw`); if your HTTPS proxy runs
elsewhere, publish `8000:8000` and allow only that proxy in your cloud firewall.
`docker-compose.example.yml` shows Fortress in front of an app that has no public port, with Fortress's own
port reachable only from the machine it runs on (for an HTTPS proxy there) and `GATEWAY_SECRET` required.
`docker-compose.release.yml` is the same setup using the signed release image instead of a local build
(QUICKSTART.md, option A). Release images run on x86-64 and ARM (arm64) servers from v19 on; v18 is x86-64 only.
Without `UPSTREAM_URL` the container runs the built-in example app.

## Standalone binary (no runtime)

Fortress also ships as a single self-contained executable — no Python, virtualenv or container. Drop it on any
Linux/macOS/Windows host (amd64 or arm64) and run it; configuration is the same environment variables as the
container. The app you protect can be any language, OS or hardware.

```bash
export SERVER_SECRET=<32+ random chars> ALLOWED_HOSTS=example.com UPSTREAM_URL=http://127.0.0.1:3000
./fortress                      # a bare run starts the gateway
./fortress verify-audit audit.jsonl   # the offline operator verifiers are built in too
```

Download per-platform binaries from the `release-binaries` workflow, or build with
`pyinstaller --clean -y fortress.spec`. See `docs/BINARY.md`.

## Deploy on Render

This repository includes a `render.yaml` Blueprint. As shipped it runs the built-in example app; set
`UPSTREAM_URL` to protect your own. It installs from `requirements.lock` with hash checking, like the Docker image.

1. On render.com: **New** → **Blueprint** → pick this repository → **Apply**.
2. Render generates `SERVER_SECRET` and sets up the proxy settings for you. When it asks for
   `ALLOWED_HOSTS`, leave it empty (your `*.onrender.com` address is always allowed automatically),
   or enter extra names such as your custom domain, comma-separated.
3. Open the address Render shows. "Verifying browser…" should change to "Verified."

Notes: the free plan sleeps when idle (first visit takes ~30–60 s) and its disk is temporary, so saved
notes are lost on restart or redeploy. Bans and limits are lost too, so a banned attacker starts over after
each sleep. For lasting bans, add a Render Key Value instance and set `STORE=redis` and `REDIS_URL`; for permanent
notes, use a paid plan with a persistent disk and set `FORTRESS_DATA_DIR` to its mount path. Every push to
`main` redeploys automatically.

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

## Performance

Measured with `attacks/benchmark.py` (wrk, 64 connections, one worker process, every request from a different address so
nothing is served from a ban cache). Numbers are one 4-core cloud container; yours will differ.

| scenario | memory | sqlite | redis |
|---|---|---|---|
| app alone, no Fortress | 5688 req/s | | |
| gateway, visitor with a session | 1476 | 674 | 971 |
| gateway, new visitor (gets the check page) | 2721 | 936 | 1412 |
| plug-in mode, visitor with a session | 2180 | 901 | 1146 |

No request failed or got an unexpected answer in any run. For more traffic, run more worker processes or more copies
with `REDIS_URL` (see "Several workers or servers"): limits and bans stay shared. Re-run it yourself with
`python attacks/benchmark.py memory sqlite redis` (needs `wrk`; set `REDIS_URL` for the Redis rows).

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
| `STORE_TIMEOUT` | `2` | Seconds a store call (e.g. Redis) may take; a hung store answers 503 instead of holding requests |

The full list is in the docstring at the top of `fortress_app.py`.

## Supply chain

- **Docker image:** installs only from `requirements.lock`, with `--require-hashes`. Every file of every dependency
  is pinned by SHA-256, so a package changed on PyPI after it was pinned fails the build. The base image is pinned by
  digest.
- **GitHub Actions:** every action is pinned to a full commit SHA. Tool downloads in CI (Traefik, helm) are
  checksum-verified.
- **Updates and audits:** Dependabot proposes weekly updates for pip packages, the base image and the actions. CI
  runs `pip-audit` on every push and weekly. Unit tests fail if any of these pins is dropped or the lock goes stale.
- **Releases:** pushing a tag `v...` runs `.github/workflows/release.yml`. It publishes the image to `ghcr.io` with
  an SBOM and build provenance, signs it with Sigstore, and verifies the signature. Keyless signing means there is no
  signing key to steal. The workflow file has the `cosign verify` command for checking an image yourself.
- **Weekly security patches:** every Monday `.github/workflows/rebuild.yml` rebuilds the latest release on the newest
  `python:3.15-slim` base image (operating-system and Python fixes), checks it, and publishes it signed for x86-64
  and ARM as `ghcr.io/warnerswork788-star/fortres:vN` (the tag moves to the patched build) and `:vN-pYYYYMMDD`. It
  never changes Fortress's code, and publishes nothing when the base image hasn't changed. Follow the `:vN` tag (for
  example with Watchtower or your platform's image updates) to get these patches automatically; pin a digest, as
  `docker-compose.release.yml` does, if you prefer to update by hand. Check either kind of image with:
  ```bash
  cosign verify ghcr.io/warnerswork788-star/fortres:v26 \
    --certificate-identity-regexp '^https://github.com/warnerswork788-star/fortres/.github/workflows/(release|rebuild).yml@refs/(tags/v|heads/main)' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```

After changing `requirements.txt`, regenerate the lock:
`pip-compile --generate-hashes --allow-unsafe --strip-extras --no-header -o requirements.lock requirements.txt`
(the comment header is kept by hand).

## Code layout

`fortress_app.py` is the entry point (`uvicorn fortress_app:app`) and holds the full changelog. The code is in
`fortress/`, one module per concern:

- `config` (settings, checked at startup), `observability` (metrics, alerts), `stores` (memory, SQLite, Redis)
- `acl` (block and allow lists), `helpers` (client address, sessions, strikes and bans), `crawlers` (search engines)
- `gateway` (forwarding to your app), `admin_api`, `middleware` (the gate), `protocol` (slowloris guard), `routes`

`integrations/` is the drop-in middleware, `charts/` the Helm chart, `examples/` the proxy configs, `attacks/` the
attack suite and benchmark, `fuzz/` the coverage-guided fuzzer and `tools/` the admin CLI.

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
bandit -r fortress_app.py fortress/                   # static security analysis
pip-audit -r requirements.txt                         # known vulnerabilities in dependencies
```

Dependencies in `requirements.txt` are pinned to audited, tested versions. The slowloris protection relies on
uvicorn internals: re-run the attack harness before upgrading uvicorn (the app also logs an error at startup
if the internals it needs are missing).

### Attack harness

`attacks/run_attacks.py` starts the real server and runs about 440 attacks per store (448 with Redis) over HTTP
and raw sockets. They cover:
- session forgery, CSRF, proof-of-work bypass and replay races
- ban evasion, request smuggling, slowloris, injection and header policy
- overload, and proxy or Cloudflare address spoofing
- gateway mode, WebSockets and bots
- plug-in mode through real nginx, Caddy, Traefik, Envoy and HAProxy, gateway mode behind real Apache, an ingress-nginx emulation and Traefik-shaped requests
- the drop-in middleware (ASGI, WSGI under gunicorn, Express, Go, PHP, Rack under Puma, Servlet filter in Jetty)
- metrics, alerts and the admin API
- the platform surfaces (`PHASES=platform`): AI gateway (token, model policy, prompt-injection block, server-side provider-key injection), usage metering (strict quantities, tenant isolation), the authorization PDP (path-canonicalization parity with the gate, requirement enforcement), signed compliance attestation (signature + tamper detection), signed decision webhooks (delivery + signature), agent-budget governance, and the ZTNA access portal (auth + entitlement)

Each attack passes when the app defends correctly.

`attacks/pathway_campaign.py` is the breadth test: about 5,150 *distinct* attack pathways (policy, anonymous and
open-path escapes, DPoP, second factor, sessions and identities, header spoofing, smuggling, proof of work, admin,
reflection, CRLF, Host, methods, CSRF, API keys, bans, WebSockets, tenants, OIDC/CAE/SCIM, resource exhaustion, SIEM
output) against live gateway, forward-auth (nginx, Traefik, Envoy), multi-tenant and OIDC servers. No pathway runs
more than 3 times, so the volume comes from variety; 32 positive controls must pass first, or it refuses to judge.
It runs in CI on every pull request.

```bash
python attacks/pathway_campaign.py                     # everything (about 25 seconds)
python attacks/pathway_campaign.py --families policy,host --json report.json
python attacks/run_attacks.py            # memory + sqlite stores
REDIS_URL=redis://127.0.0.1:6379/15 python attacks/run_attacks.py redis   # also: several copies sharing Redis
PHASES=nginx,caddy python attacks/run_attacks.py sqlite                    # only some phases
PHASES=platform python attacks/run_attacks.py memory sqlite                # only the platform-API attacks
EXPRESS_PATH=/path/to/node_modules/express PHASES=asgi,wsgi,express python attacks/run_attacks.py memory
```
The Redis run empties the given Redis database before each test server: use a spare one. Each proxy phase
runs only if that proxy is installed (`TRAEFIK_BIN` can point at a Traefik binary; Envoy runs from its
pinned Docker image: `docker pull` the `ENVOY_IMAGE` named in `attacks/run_attacks.py`).

**Coverage-guided fuzzing.** `fuzz/fuzz_requests.py` uses atheris (libFuzzer) to send whole requests through
Fortress in plug-in mode: decision requests describing any method, URI and headers, and direct requests to the check
pages. For every input, Fortress must never crash or answer 500, must never put CR/LF in a header, and must never
allow a request without a session unless its path really is an open path. CI runs it for 10 minutes on every push,
starting from the saved corpus in `fuzz/corpus`. When tested here with a bug planted on purpose (the open-path check
accepting `//` and `..`), it found the bypass within seconds.
`pip install atheris==3.1.0 && python fuzz/fuzz_requests.py -dict=fuzz/fortress.dict -max_total_time=300 fuzz/corpus`

## Ask an AI model about the code (OpenRouter)

`tools/openrouter_ask.py` sends a question, optionally with files from this project, to any model on
[OpenRouter](https://openrouter.ai) and prints the answer. Fortress itself does not use it.

```bash
pip install --require-hashes -r requirements-ai.lock   # hash-checked, like the Docker image
export OPENROUTER_API_KEY=your-key      # create one at https://openrouter.ai/keys; never commit it
python tools/openrouter_ask.py "Say hello in one sentence."
python tools/openrouter_ask.py --model ~deepseek/deepseek-flash-latest \
    --file fortress/middleware.py "Review this request gate for ways an attacker could get past it."
```

The default model, `openrouter/free`, picks one of OpenRouter's free models, so it costs nothing. Free models
have per-minute and per-day request limits. `--model` takes any slug from https://openrouter.ai/models, but most
of those are paid; repeat `--model` to name fallbacks tried in order when one is busy, and `--list-free` prints
the models that cost nothing right now. Files you attach are sent to OpenRouter and to the model's provider, and
free models may keep what they are sent. Errors (a wrong key, no credit, a rate limit, an unknown model) are
printed as one line saying what to do. Server errors and dropped connections are retried for up to 30 seconds.

### Have a model review the code, or attack a local copy

Two tools build on the same key. Both default to free models and need nothing from Fortress at runtime.

```bash
python tools/ai_review.py                    # each module reviewed for security holes; writes ai-review/findings.md
python attacks/ai_attack.py --turns 15       # a model sends real attacks at a local Fortress; writes ai-attack/report.md
```

A model's answers are **suggestions, not results**: an AI review reports many things that are not real, so check
each against the code and the tests before believing it. `ai_attack.py` is stricter — it reports only breaches the
harness can prove (a request reached the app, a 500, or an admin action without the token), never the model's
opinion, and saves the exact request so you can replay it and turn it into a test.

## Disclaimer

Defense in depth, not a guarantee. For a system that matters, also get a professional
penetration test.

## Security reports

Found a way past Fortress? Please report it privately, not in a public issue: see [SECURITY.md](SECURITY.md).

## License

Apache License 2.0: see [LICENSE](LICENSE). You may use, change and build Fortress into your own systems,
including commercial ones; keep the license and its notices with any copy you pass on.
