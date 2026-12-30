# Fortress as a standalone binary

Fortress ships as a single self-contained executable with **no runtime dependencies** — no Python, no virtualenv,
no container. Drop it on any supported host and run it. The application you protect can be in **any language, on any
OS, on any hardware**: Fortress sits in front of it over HTTP (reverse proxy) or beside it (forward-auth), so the
backend only has to speak HTTP.

## Get a binary

Download the artifact for your platform from the `release-binaries` workflow (or a tagged release):

| Artifact | Platform |
|---|---|
| `fortress-linux-amd64`  | Linux x86-64 |
| `fortress-linux-arm64`  | Linux ARM64 (Graviton, Ampere, Raspberry Pi 64-bit) |
| `fortress-windows-amd64`| Windows x86-64 (`fortress.exe`) |
| `fortress-macos-arm64`  | macOS Apple Silicon |
| `fortress-macos-amd64`  | macOS Intel |

Or build it yourself (builds for the host OS/arch only — PyInstaller does not cross-compile):

```sh
pip install -r requirements.txt authlib redis webauthn cbor2 cryptography pyinstaller
pyinstaller --clean -y fortress.spec      # -> dist/fortress (or dist/fortress.exe on Windows)
```

## Run it

Configuration is entirely through environment variables — identical to the container (see `docs/CONFIG.md`).

```sh
export SERVER_SECRET="$(head -c32 /dev/urandom | base64)"   # 32+ chars, keep it secret
export ALLOWED_HOSTS="app.example.com"
export UPSTREAM_URL="http://127.0.0.1:3000"                 # your app (reverse-proxy mode)
export PORT=8000
./fortress                                                 # a bare run starts the gateway
```

Forward-auth mode (Fortress beside your proxy, no public port) is unchanged: set `FORWARD_AUTH=nginx` (or
`envoy`) and point your proxy's `auth_request` at `/.fortress/auth`, exactly as with the container.

### Environment knobs specific to the binary
- `HOST` (default `0.0.0.0`), `PORT` (default `8000`)
- `LIMIT_CONCURRENCY` — max in-flight requests before load-shedding (unset = no limit)
- `WS_MAX_SIZE` — max WebSocket message bytes (default `1048576`)
- `TIMEOUT_KEEP_ALIVE` — seconds (default `5`)
- `UVICORN_LOG_LEVEL` — server log level (`info`/`warning`/...); Fortress's own `LOG_LEVEL` is separate and
  case-insensitive.

## Operator tools, no Python needed

The same binary runs the offline verifiers, so audit/evidence checks need nothing installed:

```sh
./fortress version
./fortress verify-audit   audit.jsonl
./fortress verify-anchor  audit.jsonl anchors.jsonl
./fortress evidence       verify bundle.json
./fortress policy-check   test policy.json fixtures.json
./fortress firewall       ...
./fortress admin          ...
```

## Notes
- The binary bundles OIDC (Authlib), Redis client, and WebAuthn support, so those features work with no extra
  install. The optional native fast-path extension is **not** bundled (it is absent by default; pure-Python paths
  are used).
- A one-file binary unpacks to a temp dir on first start (~1–2 s). For the fastest start or a read-only root,
  prefer the container image, or build a one-dir bundle (`EXE(..., exclude_binaries=True)` + `COLLECT`).
- Verify downloads against the release checksums/signature before running (see `docs/RELEASING.md`).
