# Installing Fortress on each OS / platform

Fortress is one small process in front of your app. Pick the path that matches where you run things. The
**container** path works on every OS with a container runtime and is what CI builds and signs; the **native**
paths below install a venv + a service per OS.

| Platform | How | Status |
|---|---|---|
| Any OS w/ Docker | `docker-compose.example.yml` or the signed image `ghcr.io/.../fortres` | tested in CI (image, Helm) |
| Kubernetes | `helm install fortress charts/fortress ...` (Ingress-NGINX / Traefik / Istio / Envoy Gateway) | tested on a real cluster in CI |
| Linux (systemd) | `sudo ./deploy/install.sh` → edit `/etc/fortress/fortress.env` → `systemctl enable --now fortress` | **native boot smoked in CI (Linux)**; unit `systemd-analyze`-verified in CI; installer `bash -n` |
| macOS (launchd) | `./deploy/install.sh` → edit the plist env → `launchctl load -w ~/Library/LaunchAgents/com.fortress.gateway.plist` | boot smoked in CI (macOS, **best-effort** — GitHub macOS runner permitting); plist validated in CI; shares Linux's POSIX boot path (a hard gate) |
| Windows (service) | elevated: `.\deploy\windows\install-fortress-service.ps1` (NSSM recommended) | **native boot smoked in CI (Windows)**; script parse-checked in CI |
| Debian/Ubuntu (.deb) | build on-platform: `packaging/debian/` + `dpkg-buildpackage` | spec provided (build on-platform) |
| Fedora/RHEL (.rpm) | build on-platform: `packaging/rpm/fortress.spec` + `rpmbuild` | spec provided (build on-platform) |
| macOS/Linux (Homebrew) | tap + `brew install fortress` (`packaging/homebrew/fortress.rb`) | formula `ruby -c`-validated in CI (build on-platform) |
| From source | `uvicorn fortress_app:app --http fortress_app:GuardedH11Protocol ...` | always works (Python 3.11+) |

## Honest scope
- "tested in CI" = built and exercised automatically every push (container, Helm on a kind cluster).
- "native boot smoked in CI" = `native-install.yml` creates a venv, installs the deps, and **boots the gateway
  with the slowloris guard on a real Linux / macOS / Windows runner and health-checks it** (`/healthz`,
  `/readyz`). This proves the native run path works per-OS. It does **not** drive the service *managers*
  themselves (`systemctl` / `launchctl` / Windows service control) in CI — those unit/plist/script files are
  parsed/verified, so run the full `install.sh` / `.ps1` once on a real host of that OS before production.
- "spec provided (build on-platform)" = correct, reviewable `.deb`/`.rpm`/Homebrew packaging that **builds on
  that platform** — the Homebrew formula is `ruby -c`-validated in CI; the `.deb`/`.rpm` are built with
  `dpkg-buildpackage`/`rpmbuild` on their target OS (not in this repo's CI, which ships the container + chart as
  the primary artifacts). Build and smoke-test each on its target OS before you rely on it.

Whatever the path: always run with the slowloris guard (`--http fortress_app:GuardedH11Protocol`, which the
service files already do), put real HTTPS in front, set strong secrets, and read `docs/SETUP.md` for config and
`docs/SELF_HEALING.md` for health/restart wiring. Selling Fortress as a service still needs the external gates in
`docs/GATE0.md`.
