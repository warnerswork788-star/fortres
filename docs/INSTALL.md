# Installing Fortress on each OS / platform

Fortress is one small process in front of your app. Pick the path that matches where you run things. The
**container** path works on every OS with a container runtime and is what CI builds and signs; the **native**
paths below install a venv + a service per OS.

| Platform | How | Status |
|---|---|---|
| Any OS w/ Docker | `docker-compose.example.yml` or the signed image `ghcr.io/.../fortres` | tested in CI (image, Helm) |
| Kubernetes | `helm install fortress charts/fortress ...` (Ingress-NGINX / Traefik / Istio / Envoy Gateway) | tested on a real cluster in CI |
| Linux (systemd) | `sudo ./deploy/install.sh` → edit `/etc/fortress/fortress.env` → `systemctl enable --now fortress` | unit verified; installer syntax-checked |
| macOS (launchd) | `./deploy/install.sh` → edit the plist env → `launchctl load -w ~/Library/LaunchAgents/com.fortress.gateway.plist` | plist valid; installer syntax-checked |
| Windows (service) | elevated: `.\deploy\windows\install-fortress-service.ps1` (NSSM recommended) | script provided |
| Debian/Ubuntu (.deb) | build on-platform: `packaging/debian/` + `dpkg-buildpackage` | spec provided |
| Fedora/RHEL (.rpm) | build on-platform: `packaging/rpm/fortress.spec` + `rpmbuild` | spec provided |
| macOS/Linux (Homebrew) | tap + `brew install fortress` (`packaging/homebrew/fortress.rb`) | formula provided |
| From source | `uvicorn fortress_app:app --http fortress_app:GuardedH11Protocol ...` | always works (Python 3.11+) |

## Honest scope
- "tested in CI" = built and exercised automatically every push (container, Helm on a kind cluster).
- "verified / syntax-checked" = the unit/plist parse and the installer passes `bash -n`; run it once on a real
  host of that OS before production.
- "spec/script/formula provided" = correct, reviewable packaging that **builds/installs on that platform** — not
  built in this repo's CI (which ships the container + chart as the primary artifacts). Build and smoke-test each
  on its target OS before you rely on it.

Whatever the path: always run with the slowloris guard (`--http fortress_app:GuardedH11Protocol`, which the
service files already do), put real HTTPS in front, set strong secrets, and read `docs/SETUP.md` for config and
`docs/SELF_HEALING.md` for health/restart wiring. Selling Fortress as a service still needs the external gates in
`docs/GATE0.md`.
