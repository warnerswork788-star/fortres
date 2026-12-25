#!/usr/bin/env bash
# Fortress native installer for Linux (systemd) and macOS (launchd). Run from a checked-out repo:
#   sudo ./deploy/install.sh            # Linux
#        ./deploy/install.sh            # macOS (installs a per-user LaunchAgent; use sudo for a LaunchDaemon)
# It creates a venv, installs dependencies, lays down a service, and prints the next steps. It does NOT start the
# service until you've filled in /etc/fortress/fortress.env (Linux) or the plist's env (macOS) with real secrets.
# Idempotent: safe to re-run to upgrade in place.
set -euo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"           # the repo this script lives in
PREFIX="${FORTRESS_PREFIX:-/opt/fortress}"
PYTHON="${PYTHON:-python3}"
OS="$(uname -s)"

say() { printf '\033[1m[fortress]\033[0m %s\n' "$*"; }
die() { printf '\033[31m[fortress] %s\033[0m\n' "$*" >&2; exit 1; }

command -v "$PYTHON" >/dev/null || die "need python3 (3.11+). Install it, then re-run."
"$PYTHON" - <<'PY' || die "Python 3.11+ required."
import sys; sys.exit(0 if sys.version_info[:2] >= (3, 11) else 1)
PY

install_common() {
  say "installing Fortress into $PREFIX"
  mkdir -p "$PREFIX"
  # copy the program (entry + package + requirements); skip VCS and local junk
  cp -R "$SRC/fortress" "$SRC/fortress_app.py" "$SRC/requirements.txt" "$PREFIX/"
  "$PYTHON" -m venv "$PREFIX/venv"
  "$PREFIX/venv/bin/python" -m pip install -q --upgrade pip
  "$PREFIX/venv/bin/python" -m pip install -q -r "$PREFIX/requirements.txt"
  say "dependencies installed"
}

case "$OS" in
  Linux)
    [ "$(id -u)" = 0 ] || die "run with sudo on Linux (needs /opt, a system user, and systemd)."
    id fortress >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin fortress
    install_common
    mkdir -p /etc/fortress /var/lib/fortress
    chown -R fortress:fortress "$PREFIX" /var/lib/fortress
    [ -f /etc/fortress/fortress.env ] || { cp "$SRC/deploy/systemd/fortress.env.example" /etc/fortress/fortress.env; chmod 600 /etc/fortress/fortress.env; chown fortress:fortress /etc/fortress/fortress.env; }
    cp "$SRC/deploy/systemd/fortress.service" /etc/systemd/system/fortress.service
    systemctl daemon-reload
    say "installed. Next:"
    say "  1) edit /etc/fortress/fortress.env  (set SERVER_SECRET, GATEWAY_SECRET, ALLOWED_HOSTS, UPSTREAM_URL)"
    say "  2) sudo systemctl enable --now fortress"
    say "  3) put HTTPS (your LB / Caddy / nginx) in front of port \$PORT"
    ;;
  Darwin)
    install_common
    PLIST="$HOME/Library/LaunchAgents/com.fortress.gateway.plist"
    mkdir -p "$HOME/Library/LaunchAgents"
    sed "s#@PREFIX@#$PREFIX#g" "$SRC/deploy/launchd/com.fortress.gateway.plist" > "$PLIST"
    say "installed. Next:"
    say "  1) edit $PLIST  (set SERVER_SECRET, GATEWAY_SECRET, ALLOWED_HOSTS, UPSTREAM_URL in EnvironmentVariables)"
    say "  2) launchctl load -w \"$PLIST\""
    say "  3) put HTTPS in front of port 8000"
    ;;
  *)
    die "unsupported OS '$OS' here. Use the container image, or deploy/windows/ on Windows."
    ;;
esac
say "done."
