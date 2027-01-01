#!/usr/bin/env python3
"""Fortress standalone entry point.

Frozen with PyInstaller into one drop-in executable: no Python runtime needs to exist on the host. The app you
protect can be ANY language, OS or hardware -- Fortress sits in front of it over HTTP (reverse proxy) or beside it
(forward-auth). This runs the same ASGI app as `uvicorn fortress_app:app`, with the slowloris-guarding
GuardedH11Protocol, and also exposes the operator verifiers as subcommands so they need no Python either.

Configuration is entirely through environment variables (identical to the container); see docs/CONFIG.md.

Usage:
  fortress [serve]                      run the gateway (HOST, PORT, LIMIT_CONCURRENCY, ... from the environment)
  fortress version
  fortress verify-audit <audit.jsonl>
  fortress verify-anchor <audit.jsonl> <anchors.jsonl>
  fortress evidence <build|verify|check|baseline> [args...]
  fortress policy-check <args...>
  fortress firewall <args...>
  fortress admin <args...>
"""
import os
import sys

FORTRESS_VERSION = "v34"


def _env_int(name, default):
    try:
        return int(os.environ.get(name) or default)
    except (TypeError, ValueError):
        return default


def serve(argv):
    """Run the gateway. Mirrors the container's uvicorn invocation, but passes the protocol/loop/ws choices
    explicitly (a frozen binary cannot rely on uvicorn's dynamic 'auto' importers)."""
    import uvicorn
    import fortress_app                       # configures logging + policy at import
    http = getattr(fortress_app, "GuardedH11Protocol", "h11")   # slowloris guard; "h11" if the hook is unavailable
    config = uvicorn.Config(
        fortress_app.app,
        host=os.environ.get("HOST", "0.0.0.0"),  # nosec B104 - a gateway binds all interfaces by design; front it with TLS + TRUSTED_PROXIES
        port=_env_int("PORT", 8000),
        http=http,
        loop="asyncio",
        ws="websockets",
        lifespan="auto",
        proxy_headers=False,
        server_header=False,
        timeout_keep_alive=_env_int("TIMEOUT_KEEP_ALIVE", 5),
        limit_concurrency=_env_int("LIMIT_CONCURRENCY", 0) or None,
        ws_max_size=_env_int("WS_MAX_SIZE", 1048576),
        log_level=os.environ.get("UVICORN_LOG_LEVEL", "info").lower(),   # uvicorn wants a lowercase name; Fortress keeps its own LOG_LEVEL
        access_log=(os.environ.get("ACCESS_LOG", "") not in ("", "0", "false", "no")),
    )
    return 0 if uvicorn.Server(config).run() is None else 0


def _tool(module, argv):
    import importlib
    return importlib.import_module("tools." + module).main(argv) or 0


COMMANDS = {
    "serve": serve,
    "version": lambda a: (sys.stdout.write("Fortress %s\n" % FORTRESS_VERSION), 0)[1],
    "verify-audit": lambda a: _tool("verify_audit", a),
    "verify-anchor": lambda a: _tool("verify_anchor", a),
    "evidence": lambda a: _tool("evidence_bundle", a),
    "policy-check": lambda a: _tool("policy_check", a),
    "firewall": lambda a: _tool("fortress_firewall", a),
    "admin": lambda a: _tool("fortress_admin", a),
}


def main():
    argv = sys.argv[1:]
    if argv and argv[0] in ("-h", "--help", "help"):
        sys.stdout.write(__doc__)
        return 0
    if argv and argv[0] in ("-V", "--version"):
        return COMMANDS["version"]([])
    # default subcommand is `serve` (so a bare `./fortress` runs the gateway)
    if not argv or argv[0].startswith("-"):
        cmd, rest = "serve", argv
    else:
        cmd, rest = argv[0], argv[1:]
    fn = COMMANDS.get(cmd)
    if fn is None:
        sys.stderr.write("fortress: unknown command %r\n\n" % cmd)
        sys.stdout.write(__doc__)
        return 2
    return fn(rest)


if __name__ == "__main__":
    sys.exit(main())
