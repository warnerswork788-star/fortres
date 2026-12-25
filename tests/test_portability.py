"""Cross-platform portability guards. The gateway must run on Linux, macOS and Windows; the only POSIX-only
feature (a Unix-domain socket to the backend) must fail CLEANLY at startup on a platform without AF_UNIX, not
AttributeError on the first request. These run the import in a subprocess so we can simulate a no-AF_UNIX
platform without affecting this one."""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

BASE_ENV = dict(SERVER_SECRET="portability-test-secret-0123456789abcdef", ALLOWED_HOSTS="127.0.0.1",
                COOKIE_SECURE="false", GATEWAY_SECRET="g" * 32, UPSTREAM_URL="http://app:3000")


def _run(code, extra_env):
    env = dict(os.environ, **BASE_ENV, **extra_env)
    import tempfile
    env["FORTRESS_DATA_DIR"] = tempfile.mkdtemp()
    return subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True)


def test_unix_socket_backend_rejected_cleanly_without_af_unix():
    # simulate Windows / any platform without Unix-domain sockets
    code = "import socket\nif hasattr(socket,'AF_UNIX'): del socket.AF_UNIX\nimport fortress.config\n"
    p = _run(code, {"UPSTREAM_UNIX_SOCKET": "/run/app.sock"})
    assert p.returncode != 0, "should refuse a unix-socket backend where AF_UNIX is absent"
    assert "Unix-domain sockets" in (p.stderr + p.stdout)


def test_unix_socket_backend_accepted_where_af_unix_exists():
    # on a platform WITH AF_UNIX (this one), the same config loads fine
    code = "import socket\nassert hasattr(socket,'AF_UNIX')\nimport fortress.config\nprint('ok')\n"
    p = _run(code, {"UPSTREAM_UNIX_SOCKET": "/run/app.sock"})
    assert p.returncode == 0, p.stderr[-800:]
    assert "ok" in p.stdout


def test_core_imports_without_posix_only_crash():
    # the whole program imports with a minimal config (no unix socket) -- catches any unguarded POSIX-only call
    code = "import fortress_app as F\nassert F.app is not None\nprint('imported')\n"
    p = _run(code, {})
    assert p.returncode == 0, p.stderr[-800:]
    assert "imported" in p.stdout
