"""Secret sourcing: env (default), a JSON file, and HashiCorp Vault (KV v2 over a mock HTTP server). Also checks
the safety rule -- a configured-but-unreachable/empty backend makes the process exit rather than run keyless --
and that a name absent from the backend falls back to the environment."""
import importlib
import json
import os
import socket
import subprocess
import sys
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


_VARS = ("SECRETS_PROVIDER", "SECRETS_FILE", "SERVER_SECRET", "SERVER_SECRET_OLD", "GATEWAY_SECRET",
         "ADMIN_TOKEN", "VAULT_ADDR", "VAULT_TOKEN", "VAULT_PATH")


@pytest.fixture(autouse=True, scope="module")
def _reset_module_after():
    yield
    # monkeypatch has already restored the environment by now; reload under it so the shared module object is
    # left on the real (default) provider for any later test module. Do NOT mutate os.environ here.
    import fortress.secrets_source as ss
    importlib.reload(ss)


def _fresh(monkeypatch, env):
    """Reload fortress.secrets_source under the given environment (monkeypatch auto-restores after the test)."""
    for v in _VARS:
        monkeypatch.delenv(v, raising=False)
    for k, val in env.items():
        monkeypatch.setenv(k, val)
    import fortress.secrets_source as ss
    importlib.reload(ss)
    return ss


def test_env_provider_is_default(monkeypatch):
    ss = _fresh(monkeypatch, {"SERVER_SECRET": "x" * 40})
    assert ss.provider() == "env"
    assert ss.resolve("SERVER_SECRET") == "x" * 40
    assert ss.resolve("MISSING", "dflt") == "dflt"


def test_file_provider(monkeypatch, tmp_path):
    f = tmp_path / "secrets.json"
    f.write_text(json.dumps({"SERVER_SECRET": "s" * 40, "ADMIN_TOKEN": "a" * 40}))
    ss = _fresh(monkeypatch, {"SECRETS_PROVIDER": "file", "SECRETS_FILE": str(f), "GATEWAY_SECRET": "g" * 32})
    assert ss.provider() == "file"
    assert ss.resolve("SERVER_SECRET") == "s" * 40 and ss.resolve("ADMIN_TOKEN") == "a" * 40
    assert ss.resolve("GATEWAY_SECRET") == "g" * 32          # not in file -> env fallback


def test_file_provider_missing_file_exits(monkeypatch, tmp_path):
    ss = _fresh(monkeypatch, {"SECRETS_PROVIDER": "file", "SECRETS_FILE": str(tmp_path / "nope.json")})
    with pytest.raises(SystemExit):
        ss.resolve("SERVER_SECRET")


def test_bad_provider_exits(monkeypatch):
    ss = _fresh(monkeypatch, {"SECRETS_PROVIDER": "banana"})
    with pytest.raises(SystemExit):
        ss.resolve("SERVER_SECRET")


# ---- Vault (KV v2) over a mock HTTP server ---------------------------------------------------------------
def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def _wait(port, t=10):
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close(); return True
        except OSError:
            time.sleep(0.15)
    return False


MOCK_VAULT = (
    "import os\n"
    "from starlette.applications import Starlette\n"
    "from starlette.responses import JSONResponse\n"
    "from starlette.routing import Route\n"
    "async def kv(r):\n"
    "    if r.headers.get('x-vault-token') != os.environ['TOK']:\n"
    "        return JSONResponse({'errors':['denied']}, status_code=403)\n"
    "    return JSONResponse({'data': {'data': {'SERVER_SECRET': 'v'*40, 'GATEWAY_SECRET': 'w'*32}}})\n"
    "app = Starlette(routes=[Route('/v1/secret/data/fortress', kv)])\n"
)


@pytest.fixture(scope="module")
def vault():
    port = _free_port()
    script = os.path.join(ROOT, "tests", "_mock_vault.py")
    with open(script, "w") as f:
        f.write(MOCK_VAULT)
    env = dict(os.environ, TOK="root-token")
    p = subprocess.Popen([sys.executable, "-m", "uvicorn", "tests._mock_vault:app", "--host", "127.0.0.1",
                          "--port", str(port), "--log-level", "critical"], cwd=ROOT, env=env)
    try:
        assert _wait(port), "mock vault did not start"
        yield "http://127.0.0.1:%d" % port
    finally:
        p.terminate()
        try:
            p.wait(5)
        except Exception:
            p.kill()
        if os.path.exists(script):
            os.remove(script)


def test_vault_provider(monkeypatch, vault):
    ss = _fresh(monkeypatch, {"SECRETS_PROVIDER": "vault", "VAULT_ADDR": vault, "VAULT_TOKEN": "root-token",
                 "VAULT_PATH": "secret/data/fortress", "ADMIN_TOKEN": "env-admin-" + "z" * 30})
    assert ss.provider() == "vault"
    assert ss.resolve("SERVER_SECRET") == "v" * 40 and ss.resolve("GATEWAY_SECRET") == "w" * 32
    assert ss.resolve("ADMIN_TOKEN") == "env-admin-" + "z" * 30     # absent in vault -> env fallback


def test_vault_bad_token_exits(monkeypatch, vault):
    ss = _fresh(monkeypatch, {"SECRETS_PROVIDER": "vault", "VAULT_ADDR": vault, "VAULT_TOKEN": "wrong",
                 "VAULT_PATH": "secret/data/fortress"})
    with pytest.raises(SystemExit):
        ss.resolve("SERVER_SECRET")
