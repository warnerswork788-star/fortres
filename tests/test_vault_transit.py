"""Optional Vault Transit signer. When a `vault` binary is available this starts a throwaway `vault server -dev`,
enables the transit engine and exercises the REAL sign/verify path; otherwise it skips (so CI without Vault stays
green). The signer is pointed at the dev server by setting the module-level config names directly (reloading
fortress.config would re-run config validation)."""
import os
import shutil
import socket
import subprocess  # noqa: S404 - fixed-arg vault dev server, test-only
import sys
import time

import httpx
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "localhost")
sys.path.insert(0, ROOT)

_VAULT = shutil.which("vault") or os.environ.get("VAULT_BIN") or next(
    (p for p in ("/tmp/vaultbin/vault", "/usr/local/bin/vault") if os.path.exists(p)), None)
pytestmark = pytest.mark.skipif(not _VAULT, reason="vault binary not available")

_TOKEN = "root-dev-token-test"


def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


@pytest.fixture(scope="module")
def vault_signer():
    port = _free_port()
    addr = "http://127.0.0.1:%d" % port
    proc = subprocess.Popen(  # noqa: S603
        [_VAULT, "server", "-dev", "-dev-root-token-id=" + _TOKEN, "-dev-listen-address=127.0.0.1:%d" % port],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        h = {"X-Vault-Token": _TOKEN}
        for _ in range(50):                                   # wait for the dev server to accept requests
            try:
                if httpx.get(addr + "/v1/sys/health", timeout=1).status_code < 500:
                    break
            except Exception:                                 # noqa: BLE001
                time.sleep(0.2)
        httpx.post(addr + "/v1/sys/mounts/transit", headers=h, json={"type": "transit"}, timeout=5)
        httpx.post(addr + "/v1/transit/keys/fortress-sign", headers=h, json={}, timeout=5)
        from fortress import vault_transit as vt
        vt.VAULT_ADDR, vt.VAULT_TOKEN = addr, _TOKEN
        vt.VAULT_TRANSIT_MOUNT, vt.VAULT_TRANSIT_KEY = "transit", "fortress-sign"
        vt.VAULT_TIMEOUT = 5.0
        yield vt
    finally:
        proc.terminate()


def test_configured_and_available(vault_signer):
    assert vault_signer.configured() is True
    assert vault_signer.available() is True
    assert vault_signer.status() == "vault"


def test_sign_returns_versioned_mac_and_verifies(vault_signer):
    data = b"fortress release 1.2.3\n"
    mac = vault_signer.sign(data)
    assert isinstance(mac, str) and mac.startswith("vault:v1:")
    assert vault_signer.verify(data, mac) is True


def test_verify_rejects_tampering(vault_signer):
    data = b"config-bundle epoch=7"
    mac = vault_signer.sign(data)
    assert vault_signer.verify(b"tampered", mac) is False
    assert vault_signer.verify(data, mac[:-4] + "AAAA") is False
    assert vault_signer.verify(data, "not-a-vault-mac") is False


def test_off_when_not_configured(vault_signer, monkeypatch):
    monkeypatch.setattr(vault_signer, "VAULT_ADDR", "")
    monkeypatch.setattr(vault_signer, "VAULT_TOKEN", "")
    assert vault_signer.configured() is False
    assert vault_signer.status() == "off"
    with pytest.raises(RuntimeError):
        vault_signer.sign(b"x")
