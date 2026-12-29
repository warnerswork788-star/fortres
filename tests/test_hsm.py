"""Optional PKCS#11 / HSM signer. These tests run a REAL PKCS#11 token (SoftHSM) when it and the python-pkcs11
binding are available, and skip otherwise -- so CI (no SoftHSM) stays green while the path is genuinely
exercised wherever a token exists (the dev container, your HSM-equipped runner).

The PKCS#11 provider is a C library that binds to one SOFTHSM2_CONF for the life of the process, so the token is
set up ONCE at import (reloading fortress.config would not re-init the already-loaded provider)."""
import hashlib
import hmac
import os
import shutil
import subprocess  # noqa: S404 - fixed-arg softhsm2-util, test-only
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

_MODULE = next((p for p in ("/usr/lib/softhsm/libsofthsm2.so",
                            "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so") if os.path.exists(p)), None)
_KEY = bytes.fromhex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")


def _have_pkcs11():
    try:
        import pkcs11  # noqa: F401
        return True
    except ImportError:
        return False


_READY = bool(_MODULE and shutil.which("softhsm2-util") and _have_pkcs11())
pytestmark = pytest.mark.skipif(not _READY, reason="SoftHSM + python-pkcs11 not installed")

if _READY:
    # one throwaway token + known key, wired via env BEFORE fortress.config is first imported
    _TMP = tempfile.mkdtemp()
    os.makedirs(_TMP + "/tokens", exist_ok=True)
    with open(_TMP + "/softhsm2.conf", "w") as _f:
        _f.write("directories.tokendir = %s/tokens\nobjectstore.backend = file\n" % _TMP)
    os.environ["SOFTHSM2_CONF"] = _TMP + "/softhsm2.conf"
    os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
    os.environ.setdefault("ALLOWED_HOSTS", "localhost")
    subprocess.run(["softhsm2-util", "--init-token", "--slot", "0", "--label", "fortress",  # noqa: S603,S607
                    "--so-pin", "3537", "--pin", "1234"], check=True, capture_output=True)
    import pkcs11
    from pkcs11 import Attribute, KeyType, ObjectClass
    _tok = pkcs11.lib(_MODULE).get_token(token_label="fortress")
    with _tok.open(rw=True, user_pin="1234") as _s:
        _s.create_object({Attribute.CLASS: ObjectClass.SECRET_KEY, Attribute.KEY_TYPE: KeyType.GENERIC_SECRET,
                          Attribute.LABEL: "fortress-sign", Attribute.VALUE: _KEY,
                          Attribute.SIGN: True, Attribute.VERIFY: True, Attribute.TOKEN: True})

    from fortress import hsm   # noqa: E402
    # Point the signer at our throwaway token directly (no fortress.config reload -- that re-runs config validation)
    hsm.PKCS11_MODULE = _MODULE
    hsm.PKCS11_TOKEN_LABEL = "fortress"
    hsm.PKCS11_KEY_LABEL = "fortress-sign"
    hsm.PKCS11_PIN = "1234"


def test_configured_and_available():
    assert hsm.configured() is True
    assert hsm.available() is True
    assert hsm.status() == "pkcs11"


def test_sign_matches_hmac_sha256():
    # the token's output equals HMAC-SHA256 under the known key -- so the HSM path is a drop-in for the keyring MAC
    data = b"fortress release 1.2.3\n"
    assert hsm.sign(data) == hmac.new(_KEY, data, hashlib.sha256).digest()


def test_verify_roundtrip():
    data = b"config-bundle epoch=7"
    sig = hsm.sign(data)
    assert hsm.verify(data, sig) is True
    assert hsm.verify(data, sig[:-1] + bytes([sig[-1] ^ 1])) is False
    assert hsm.verify(b"tampered", sig) is False


def test_off_when_not_configured(monkeypatch):
    # simulate an unconfigured deployment by clearing the module-level config names hsm reads
    monkeypatch.setattr(hsm, "PKCS11_MODULE", "")
    monkeypatch.setattr(hsm, "PKCS11_TOKEN_LABEL", "")
    assert hsm.configured() is False
    assert hsm.status() == "off"
    with pytest.raises(RuntimeError):
        hsm.sign(b"x")
