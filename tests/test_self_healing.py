"""Runtime self-healing for the newer subsystems (v32): each recovers by itself, bounded, without a restart --
and reports 'degraded' (configured but impaired) distinctly from 'off' (not configured). Uses fakes, so it runs
in CI without SoftHSM, Vault or the optional Rust extension."""
import ipaddress
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("TEST_STORE", "memory")
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import fastpath, hsm, vault_transit   # noqa: E402


# ---- HSM: a failed token open is retried after a cooldown, and a stale token is dropped ---------------------
class _FakeKey:
    def sign(self, data, mechanism=None):
        return b"sig:" + data


class _FakeSession:
    def __init__(self, tok):
        self.tok = tok

    def __enter__(self):
        if self.tok.broken:
            raise RuntimeError("session handle invalid")
        return self

    def __exit__(self, *a):
        return False

    def get_key(self, label=None):
        return _FakeKey()


class _FakeToken:
    def __init__(self):
        self.broken = False

    def open(self, user_pin=None):
        return _FakeSession(self)


class _FakeLib:
    """pkcs11.lib(...).get_token(...) that is down for the first `down` opens."""
    def __init__(self, down):
        self.down, self.opens, self.token = down, 0, _FakeToken()

    def lib(self, path):
        return self

    def get_token(self, token_label=None):
        self.opens += 1
        if self.opens <= self.down:
            raise RuntimeError("token not present")
        return self.token


def _hsm(monkeypatch, fake, retry=0.05):
    monkeypatch.setattr(hsm, "_pkcs11", fake)
    monkeypatch.setattr(hsm, "_Mech", type("M", (), {"SHA256_HMAC": "hmac"}))
    monkeypatch.setattr(hsm, "PKCS11_MODULE", "/fake/libpkcs11.so")
    monkeypatch.setattr(hsm, "PKCS11_TOKEN_LABEL", "fortress")
    monkeypatch.setattr(hsm, "PKCS11_KEY_LABEL", "fortress-sign")
    monkeypatch.setattr(hsm, "PKCS11_PIN", "1234")
    monkeypatch.setattr(hsm, "_token", None)
    monkeypatch.setattr(hsm, "_retry_at", 0.0)
    monkeypatch.setattr(hsm, "RETRY_SECONDS", retry)


def test_hsm_recovers_after_cooldown_instead_of_dying(monkeypatch):
    fake = _FakeLib(down=1)
    _hsm(monkeypatch, fake)
    assert hsm.status() == "degraded"               # first open fails: configured but impaired, not 'off'
    assert hsm.available() is False                 # within the cooldown: not re-tried (no hammering)
    assert fake.opens == 1
    time.sleep(0.06)                                # cooldown over -> next call re-opens and succeeds
    assert hsm.status() == "pkcs11"
    assert hsm.sign(b"x") == b"sig:x"


def test_hsm_drops_a_stale_token_and_reopens(monkeypatch):
    fake = _FakeLib(down=0)
    _hsm(monkeypatch, fake)
    assert hsm.sign(b"a") == b"sig:a"
    fake.token.broken = True                        # e.g. the token was re-initialised under us
    try:
        hsm.sign(b"b")
        raise AssertionError("expected the stale-token error to surface")
    except RuntimeError:
        pass
    fake.token = _FakeToken()                       # a fresh token is available again
    assert hsm.sign(b"c") == b"sig:c"               # the stale handle was dropped and the token re-opened
    assert fake.opens == 2


def test_hsm_off_vs_degraded(monkeypatch):
    monkeypatch.setattr(hsm, "PKCS11_MODULE", "")
    monkeypatch.setattr(hsm, "PKCS11_TOKEN_LABEL", "")
    assert hsm.status() == "off"                    # not configured at all
    monkeypatch.setattr(hsm, "PKCS11_MODULE", "/fake/libpkcs11.so")
    monkeypatch.setattr(hsm, "PKCS11_TOKEN_LABEL", "fortress")
    monkeypatch.setattr(hsm, "_pkcs11", None)       # configured, but the python-pkcs11 binding is missing
    assert hsm.status() == "degraded"


# ---- Vault: configured-but-unusable is 'degraded', not 'off' -------------------------------------------------
def test_vault_off_vs_degraded(monkeypatch):
    monkeypatch.setattr(vault_transit, "VAULT_ADDR", "")
    assert vault_transit.status() == "off"
    monkeypatch.setattr(vault_transit, "VAULT_ADDR", "http://127.0.0.1:9")   # nothing listens there
    monkeypatch.setattr(vault_transit, "VAULT_TOKEN", "")                    # and no token either
    assert vault_transit.status() == "degraded"


# ---- Rust fast-path: a native failure falls back to the identical pure-Python predicate ---------------------
class _BrokenAccel:
    calls = 0

    @classmethod
    def any_overlap(cls, *a):
        cls.calls += 1
        raise RuntimeError("native panic")

    @classmethod
    def any_contains(cls, *a):
        cls.calls += 1
        raise RuntimeError("native panic")


def test_fastpath_falls_back_and_reports_degraded(monkeypatch):
    monkeypatch.setattr(fastpath, "_accel", _BrokenAccel)
    monkeypatch.setattr(fastpath, "_broken", False)
    a = ipaddress.ip_network("203.0.113.7/32")
    nets = [ipaddress.ip_network("203.0.113.0/24"), ipaddress.ip_network("2001:db8::/32")]
    assert fastpath.overlaps_any(a, nets) is True       # correct answer despite the native failure
    assert fastpath.subnet_of_any(a, nets) is True
    assert fastpath.status() == "degraded" and fastpath.available() is False
    before = _BrokenAccel.calls
    fastpath.overlaps_any(a, nets)
    assert _BrokenAccel.calls == before                 # disabled for good: no per-request retry storm


def test_fastpath_status_without_extension(monkeypatch):
    monkeypatch.setattr(fastpath, "_accel", None)
    monkeypatch.setattr(fastpath, "_broken", False)
    assert fastpath.status() == "python"
