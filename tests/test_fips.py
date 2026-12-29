"""FIPS mode (FORTRESS_PROFILE-independent): Fortress uses only FIPS-approved algorithms. The one non-approved
primitive it would otherwise use -- bare SHA-1 in the HIBP range API -- is disabled under FIPS_MODE; the offline
common-password list still applies. Approved primitives (HMAC-SHA256, TOTP HMAC-SHA1, asymmetric OIDC) stay on."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import breach, config, oidc   # noqa: E402


def _run(coro):
    import asyncio
    return asyncio.new_event_loop().run_until_complete(coro)


def test_fips_defaults_off():
    assert config.FIPS_MODE is False


def test_fips_skips_hibp_sha1_but_keeps_offline_list(monkeypatch):
    called = {"hibp": False}

    async def _boom(_pw):
        called["hibp"] = True
        raise AssertionError("HIBP (SHA-1) must not be called under FIPS")
    monkeypatch.setattr(breach, "_hibp_count", _boom)
    monkeypatch.setattr(breach, "FIPS_MODE", True)
    # a strong, unique password: offline list says nothing; under FIPS, HIBP is skipped -> allowed, no SHA-1 call
    assert _run(breach.screen("S9x!q2v@Lm7rZk3w-unique-passphrase")) is None
    assert called["hibp"] is False
    # the offline common-password list STILL rejects obvious ones under FIPS
    assert _run(breach.screen("password")) is not None


def test_non_fips_still_uses_hibp(monkeypatch):
    seen = {"hibp": False}

    async def _fake(_pw):
        seen["hibp"] = True
        return 0
    monkeypatch.setattr(breach, "_hibp_count", _fake)
    monkeypatch.setattr(breach, "FIPS_MODE", False)
    _run(breach.screen("S9x!q2v@Lm7rZk3w-unique-passphrase"))
    assert seen["hibp"] is True


def test_oidc_alg_pin_is_fips_approved():
    # all pinned OIDC algs are FIPS-approved asymmetric signatures (RSA/ECDSA/RSA-PSS with SHA-2); no HS*, no none
    fips_ok = {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512"}
    assert set(oidc._ASYM_ALGS) <= fips_ok and oidc._ASYM_ALGS
