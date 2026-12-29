"""Fail-mode invariants (docs/FAILMODES.md): the gate is fail-closed by default; the few fail-open paths are
explicit and intentional. (The gate-wide store-down -> 503 is additionally covered by attack suite FA20/MW05.)"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

import fortress_app          # noqa: E402,F401  (loads config + modules)
from fortress import config, cae, dpop   # noqa: E402
from fortress import stores             # noqa: E402


def _run(coro):
    import asyncio
    return asyncio.new_event_loop().run_until_complete(coro)


class _DownStore:
    async def exists(self, *a):
        raise stores.StoreDown("down")

    async def add(self, *a):
        raise stores.StoreDown("down")

    async def set(self, *a):
        raise stores.StoreDown("down")


def test_gate_defaults_are_fail_closed():
    # the gate refuses on a store outage unless the operator explicitly opts into availability-first
    assert config.FAIL_OPEN is False
    # HIBP is the documented availability-first exception (a breach-check outage must not block all sign-ins)
    assert config.BREACH_FAIL_OPEN is True


def test_cae_revocation_is_fail_open_on_store_outage(monkeypatch):
    # a store blip must not evict everyone; is_revoked returns False and the normal gates still apply
    monkeypatch.setattr(stores, "store", _DownStore())
    monkeypatch.setattr(cae.stores, "store", _DownStore())
    assert _run(cae.is_revoked("alice@acme.com")) is False


def test_dpop_is_fail_closed_on_store_outage():
    # the DPoP replay check can't verify jti when the store is down -> refuse (fail-closed)
    import importlib.util
    if importlib.util.find_spec("authlib") is None:
        return  # OIDC/DPoP optional dep not installed in this job
    import json
    import time
    from authlib.jose import JsonWebKey, jwt
    key = JsonWebKey.generate_key("EC", "P-256", is_private=True)
    pub = json.loads(key.as_json(is_private=False))
    proof = jwt.encode({"typ": "dpop+jwt", "alg": "ES256", "jwk": pub},
                       {"htm": "GET", "htu": "http://h/api", "iat": int(time.time()), "jti": "fm-1"},
                       key).decode("ascii")
    headers = {"host": "h", "dpop": proof}
    import pytest
    with pytest.raises(dpop.DpopError) as ei:
        _run(dpop.verify("GET", "/api", headers, _DownStore()))
    assert "store" in str(ei.value).lower()


def test_breach_fail_open_knob_is_respected():
    # documented knob exists and is a bool; flipping it to refuse is a supported fail-closed choice
    assert isinstance(config.BREACH_FAIL_OPEN, bool)
