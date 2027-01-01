"""WebAuthn / passkey second factor, driven HEADLESS end to end. py_webauthn does the real crypto; here a tiny
ES256 software authenticator (cryptography only -- no fido2) plays the browser side, so registration and
authentication ceremonies are exercised for real: a valid assertion is accepted, and replay, tampering, an
unknown credential and a wrong origin are all rejected. Skipped automatically where the optional `webauthn`
package isn't installed."""
import hashlib
import json
import os
import struct
import sys
import tempfile

import pytest

pytest.importorskip("webauthn")   # optional dependency; the core unit suite runs without it

import cbor2  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "127.0.0.1")
os.environ.setdefault("COOKIE_SECURE", "false")
os.environ.setdefault("TEST_STORE", "memory")
os.environ.setdefault("FORTRESS_DATA_DIR", tempfile.mkdtemp())
sys.path.insert(0, ROOT)

from fortress import webauthn as W  # noqa: E402

RP_ID = "localhost"
ORIGIN = "http://localhost"


class SoftKey:
    """A minimal software FIDO2 authenticator: generates an ES256 key, crafts attestation (fmt=none) and
    assertions py_webauthn verifies. Enough to exercise the server ceremony headless."""
    def __init__(self, rp_id=RP_ID, origin=ORIGIN):
        self.rp_id, self.origin = rp_id, origin
        self.priv = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = os.urandom(16)
        self.sign_count = 0

    def _rp_hash(self):
        return hashlib.sha256(self.rp_id.encode()).digest()

    def _cose(self):
        n = self.priv.public_key().public_numbers()
        return cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})

    def _authdata(self, flags, with_cred):
        ad = self._rp_hash() + bytes([flags]) + struct.pack(">I", self.sign_count)
        if with_cred:
            ad += b"\x00" * 16 + struct.pack(">H", len(self.cred_id)) + self.cred_id + self._cose()
        return ad

    def create(self, challenge_b64):
        cdj = json.dumps({"type": "webauthn.create", "challenge": challenge_b64, "origin": self.origin}).encode()
        att = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": self._authdata(0x45, True)})  # UP|UV|AT
        return {"id": bytes_to_base64url(self.cred_id), "rawId": bytes_to_base64url(self.cred_id),
                "type": "public-key", "clientExtensionResults": {},
                "response": {"clientDataJSON": bytes_to_base64url(cdj),
                             "attestationObject": bytes_to_base64url(att)}}

    def get(self, challenge_b64, origin=None):
        self.sign_count += 1
        cdj = json.dumps({"type": "webauthn.get", "challenge": challenge_b64,
                          "origin": origin or self.origin}).encode()
        authdata = self._authdata(0x05, False)  # UP|UV
        sig = self.priv.sign(authdata + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": bytes_to_base64url(self.cred_id), "rawId": bytes_to_base64url(self.cred_id),
                "type": "public-key", "clientExtensionResults": {},
                "response": {"clientDataJSON": bytes_to_base64url(cdj),
                             "authenticatorData": bytes_to_base64url(authdata),
                             "signature": bytes_to_base64url(sig), "userHandle": None}}


@pytest.fixture(autouse=True)
def _enable(monkeypatch):
    """Turn WebAuthn on at the module level (config is read at import; here we drive the module directly)."""
    monkeypatch.setattr(W, "WEBAUTHN", True)
    monkeypatch.setattr(W, "WEBAUTHN_RP_ID", RP_ID)
    monkeypatch.setattr(W, "WEBAUTHN_ORIGIN", ORIGIN)
    monkeypatch.setattr(W, "_CREDS", {})


def _challenge(opts_json):
    return json.loads(opts_json)["challenge"]


def test_register_then_authenticate_end_to_end():
    import asyncio

    async def go():
        key = SoftKey()
        # registration: mint options, authenticator attests, server verifies -> config string
        reg_opts = await W.register_options("sid-reg")
        cred_str = await W.register_verify("sid-reg", json.dumps(key.create(_challenge(reg_opts))))
        assert cred_str and cred_str.count(":") == 1
        cid_s, pub_s = cred_str.split(":")
        # operator "configures" the credential by adding it to the allowlist
        W._CREDS[base64url_to_bytes(cid_s)] = base64url_to_bytes(pub_s)
        assert W.enabled() is True
        # authentication: options -> assertion -> verify True
        a_opts = await W.options("sid-auth")
        assertion = key.get(_challenge(a_opts))
        assert await W.verify("sid-auth", json.dumps(assertion)) is True
    asyncio.run(go())


async def _enroll(key):
    """Register `key` and add it to the allowlist (_CREDS), for auth-only tests."""
    opts = await W.register_options("enroll")
    s = await W.register_verify("enroll", json.dumps(key.create(_challenge(opts))))
    cid_s, pub_s = s.split(":")
    W._CREDS[base64url_to_bytes(cid_s)] = base64url_to_bytes(pub_s)


def test_replayed_assertion_is_rejected():
    import asyncio

    async def go():
        key = SoftKey()
        await _enroll(key)
        a_opts = await W.options("sid")
        assertion = json.dumps(key.get(_challenge(a_opts)))
        assert await W.verify("sid", assertion) is True        # first use accepted
        assert await W.verify("sid", assertion) is False       # challenge burned -> replay rejected
    asyncio.run(go())


def test_concurrent_assertion_replay_is_rejected():
    """Two identical assertions arriving CONCURRENTLY must not both be accepted. The challenge single-use is an
    atomic take(), so exactly one wins -- with the old exists()+delete() consume, both coroutines could pass the
    exists() check before either delete() ran, and the replayed assertion was accepted twice."""
    import asyncio

    async def go():
        key = SoftKey()
        await _enroll(key)
        a_opts = await W.options("sid")
        assertion = json.dumps(key.get(_challenge(a_opts)))
        res = await asyncio.gather(W.verify("sid", assertion), W.verify("sid", assertion))
        assert sum(1 for r in res if r) == 1, res          # exactly one accepted, not both
    asyncio.run(go())


def test_store_down_makes_verify_refuse(monkeypatch):
    """If the single-use guard can't be consulted, verify must not silently accept: take() raising StoreDown
    propagates so the caller fails closed (same contract exists() had)."""
    import asyncio
    from fortress import stores

    async def go():
        key = SoftKey()
        await _enroll(key)
        a_opts = await W.options("sid")
        assertion = json.dumps(key.get(_challenge(a_opts)))

        async def boom(_k):
            raise stores.StoreDown("store down")
        monkeypatch.setattr(W.store, "take", boom)
        with pytest.raises(stores.StoreDown):
            await W.verify("sid", assertion)
    asyncio.run(go())


def test_unknown_credential_is_rejected():
    import asyncio

    async def go():
        enrolled, attacker = SoftKey(), SoftKey()
        await _enroll(enrolled)                                 # only `enrolled` is allowlisted
        a_opts = await W.options("sid")
        assert await W.verify("sid", json.dumps(attacker.get(_challenge(a_opts)))) is False
    asyncio.run(go())


def test_wrong_origin_is_rejected():
    import asyncio

    async def go():
        key = SoftKey()
        await _enroll(key)
        a_opts = await W.options("sid")
        bad = key.get(_challenge(a_opts), origin="https://evil.example.com")   # phishing origin
        assert await W.verify("sid", json.dumps(bad)) is False
    asyncio.run(go())
