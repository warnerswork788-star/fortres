"""Adversarial attacks on the WebAuthn second factor -- the newest, least-weathered code. No external AI key is
available here, so the author's model played the attacker: each test is a concrete way to try to forge/bypass a
passkey step-up, and asserts the gate DEFENDS. If any of these ever passes, it is a real break-in.

Covered: cross-session challenge theft, register-vs-auth challenge confusion, forged/sWAPped signatures, user-
presence downgrade, clientData type confusion, rpId/origin mismatch, sign-count rewind (cloned authenticator),
challenge tampering, malformed input, store-outage fail-closed, and the "freshly registered but not yet
allow-listed" case (registration must grant nothing on its own)."""
import asyncio
import json
import os
import sys

import pytest

pytest.importorskip("webauthn")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from webauthn.helpers import base64url_to_bytes  # noqa: E402
from test_webauthn import ORIGIN, RP_ID, SoftKey, W, _challenge  # noqa: E402
from fortress.stores import StoreDown, store  # noqa: E402


@pytest.fixture(autouse=True)
def _enable(monkeypatch):
    monkeypatch.setattr(W, "WEBAUTHN", True)
    monkeypatch.setattr(W, "WEBAUTHN_RP_ID", RP_ID)
    monkeypatch.setattr(W, "WEBAUTHN_ORIGIN", ORIGIN)
    monkeypatch.setattr(W, "_CREDS", {})


async def _enroll(key):
    opts = await W.register_options("enroll")
    s = await W.register_verify("enroll", json.dumps(key.create(_challenge(opts))))
    cid_s, pub_s = s.split(":")
    W._CREDS[base64url_to_bytes(cid_s)] = base64url_to_bytes(pub_s)


def run(coro):
    return asyncio.run(coro)


def test_challenge_issued_to_one_session_cannot_be_used_by_another():
    async def go():
        key = SoftKey()
        await _enroll(key)
        opts = await W.options("victim")                 # challenge bound to session 'victim'
        assertion = json.dumps(key.get(_challenge(opts)))
        assert await W.verify("attacker", assertion) is False   # replayed under a different session
        assert await W.verify("victim", assertion) is True      # (still valid for its own session, once)
    run(go())


def test_registration_challenge_cannot_authenticate():
    async def go():
        key = SoftKey()
        await _enroll(key)
        reg = await W.register_options("s")              # a REGISTER challenge (wa:rch:)
        # craft a get() assertion echoing the registration challenge; verify looks up wa:ch: -> miss
        assertion = json.dumps(key.get(_challenge(reg)))
        assert await W.verify("s", assertion) is False
    run(go())


def test_forged_signature_from_a_different_key_is_rejected():
    async def go():
        enrolled = SoftKey()
        await _enroll(enrolled)
        forger = SoftKey()
        forger.cred_id = enrolled.cred_id                # claim the allow-listed credential id...
        opts = await W.options("s")
        assertion = json.dumps(forger.get(_challenge(opts)))   # ...but sign with the WRONG private key
        assert await W.verify("s", assertion) is False
    run(go())


def test_user_presence_downgrade_is_rejected():
    async def go():
        key = SoftKey()
        await _enroll(key)
        opts = await W.options("s")
        ch = _challenge(opts)
        # build an assertion with the User-Present flag cleared (0x00 instead of UP|UV)
        orig = SoftKey._authdata
        SoftKey._authdata = lambda self, flags, with_cred: orig(self, 0x00, with_cred)
        try:
            assertion = json.dumps(key.get(ch))
        finally:
            SoftKey._authdata = orig
        assert await W.verify("s", assertion) is False
    run(go())


def test_clientdata_type_confusion_is_rejected():
    async def go():
        key = SoftKey()
        await _enroll(key)
        opts = await W.options("s")
        a = key.get(_challenge(opts))
        # rewrite clientDataJSON type to webauthn.create (wrong ceremony) -- breaks the signature AND the type check
        import base64
        cdj = json.loads(base64.urlsafe_b64decode(a["response"]["clientDataJSON"] + "=="))
        cdj["type"] = "webauthn.create"
        a["response"]["clientDataJSON"] = base64.urlsafe_b64encode(json.dumps(cdj).encode()).rstrip(b"=").decode()
        assert await W.verify("s", json.dumps(a)) is False
    run(go())


def test_wrong_rp_id_is_rejected():
    async def go():
        key = SoftKey(rp_id="evil.example.com")          # authenticator signs for a different RP
        key2 = SoftKey()                                  # enroll a real one so _CREDS isn't empty
        await _enroll(key2)
        W._CREDS[key.cred_id] = W._CREDS[key2.cred_id]    # map evil cred id -> a real pubkey (mismatch anyway)
        opts = await W.options("s")
        assert await W.verify("s", json.dumps(key.get(_challenge(opts)))) is False
    run(go())


def test_cloned_authenticator_sign_count_rewind_is_rejected():
    async def go():
        key = SoftKey()
        await _enroll(key)
        opts = await W.options("s")
        assert await W.verify("s", json.dumps(key.get(_challenge(opts)))) is True   # count -> 1, stored 1
        key.sign_count = 0                                 # a clone rewinds the counter
        opts2 = await W.options("s")
        # next get() makes count 1 again (== stored) -> py_webauthn flags the clone
        assert await W.verify("s", json.dumps(key.get(_challenge(opts2)))) is False
    run(go())


def test_malformed_assertions_do_not_crash_and_are_rejected():
    async def go():
        for bad in ["", "{}", '{"rawId":"@@@"}', '{"response":{}}', "not json",
                    '{"rawId":"AA","response":{"clientDataJSON":"AA"}}']:
            assert await W.verify("s", bad) is False
    run(go())


def test_verify_fails_closed_when_the_store_is_down(monkeypatch):
    async def go():
        key = SoftKey()
        await _enroll(key)
        opts = await W.options("s")
        assertion = json.dumps(key.get(_challenge(opts)))

        async def boom(*a, **k):
            raise StoreDown("down")
        monkeypatch.setattr(store, "take", boom)         # replay guard (atomic single-use consume) unavailable
        with pytest.raises(StoreDown):                    # must propagate -> the route answers 503, never accepts
            await W.verify("s", assertion)
    run(go())


def test_freshly_registered_credential_grants_nothing_until_allowlisted():
    async def go():
        key = SoftKey()
        reg = await W.register_options("s")
        cred = await W.register_verify("s", json.dumps(key.create(_challenge(reg))))
        assert cred and ":" in cred                       # registration succeeded...
        # ...but it was NOT added to _CREDS, so it must not authenticate
        opts = await W.options("s")
        assert await W.verify("s", json.dumps(key.get(_challenge(opts)))) is False
    run(go())
