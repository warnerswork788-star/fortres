"""Regression (v32 security fix): DPoP must bind a session to ONE key, enforced server-side.

v31 kept the binding only in a client-side cookie (zt_dpop) whose MAC covered the key thumbprint but not the
session, and bound whatever key it saw whenever that cookie was ABSENT. So a thief holding a stolen session cookie
simply left zt_dpop out (or brought a zt_dpop minted for their own session) and got bound to their own key --
defeating the exact attack DPoP exists to stop ("a stolen cookie is useless from another machine")."""
import asyncio
import hashlib
import json
import os
import random
import sys
import time
import uuid

import pytest

pytest.importorskip("authlib")
from authlib.jose import JsonWebKey, jwt   # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("TEST_STORE", "memory")
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
os.environ.setdefault("COOKIE_SECURE", "false")
sys.path.insert(0, ROOT)

import fortress_app as F              # noqa: E402
from fortress import dpop as D        # noqa: E402
from fortress import helpers as FH    # noqa: E402
from fortress.config import DPOP_COOKIE   # noqa: E402

UA = "pytest-dpop-binding"
_n = [random.randrange(1, 200)]


def _ip():
    _n[0] += 1
    return "10.88.%d.%d" % (_n[0] // 250 % 250, _n[0] % 250 + 1)


def _key():
    return JsonWebKey.generate_key("EC", "P-256", is_private=True)


def _proof(key, path="/api/x"):
    pub = json.loads(key.as_json(is_private=False))
    payload = {"htm": "GET", "htu": "http://127.0.0.1" + path, "iat": int(time.time()), "jti": uuid.uuid4().hex}
    return jwt.encode({"typ": "dpop+jwt", "alg": "ES256", "jwk": pub}, payload, key).decode("ascii")


@pytest.fixture(autouse=True)
def _dpop_on(monkeypatch):
    monkeypatch.setattr(D, "DPOP_PATHS", ["/api/"])
    monkeypatch.setattr(D, "_HAVE", True)


def _session(ip):
    token, _ = FH.issue_session(UA, ip)
    return token, hashlib.sha256(token.encode()).hexdigest()[:16]


def _gate(ip, token, key, bind=None):
    cookie = "%s=%s" % (F.COOKIE_NAME, token) + ("; %s=%s" % (DPOP_COOKIE, bind) if bind else "")
    h = {"host": "127.0.0.1", "user-agent": UA, "sec-fetch-site": "same-origin", "cookie": cookie,
         "dpop": _proof(key)}
    ctx = {"upstream": True, "open": False, "addr": ip}
    verdict = asyncio.run(F.Fortress(None).gate(ip, "/api/x", "GET", h, set(), ctx))
    return verdict, ctx.get("dpop_bind")


def test_first_use_binds_and_the_same_key_keeps_working():
    ip = _ip()
    token, _ = _session(ip)
    victim = _key()
    verdict, bind = _gate(ip, token, victim)
    assert verdict is None and bind                      # first protected request: allowed, binding issued
    assert _gate(ip, token, victim, bind)[0] is None     # the owner, same key + binding cookie: allowed


def test_stolen_session_without_the_binding_cookie_is_refused():
    ip = _ip()
    token, _ = _session(ip)
    _verdict, bind = _gate(ip, token, _key())            # the victim binds their key
    assert bind
    verdict, rebind = _gate(ip, token, _key())           # thief: same session cookie, own key, NO zt_dpop
    assert verdict == (401, "DPoP key mismatch; sign in again."), verdict
    assert not rebind                                    # and the session is never re-bound to the thief


def test_binding_cookie_from_another_session_is_refused():
    ip = _ip()
    thief_key = _key()
    t_token, _ = _session(_ip())
    _v, thief_bind = _gate(ip, t_token, thief_key)       # thief binds THEIR OWN session to their key
    assert thief_bind
    v_token, _ = _session(ip)
    _gate(ip, v_token, _key())                           # victim binds theirs
    verdict, _ = _gate(ip, v_token, thief_key, thief_bind)   # victim's session + thief's own binding cookie
    assert verdict == (401, "DPoP key mismatch; sign in again."), verdict


def test_victims_binding_cookie_with_another_key_is_refused():
    ip = _ip()
    token, _ = _session(ip)
    _v, bind = _gate(ip, token, _key())
    verdict, _ = _gate(ip, token, _key(), bind)          # victim's own zt_dpop, but the thief's key
    assert verdict == (401, "DPoP key mismatch; sign in again."), verdict


def test_owners_parallel_first_requests_all_pass():
    # A SPA's first page load fires several API calls at once, none carrying zt_dpop yet: all are the owner's.
    ip = _ip()
    token, _ = _session(ip)
    key = _key()

    async def go():
        f = F.Fortress(None)
        calls = []
        for _ in range(6):
            h = {"host": "127.0.0.1", "user-agent": UA, "sec-fetch-site": "same-origin",
                 "cookie": "%s=%s" % (F.COOKIE_NAME, token), "dpop": _proof(key)}
            calls.append(f.gate(ip, "/api/x", "GET", h, set(), {"upstream": True, "open": False, "addr": ip}))
        return await asyncio.gather(*calls)
    assert asyncio.run(go()) == [None] * 6


def test_binding_survives_loss_of_the_server_record_via_its_own_cookie():
    # The store dropped the record (restart / eviction): the owner's session-bound cookie still pins the key.
    from fortress.stores import store
    ip = _ip()
    token, sid = _session(ip)
    key = _key()
    _v, bind = _gate(ip, token, key)

    async def wipe():                                   # drop the server-side record (every backend)
        await store.delete("dpop:s:" + sid)
        assert not await store.exists("dpop:s:" + sid)
    asyncio.run(wipe())
    assert _gate(ip, token, _key(), bind)[0] == (401, "DPoP key mismatch; sign in again.")   # cookie names the key
    assert _gate(ip, token, key, bind)[0] is None


def test_replay_marks_are_evicted_last_in_the_memory_store():
    from fortress import stores
    for k in ("totp:0:123", "dpop:abc", "dpop:s:sid", "oidc:n:n", "wa:sc:cred", "used:ch"):
        assert k.startswith(stores.PROTECTED_PREFIXES), k

    async def go():
        m = stores.MemoryStore()
        m.MAX, m.LOW = 50, 40
        assert await m.add("totp:0:1", 61)                    # a replay mark: the SHORTEST-lived key
        for i in range(80):                                   # flood of fresh, longer-lived counters
            await m.incr("flood:%d" % i, 3600)
        assert await m.add("totp:0:1", 61) is False           # still there: the code can't be replayed
    asyncio.run(go())


def test_claim_is_atomic_under_concurrency():
    # The binding's store primitive: of 50 concurrent first claims with different values, exactly one wins and
    # every caller sees that same value (the first v32 fix wrote the claim and the key in two steps: on Redis an
    # owner's parallel first request could land in between and be refused).
    from fortress.stores import store

    async def go():
        key = "dpop:s:claim-%s" % uuid.uuid4().hex
        got = await asyncio.gather(*[store.claim(key, v, 60) for v in range(1, 51)])
        assert len(set(got)) == 1 and got[0] in range(1, 51), got
        assert await store.claim(key, 999, 60) == got[0]          # later claims see the winner, never replace it
    asyncio.run(go())
