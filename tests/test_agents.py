"""AI/agent governance (fortress/agents.py): signed agent passports, UA-registry identification, and per-agent
daily budgets. A passport is an HMAC over id+expiry on the session keyring -- so tamper/expiry/wrong-id all fail
closed, and it is tenant-bound like every other token."""
import asyncio
import os
import sys
import time

os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
os.environ.setdefault("TEST_STORE", "memory")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fortress import agents as A  # noqa: E402
from fortress.helpers import _h   # noqa: E402

# config constants freeze at first import, and in the full suite fortress.config is imported (AGENTS unset) before
# this module. Set the knobs agents.py actually reads directly on the module, so the test is import-order
# independent (mirrors how the gate reads agents.AGENTS / agents.AGENT_PASSPORT at request time).
A.AGENT_PASSPORT = True
A.AGENTS = {"partnerbot": {"ua": "PartnerBot/1.0", "budget_day": 2}}
A.AGENT_BUDGET_DAY = 0

HDR = "x-fortress-agent"


def test_passport_roundtrip():
    tok = A.mint_passport("crawler-x", ttl=3600)
    assert A.passport_agent(tok) == "crawler-x"


def test_passport_tamper_rejected():
    tok = A.mint_passport("crawler-x", ttl=3600)
    aid, exp, sig = tok.split(":", 2)
    assert A.passport_agent("%s:%s:%s" % (aid, exp, sig[:-1] + ("0" if sig[-1] != "0" else "1"))) is None
    assert A.passport_agent("attacker:%s:%s" % (exp, sig)) is None      # swapped id -> sig mismatch


def test_passport_expiry_rejected():
    past = int(time.time()) - 5
    tok = "crawler-x:%d:%s" % (past, _h("agent-passport", "crawler-x", str(past)))   # correctly signed but expired
    assert A.passport_agent(tok) is None


def test_identify_passport_beats_ua():
    tok = A.mint_passport("vip", ttl=3600)
    assert A.identify({HDR: tok}, "PartnerBot/1.0") == ("vip", "passport")


def test_identify_ua_registry():
    assert A.identify({}, "Mozilla PartnerBot/1.0 etc") == ("partnerbot", "ua")
    assert A.identify({}, "some random browser") == (None, "")


def test_per_agent_daily_budget():
    async def go():
        # budget_day=2 for partnerbot: 1st and 2nd OK, 3rd over
        r = [await A.over_budget("partnerbot") for _ in range(3)]
        assert r == [False, False, True], r
        # an agent with no configured budget and AGENT_BUDGET_DAY=0 is unlimited
        assert await A.over_budget("unbudgeted") is False
    asyncio.new_event_loop().run_until_complete(go())


def test_mint_rejects_bad_id():
    import pytest
    for bad in ("", "has:colon"):
        with pytest.raises(ValueError):
            A.mint_passport(bad)
