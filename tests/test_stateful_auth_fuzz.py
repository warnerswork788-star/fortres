"""Stateful protocol fuzz of the auth lifecycle.

The single-shot campaign and parser fuzzers throw known-bad shapes at the gate; this instead lets Hypothesis
drive RANDOM ORDERINGS of the auth state machine -- issue a single-use challenge, consume it, replay it, bind a
DPoP session, try to rebind it to another key, revoke a subject -- and asserts the invariants that must hold
under EVERY interleaving, not just the happy path:

  * single-use: a challenge/nonce/jti is consumable exactly once; a replay (same key, any later moment) loses;
  * binding stickiness: once a session is bound to one DPoP key, no other key can ever take it over, and the
    legitimate key keeps working (trust-on-first-use, enforced server-side via an atomic claim);
  * revocation monotonicity: once a subject is revoked, it stays revoked for its ttl regardless of what else
    happens concurrently.

Everything runs through the REAL production store singleton (Guarded(MemoryStore) here) and the real
dpop.check_binding / cae.revoke code paths -- a model tracks ground truth and every rule cross-checks the code
against it. A failing sequence is shrunk by Hypothesis to a minimal reproducer.
"""
import asyncio
import itertools
import os
import secrets
import sys

os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
os.environ.setdefault("TEST_STORE", "memory")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hypothesis import settings, HealthCheck  # noqa: E402
from hypothesis import strategies as st  # noqa: E402
from hypothesis.stateful import RuleBasedStateMachine, rule, invariant  # noqa: E402

from fortress import cae, dpop  # noqa: E402
from fortress.stores import store  # noqa: E402

# small key spaces so random sequences collide and actually exercise conflicts (reuse, rebind, re-revoke)
_IDS = st.integers(min_value=0, max_value=4)
_RUN = itertools.count()


class AuthLifecycle(RuleBasedStateMachine):
    def __init__(self):
        super().__init__()
        self.loop = asyncio.new_event_loop()
        # Unique per instance in the process-shared store. NOT id(self): CPython reuses an address after an
        # instance is GC'd, so two machines could collide and the second would see the first's leftover binding.
        self.p = "fuzz:%d:%s:" % (next(_RUN), secrets.token_hex(4))
        self.live = {}                                 # token id -> True if issued and not yet consumed
        self.bound = {}                                # session id -> jkt it is bound to (ground truth)
        self.cookie = {}                               # session id -> current bind cookie
        self.revoked = set()                           # subjects revoked (within ttl)

    def _run(self, coro):
        return self.loop.run_until_complete(coro)

    # ---- single-use challenges / nonces / jtis ------------------------------------------------------------
    @rule(k=_IDS)
    def issue(self, k):
        """Mint (or re-mint) a single-use token: it becomes live and consumable exactly once."""
        self._run(store.set("%sch:%d" % (self.p, k), 60))
        self.live[k] = True

    @rule(k=_IDS)
    def consume(self, k):
        """Consume a token: take() must return True IFF it was live, and must flip it to spent atomically."""
        got = self._run(store.take("%sch:%d" % (self.p, k)))
        assert got is bool(self.live.get(k)), (k, got, self.live.get(k))
        self.live[k] = False

    @rule(k=_IDS)
    def replay(self, k):
        """A token that is not currently live can never be consumed (replay/double-spend is always refused)."""
        if not self.live.get(k):
            assert self._run(store.take("%sch:%d" % (self.p, k))) is False

    # ---- DPoP session key binding -------------------------------------------------------------------------
    @rule(sid=_IDS, key=_IDS)
    def bind(self, sid, key):
        """Try to bind session `sid` to DPoP key `key`. First key wins; a different key can NEVER take over a
        session that is already bound, while the bound key keeps succeeding."""
        s = "%ss%d" % (self.p, sid)
        jkt = "jkt-%d" % key
        ok, newc = self._run(dpop.check_binding(s, jkt, self.cookie.get(sid, ""), store))
        prior = self.bound.get(sid)
        expect = prior is None or prior == jkt
        assert ok is expect, (sid, key, ok, prior)
        if ok:
            if prior is None:
                self.bound[sid] = jkt
            if newc:
                self.cookie[sid] = newc

    # ---- revocation ---------------------------------------------------------------------------------------
    def _subj(self, subj):
        return "%su%d" % (self.p, subj)                # instance-unique so revocations can't leak across tests

    @rule(subj=_IDS)
    def revoke(self, subj):
        self._run(cae.revoke(self._subj(subj), ttl=120))
        self.revoked.add(subj)

    @invariant()
    def revoked_stay_revoked(self):
        """Once revoked, a subject reads as revoked for its whole ttl, whatever else happened in between."""
        for subj in self.revoked:
            assert self._run(cae.is_revoked(self._subj(subj))) is True, subj

    def teardown(self):
        try:                                           # best-effort: drop this instance's keys (rest expire)
            for k, _ in self._run(store.scan(self.p, limit=10000)):
                self._run(store.delete(k))
        except Exception:   # noqa: BLE001
            pass
        self.loop.close()


AuthLifecycle.TestCase.settings = settings(
    max_examples=120, stateful_step_count=24, deadline=None,
    suppress_health_check=[HealthCheck.too_slow])
TestAuthLifecycle = AuthLifecycle.TestCase
