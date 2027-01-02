"""Adversarial + cross-feature hardening of the platform surfaces (agents, PDP, ssrfguard, attest, metering,
webhooks). These target the paths unit tests skip: cross-tenant forgery, PDP<->gate canonicalization parity (a
drift there is a real authorization bypass), SSRF encoding variants, metering isolation/robustness, mixed audit
chains. New cases only -- the per-module suites cover the happy paths."""
import asyncio
import json
import os
import sys

os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
os.environ.setdefault("TEST_STORE", "memory")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fortress import agents, attest, authz, metering, routes, ssrfguard, tenancy   # noqa: E402

_TENANTS = json.dumps([
    {"id": "acme", "hostnames": ["acme.example.com"], "secret": "acme-primary-secret-key-0123456789ab"},
    {"id": "globex", "hostnames": ["globex.example.com"], "secret": "globex-primary-secret-key-0123456789"},
])


def _reg():
    by_id, by_host = tenancy._parse(_TENANTS)
    return tenancy.Registry(by_id, by_host)


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


# ---- agents: a passport is bound to the tenant that minted it ------------------------------------------------
def test_agent_passport_cannot_cross_tenants():
    r = _reg()
    ta, tb = r.get("acme"), r.get("globex")
    tok = tenancy.use(ta)
    try:
        passport = agents.mint_passport("shared-bot", ttl=3600)
        assert agents.passport_agent(passport) == "shared-bot"      # verifies in its own tenant
    finally:
        tenancy.reset(tok)
    tok = tenancy.use(tb)
    try:
        assert agents.passport_agent(passport) is None              # must NOT verify in another tenant
    finally:
        tenancy.reset(tok)


def test_agent_passport_garbage_never_verifies():
    for bad in ("", "a", "a:b", "a:b:c:d", "::", "x:notanumber:deadbeef", "x:-1:deadbeef",
                "x:99999999999:" + "0" * 64, None):
        assert agents.passport_agent(bad) is None


# ---- PDP: resource canonicalization must match how the gate routes (no over/under-match bypass) --------------
def _decide(resource, action="GET", subject=None, rules=None, default="deny"):
    authz.policy.RULES = rules if rules is not None else [{"path": "/admin", "methods": ["*"], "require": {}}]
    authz.policy.POLICY = True
    authz.POLICY_DEFAULT = default
    identity = authz._identity(subject) if subject else None
    return authz.policy.decide_with(authz.policy.RULES, default, resource, action.upper(), identity)


def test_pdp_canonicalizes_like_the_gate():
    # every spelling a backend would route to /admin must be judged under the /admin rule, not slip to the default
    for r in ("/admin", "/admin/", "/admin/x", "//admin", "/./admin", "/admin/../admin", "/admin%2fx",
              "/admin;p=1", "/admin/%2e%2e/admin"):
        allow, reason = _decide(r, default="deny")
        assert allow is True and reason == "rule:/admin", (r, reason)
    # and a genuinely different path still falls to the default
    assert _decide("/public", default="deny") == (False, "default")


def test_pdp_rejects_malformed_requests():
    async def call(payload, body=None):
        scope = {"type": "http", "method": "POST", "path": "/x", "headers": []}
        sent = []
        raw = body if body is not None else json.dumps(payload).encode()

        async def receive():
            return {"type": "http.request", "body": raw, "more_body": False}

        async def send(m):
            sent.append(m)
        authz.policy.RULES = [{"path": "/x", "methods": ["*"], "require": {}}]
        authz.policy.POLICY = True
        await authz.authz(scope, receive, send)
        return next(m["status"] for m in sent if m["type"] == "http.response.start")

    assert _run(call(None, body=b"[]")) == 400                      # JSON array, not object
    assert _run(call(None, body=b"not json")) == 400
    assert _run(call({"resource": "no-leading-slash", "action": "GET"})) == 400
    assert _run(call({"resource": "/x", "action": 123})) == 400     # action not a string
    assert _run(call({"resource": "/x", "action": "GET", "subject": "nope"})) == 400
    assert _run(call(None, body=b'{"resource":"/x","junk":"' + b"A" * 9000 + b'"}')) == 413   # over cap


# ---- ssrfguard: more encodings of the metadata / link-local address -----------------------------------------
def test_ssrf_encoding_variants_all_blocked():
    for u in ("http://169.254.169.254:8080/", "http://user:pw@169.254.169.254/",          # port + userinfo
              "http://[0:0:0:0:0:ffff:169.254.169.254]/", "http://[0:0:0:0:0:ffff:a9fe:a9fe]/",  # full mapped v6
              "http://2852039166/", "http://[::ffff:169.254.169.254]:443/",
              "http://metadata.google.internal:80/"):
        assert ssrfguard.check(u)[0] is False, u


def test_ssrf_allowlist_cannot_reach_blocked_even_with_catchall():
    assert ssrfguard.check("http://169.254.169.254/", allow=["0.0.0.0/0", "::/0"])[0] is False


# ---- metering: isolation + robustness against abusive quantities / rate cards --------------------------------
def test_metering_isolation_and_quantity_guards():
    r = _reg()

    async def go():
        tok = tenancy.use(r.get("acme"))
        try:
            assert await metering.record("jobs", 10) == 10
            for bad in (0, -5, 2 ** 40, "5", 1.5, None):
                await metering.record("jobs", bad)                  # must not change the counter
            assert await metering.usage_of("jobs", "day") == 10
            assert await metering.record("bad:key", 1) == 0         # ':' would corrupt the store key -> rejected
        finally:
            tenancy.reset(tok)
        tok = tenancy.use(r.get("globex"))
        try:
            assert await metering.usage_of("jobs", "day") == 0      # other tenant isolated
        finally:
            tenancy.reset(tok)
    _run(go())


def test_billing_cost_is_robust_to_bad_rate_cards():
    assert metering.cost({"a": 3}, {"a": "not-a-number"}) == 0.0
    assert metering.cost({"a": 3, "b": 2}, {"a": 1.5}) == 4.5        # unpriced 'b' ignored
    assert metering.cost({"a": "x"}, {"a": 1.0}) == 0.0              # non-numeric usage ignored


# ---- attest: aggregate integrity across mixed chains --------------------------------------------------------
def _chain(path, events, corrupt=False):
    from fortress import audit
    prev, lines = "0" * 64, []
    for seq, ev in enumerate(events):
        ts, inst = 1700000000 + seq, "h"
        m = audit.mac(prev, seq, ts, inst, ev)
        lines.append(json.dumps({"seq": seq, "ts": ts, "instance": inst, "event": ev, "prev": prev, "mac": m}))
        prev = m
    if corrupt:
        rec = json.loads(lines[-1]); rec["mac"] = ("1" if rec["mac"][0] == "0" else "0") + rec["mac"][1:]
        lines[-1] = json.dumps(rec)
    open(path, "w").write("\n".join(lines) + "\n")


def test_attest_one_broken_chain_fails_the_aggregate(tmp_path):
    good, bad = str(tmp_path / "a.log.1"), str(tmp_path / "a.log.2")
    _chain(good, [{"type": "login"}])
    _chain(bad, [{"type": "login"}, {"type": "x"}], corrupt=True)
    st = attest.audit_status([good, bad])
    assert st["chain_intact"] is False                              # ANY broken file fails the whole attestation
    assert st["events_total"] == 3


def test_portal_authenticated_and_domain_entitlement_edges():
    routes.APPS = [
        {"name": "AnyUser", "url": "https://a", "require": {"authenticated": True}},
        {"name": "AcmeOnly", "url": "https://b", "require": {"domains": ["ACME.com"]}},  # case-insensitive
        {"name": "Public", "url": "https://c"},
    ]
    assert [a["name"] for a in routes._entitled(None)] == ["Public"]                      # anonymous: only open app
    acme = {"sub": "u", "email": "Person@Acme.COM", "groups": [], "roles": []}
    assert [a["name"] for a in routes._entitled(acme)] == ["AnyUser", "AcmeOnly", "Public"]
    other = {"sub": "u2", "email": "x@other.com", "groups": [], "roles": []}
    assert [a["name"] for a in routes._entitled(other)] == ["AnyUser", "Public"]          # wrong domain -> no AcmeOnly


def test_attest_signature_detects_any_field_change():
    att = attest.build()
    for path in (("controls", next(iter(att["controls"]))), ("audit", "events_total"), ("generated_at", None)):
        import copy
        m = copy.deepcopy(att)
        if path[1] is None:
            m[path[0]] = 0 if path[0] != "schema" else "x"
        elif path[0] == "controls":
            m["controls"][path[1]] = not m["controls"][path[1]]
        else:
            m["audit"]["events_total"] = 10 ** 9
        assert attest.verify(m)[0] is False
