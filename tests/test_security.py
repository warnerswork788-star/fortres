"""Security regression tests for fortress_app.py.

Run:  pip install -r requirements-dev.txt && pytest -q
Each test sends requests from its own client IP so bans/limits in one test never affect another.
"""
import asyncio
import json
import os
import stat
import time
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.update(
    SERVER_SECRET="test-fortress-server-secret-0123456789abcdef",
    FORTRESS_DATA_DIR=tempfile.mkdtemp(),
    COOKIE_SECURE="false",
    POW_BITS="8",                 # fast proof-of-work for tests
    NOTES_TOTAL="3",
    NOTES_PER_OWNER="2",
    TRUSTED_PROXIES="127.0.0.1",
    ALLOWED_HOSTS="127.0.0.1",
    STORE=os.environ.get("TEST_STORE", "memory"),
)
sys.path.insert(0, ROOT)

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import fortress_app as F  # noqa: E402


def patch(monkeypatch, name, value):
    """Replace a name wherever Fortress's modules use it (the code lives in the fortress/ package; fortress_app
    only re-exports it)."""
    for m in (F,) + F.MODULES:
        if hasattr(m, name):
            monkeypatch.setattr(m, name, value)

_ip = [0]


def client(modern=True, ip=None):
    _ip[0] += 1
    c = TestClient(F.app, base_url="http://127.0.0.1", client=(ip or "10.9.%d.%d" % divmod(_ip[0], 250), 1234))
    c.headers["user-agent"] = "pytest"
    if modern:
        c.headers["sec-fetch-site"] = "same-origin"
    return c


def login(c):
    ch = c.get("/security/challenge").json()
    n = 0
    while not F.pow_ok(ch["challenge"], str(n), ch["difficulty"]):
        n += 1
    r = c.post("/security/verify", json={"challenge": ch["challenge"], "nonce": str(n)})
    return (r.json()["csrf"] if r.status_code == 200 else None), ch["challenge"], n


def H(csrf):
    return {"x-csrf-token": csrf}


JSON = {"content-type": "application/json"}


# ---------------------------------------------------------------- core flow
def test_login_and_search():
    c = client()
    csrf, _, _ = login(c)
    assert csrf
    assert c.post("/api/search", json={"q": "hi"}, headers=H(csrf)).json() == {"echo": "hi"}


def test_csrf_required():
    c = client()
    login(c)
    assert c.post("/api/search", json={"q": "hi"}).status_code == 401


def test_challenge_replay_rejected():
    c = client()
    _, chal, n = login(c)
    assert c.post("/security/verify", json={"challenge": chal, "nonce": str(n)}).status_code == 403


def test_security_headers():
    r = client().get("/")
    assert "content-security-policy" in r.headers
    assert r.headers["x-frame-options"] == "DENY"


def test_wrong_host_rejected():
    assert client().get("/", headers={"host": "evil.com"}).status_code == 400


def test_honeypot_bans_direct_scanner():
    c = client()
    c.get("/.env")
    assert c.get("/healthz").status_code == 403


# ---------------------------------------------------------------- hostile pages can't lock visitors out
def test_cross_site_verify_spam_cannot_lock_out():
    v = client()
    for _ in range(40):
        v.post("/security/verify", content="x",
               headers={"sec-fetch-site": "cross-site", "content-type": "text/plain"})
    assert login(v)[0] is not None


def test_old_browser_spam_cannot_lock_out():
    ip = "10.8.0.1"
    o = client(modern=False, ip=ip)
    for _ in range(40):
        o.post("/security/verify", content="x", headers={"content-type": "text/plain"})
        o.get("/security/challenge", headers={"accept": "*/*"})
    assert login(client(ip=ip))[0] is not None


def test_old_browser_cross_site_honeypot_no_ban():
    o = client(modern=False)
    for _ in range(3):
        o.get("/.env", headers={"referer": "https://evil.com/x"})
    assert o.get("/").status_code == 200


def test_same_site_request_not_authenticated():
    c = client()
    login(c)
    assert c.get("/api/notes", headers={"sec-fetch-site": "same-site"}).status_code == 401
    assert c.get("/api/notes").status_code == 200


def test_referer_heuristic():
    assert not F.forced_request({"host": "backend:8000", "referer": "http://127.0.0.1/"})
    assert F.forced_request({"host": "127.0.0.1", "referer": "https://evil.com/"})


# ---------------------------------------------------------------- input handling
@pytest.mark.parametrize("body", ['{"q":' + "9" * 5000 + "}", '["x"]', '{"q":NaN}', '{"q":{"a":1}}'])
def test_strict_json(body):
    c = client()
    csrf = login(c)[0]
    assert c.post("/api/search", content=body, headers={**H(csrf), **JSON}).status_code == 400


def test_no_slash_redirect():
    c = client()
    login(c)
    assert c.get("/api/notes/").status_code == 404


def test_chunked_oversize_body_413():
    c = client()
    csrf = login(c)[0]

    def chunks():
        for _ in range(100):
            yield b"x" * 1024
    assert c.post("/api/search", content=chunks(), headers={**H(csrf), **JSON}).status_code == 413


# ---------------------------------------------------------------- notes quotas / eviction
def test_notes_quota_and_eviction():
    a, b, d = client(), client(), client()
    ca, cb, cd = login(a)[0], login(b)[0], login(d)[0]
    for i in range(2):
        assert a.post("/api/notes", json={"text": "a%d" % i}, headers=H(ca)).status_code == 200
    assert b.post("/api/notes", json={"text": "b0"}, headers=H(cb)).status_code == 200      # table full
    # owner at quota must not evict anyone
    assert a.post("/api/notes", json={"text": "x"}, headers=H(ca)).status_code == 429
    assert [x["text"] for x in b.get("/api/notes").json()["notes"]] == ["b0"]
    # a new writer evicts the heaviest owner's oldest note
    assert d.post("/api/notes", json={"text": "d0"}, headers=H(cd)).status_code == 200
    assert [x["text"] for x in a.get("/api/notes").json()["notes"]] == ["a1"]
    F.notes._tx(F.NotesDB._rebuild)
    assert F.notes._rd(lambda c: c.execute("SELECT v FROM meta").fetchone()[0]) == 3


# ---------------------------------------------------------------- stores & helpers
def test_memory_store_bounded_keeps_strikes():
    m = F.MemoryStore()
    m.MAX, m.LOW = 1000, 900

    async def fill():
        await m.incr("st:victim", 600, 5)
        for i in range(1500):
            await m.incr("rl:%d" % i, 20)
    asyncio.run(fill())
    assert len(m.d) <= 1000 and "st:victim" in m.d


def test_sqlite_store_purge_no_crash():
    s = F.SqliteStore(os.path.join(tempfile.mkdtemp(), "s.db"))
    s.MAX = 50

    async def fill():
        for i in range(1200):
            await s.incr("rl:%d" % i, 20)
        return await s.incr("ban:x", 100)
    assert asyncio.run(fill()) == 1


def test_mac_has_no_boundary_collision():
    assert F._h("a\udc80\udc80", "3:1:x") != F._h("a3:", "x")


def test_xff_lines_joined():
    scope = {"client": ("127.0.0.1", 1),
             "headers": [(b"x-forwarded-for", b"9.9.9.9"), (b"x-forwarded-for", b"8.8.8.8")]}
    assert F.client_ip(scope) == "8.8.8.8"


def test_trusted_proxy_never_banned():
    px = client(ip="127.0.0.1")
    px.get("/.env")
    assert px.get("/").status_code == 200


def test_requires_allowed_hosts():
    env = {k: v for k, v in os.environ.items() if k != "ALLOWED_HOSTS"}
    p = subprocess.run([sys.executable, "-c", "import fortress_app"], cwd=ROOT, env=env,
                       capture_output=True, text=True)
    assert p.returncode != 0 and "ALLOWED_HOSTS" in p.stderr


def _import_with(**overrides):
    env = dict(os.environ, **overrides)
    return subprocess.run([sys.executable, "-c", "import fortress_app"], cwd=ROOT, env=env,
                          capture_output=True, text=True)


def test_warns_on_a_weak_server_secret():
    # long but low-entropy (one distinct char): imports fine, but warns loudly -- it keys sessions and bans.
    p = _import_with(SERVER_SECRET="x" * 40)
    assert p.returncode == 0 and "SERVER_SECRET looks weak" in p.stderr
    # a proper high-entropy secret is silent
    assert "SERVER_SECRET looks weak" not in _import_with(SERVER_SECRET="Zq7-" + "AbCdEf90" * 5).stderr


def test_warns_on_fail_open_in_edge_mode():
    p = _import_with(UPSTREAM_URL="http://127.0.0.1:3000", GATEWAY_SECRET="g" * 32, FAIL_OPEN="true")
    assert p.returncode == 0 and "FAIL_OPEN" in p.stderr and "UNCHECKED" in p.stderr
    assert "ALLOWED THROUGH UNCHECKED" not in _import_with(
        UPSTREAM_URL="http://127.0.0.1:3000", GATEWAY_SECRET="g" * 32, FAIL_OPEN="false").stderr


def test_warns_when_gateway_has_no_shared_secret():
    # without GATEWAY_SECRET the app can't tell gate traffic from a direct bypass.
    p = _import_with(UPSTREAM_URL="http://127.0.0.1:3000")
    assert p.returncode == 0 and "GATEWAY_SECRET is not set" in p.stderr and "bypasses the gate" in p.stderr


_PROD = dict(COOKIE_SECURE="true", ALLOWED_HOSTS="example.com")
_STRONG = "Zq7-" + "AbCdEf90" * 5                 # 44 chars, many distinct: passes the weak-secret check


def test_refuses_weak_secret_in_production():
    assert _import_with(SERVER_SECRET="x" * 40, **_PROD).returncode != 0
    assert "too weak for a production" in _import_with(SERVER_SECRET="x" * 40, **_PROD).stderr
    assert _import_with(SERVER_SECRET=_STRONG, **_PROD).returncode == 0     # strong secret starts


# ---------------------------------------------------------------- key rotation (SERVER_SECRET_OLD)
_ROT = """
import os
os.environ["ALLOWED_HOSTS"]="localhost"; os.environ["COOKIE_SECURE"]="false"
os.environ["SERVER_SECRET"]=%r
import fortress_app as F
tok, _ = F.issue_session("UA", "1.2.3.4")           # issued under the primary key
print("TOKEN", tok)
"""
_VERIFY = """
import os
os.environ["ALLOWED_HOSTS"]="localhost"; os.environ["COOKIE_SECURE"]="false"
os.environ["SERVER_SECRET"]=%r
os.environ["SERVER_SECRET_OLD"]=%r
import fortress_app as F
print("OK" if F.check_session(%r, "UA", "1.2.3.4", None) else "FAIL")
"""
_OLD = "old-secret-" + "AbCdEf90" * 4                 # 43 chars, strong
_NEW = "new-secret-" + "Zq7xWv21" * 4


def _run(src):
    return subprocess.run([sys.executable, "-c", src], cwd=ROOT, capture_output=True, text=True,
                          env=dict(os.environ)).stdout


def test_rotation_old_cookie_still_verifies():
    tok = [l[6:] for l in _run(_ROT % _OLD).splitlines() if l.startswith("TOKEN ")][0]
    # after rotation: new primary, old key retired to SERVER_SECRET_OLD -> old cookie keeps working
    assert "OK" in _run(_VERIFY % (_NEW, _OLD, tok))
    # new cookies verify too (primary signs)
    newtok = [l[6:] for l in _run(_ROT % _NEW).splitlines() if l.startswith("TOKEN ")][0]
    assert "OK" in _run(_VERIFY % (_NEW, _OLD, newtok))


def test_rotation_dropping_old_key_rejects_old_cookie():
    tok = [l[6:] for l in _run(_ROT % _OLD).splitlines() if l.startswith("TOKEN ")][0]
    # once the old key is gone from the keyring entirely, its cookies no longer verify
    assert "FAIL" in _run(_VERIFY % (_NEW, "", tok))


def test_rotation_refuses_short_retired_key():
    p = _import_with(SERVER_SECRET=_STRONG, SERVER_SECRET_OLD="tooshort", ALLOWED_HOSTS="localhost",
                     COOKIE_SECURE="false")
    assert p.returncode != 0 and "SERVER_SECRET_OLD" in p.stderr


def test_refuses_fail_open_in_production_without_ack():
    assert _import_with(SERVER_SECRET=_STRONG, FAIL_OPEN="true", **_PROD).returncode != 0
    assert _import_with(SERVER_SECRET=_STRONG, FAIL_OPEN="true", FAIL_OPEN_ACK="true", **_PROD).returncode == 0


def test_refuses_gateway_without_secret_in_production():
    base = dict(SERVER_SECRET=_STRONG, UPSTREAM_URL="http://127.0.0.1:3000", **_PROD)
    assert _import_with(**base).returncode != 0
    assert "without GATEWAY_SECRET" in _import_with(**base).stderr
    assert _import_with(GATEWAY_SECRET="g" * 32, **base).returncode == 0          # secret set -> starts
    assert _import_with(GATEWAY_NO_SECRET_ACK="true", **base).returncode == 0      # explicit ack -> starts


def test_connection_cap_groups_ipv6_by_64():
    """One IPv6 /64 is one client for the per-IP connection cap (as for bans)."""
    assert F.normalize_ip("2001:db8::1") == F.normalize_ip("2001:db8::ffff:1")
    assert F.normalize_ip("2001:db8::1") != F.normalize_ip("2001:db8:0:1::1")


def test_guarded_protocol_available():
    assert F.GuardedH11Protocol.__mro__[1].__name__ == "H11Protocol"


@pytest.mark.parametrize("bad", ["a\x85b", "a\x9bb", "a\u2028b", "a\u2029b", "a\x00b", "a\u202eb"])
def test_clean_text_rejects_controls(bad):
    assert F.clean_text(bad) is None


def test_clean_text_keeps_real_text():
    assert F.clean_text("Café \U0001F44D\u200d 你好") is not None


def test_source_has_no_invisible_characters():
    import re
    for name in ("fortress_app.py", "tests/test_security.py", "attacks/run_attacks.py"):
        text = open(os.path.join(ROOT, name), encoding="utf-8").read()
        assert not re.search("[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff\u2028\u2029]", text), name


@pytest.mark.parametrize("hosts,ok", [("example.com", False), ("*", False), ("127.0.0.1", True),
                                      ("localhost,10.0.0.5", True), ("[::1]", True), ("app.example.com,127.0.0.1", False)])
def test_insecure_cookies_only_on_local_hosts(hosts, ok):
    env = dict(os.environ, ALLOWED_HOSTS=hosts, COOKIE_SECURE="false")
    p = subprocess.run([sys.executable, "-c", "import fortress_app"], cwd=ROOT, env=env, capture_output=True, text=True)
    assert (p.returncode == 0) == ok, p.stderr[-300:]


# ---------------------------------------------------------------- Cloudflare in front of the proxy (Render)
def _scope(peer, xff, cf=()):
    hs = [(b"x-forwarded-for", xff.encode())] + [(b"cf-connecting-ip", v.encode()) for v in cf]
    return {"client": (peer, 1), "headers": hs}


@pytest.mark.parametrize("peer,xff,cf,want", [
    ("127.0.0.1", "6.6.6.6, 104.16.0.5", ["9.9.9.9"], "9.9.9.9"),             # real visitor behind Cloudflare
    ("127.0.0.1", "6.6.6.6, ::ffff:104.16.0.5", ["9.9.9.9"], "9.9.9.9"),      # IPv4-mapped edge
    ("8.8.8.8", "104.16.0.5", ["1.1.1.1"], "8.8.8.8"),                         # direct client faking it all
    ("127.0.0.1", "5.5.5.5", ["1.1.1.1"], "5.5.5.5"),                          # no Cloudflare hop: header ignored
    ("127.0.0.1", "104.16.0.9, 5.5.5.5", ["1.1.1.1"], "5.5.5.5"),              # fake edge before the real hop
    ("127.0.0.1", "6.6.6.6, 104.16.0.5", ["9.9.9.9", "7.7.7.7"], "104.16.0.5"),  # duplicates: no choice given
    ("127.0.0.1", "6.6.6.6, 104.16.0.5", ["104.16.0.7"], "104.16.0.7"),        # Worker traffic: own identity
    ("127.0.0.1", "6.6.6.6, 104.16.0.5", ["junk"], "104.16.0.5"),
])
def test_cloudflare_client_ip(peer, xff, cf, want):
    assert F.client_ip(_scope(peer, xff, cf)) == want


def test_cloudflare_worker_address_can_be_banned():
    who = F.normalize_ip("2a06:98c0:3600::103")
    asyncio.run(F.strike(who, 100, "test", "/"))
    assert asyncio.run(F.store.get("ban:" + who))


def test_trusted_ipv6_proxy_prefix_is_not_banned(monkeypatch):
    """An offence attributed to a trusted IPv6 proxy's own address (which client_ip collapses to a /64) must not
    ban it: _trusted has to recognise the CIDR form, or one offence locks out every visitor behind that proxy."""
    import ipaddress
    from fortress import helpers as FH
    monkeypatch.setattr(FH, "TRUSTED", [ipaddress.ip_network("2001:db8::/48")])
    who = FH.normalize_ip("2001:db8:0:1::5")              # -> "2001:db8:0:1::/64", inside the trusted /48
    assert "/" in who and FH._trusted(who)                # regression: ip_address() can't parse this; _in can
    asyncio.run(FH.strike(who, 100, "test", "/"))
    assert not asyncio.run(FH.store.get("ban:" + who))


def test_trusted_ipv4_mapped_proxy_is_recognised(monkeypatch):
    """An IPv4 proxy seen as its IPv4-mapped IPv6 form (process bound to ::) must still count as trusted, or XFF
    is ignored and offences are wrongly pinned to the proxy. _trusted has to unwrap ::ffff: like normalize_ip."""
    import ipaddress
    from fortress import helpers as FH
    monkeypatch.setattr(FH, "TRUSTED", [ipaddress.ip_network("10.0.0.1/32")])
    assert FH._trusted("::ffff:10.0.0.1")                 # regression: bare _trusted did not unwrap the mapping
    assert not FH._trusted("::ffff:10.0.0.2")


# ---------------------------------------------------------------- gateway mode settings
@pytest.mark.parametrize("extra,ok", [
    ({"UPSTREAM_URL": "http://app:3000"}, True),
    ({"UPSTREAM_URL": "https://internal.example/base"}, True),
    ({"UPSTREAM_URL": "ftp://app"}, False),
    ({"UPSTREAM_URL": "http://user:pw@app:3000"}, False),
    ({"UPSTREAM_URL": "http://app:99999"}, False),
    ({"UPSTREAM_URL": "http://app:3000/?x=1"}, False),
    ({"UPSTREAM_URL": "http://app:3000", "GATEWAY_SECRET": "short"}, False),
    ({"UPSTREAM_URL": "http://app:3000", "GATEWAY_OPEN_PATHS": "/webhooks/../admin"}, False),
    ({"UPSTREAM_URL": "http://app:3000", "GATEWAY_OPEN_PATHS": "/hooks%2f"}, False),
    ({"UPSTREAM_URL": "http://app:3000", "GATEWAY_OPEN_PATHS": "/webhooks/stripe,/api/public/"}, True),
    ({"UPSTREAM_URL": "http://app:3000", "GATEWAY_METHODS": "GET,TRACE"}, False),
])
def test_gateway_settings_validated(extra, ok):
    env = dict(os.environ, **extra)
    p = subprocess.run([sys.executable, "-c", "import fortress_app"], cwd=ROOT, env=env, capture_output=True, text=True)
    assert (p.returncode == 0) == ok, p.stderr[-300:]


def test_gateway_never_forwards_gate_cookie():
    assert F._strip_own_cookie("a=1; zt_clearance=x; __Host-zt_clearance=y; b=2") == "a=1; b=2"
    assert F._strip_own_cookie("zt_clearance=x") == ""


def test_gateway_makes_caching_private():
    assert F._private_cache("public, max-age=60, s-maxage=600") == "private, max-age=60"
    assert F._private_cache("no-store") == "private, no-store"


# ---------------------------------------------------------------- verified search engines (simulated DNS)
def _fake_dns(monkeypatch, ptr, fwd):
    calls = []

    def p(addr):
        calls.append(addr)
        if addr not in ptr:
            raise OSError("no ptr")
        return ptr[addr]
    patch(monkeypatch, "_resolve_ptr", p)
    patch(monkeypatch, "_resolve_fwd", lambda name: set(fwd.get(name, ())))
    patch(monkeypatch, "_crawl_cache", {})
    patch(monkeypatch, "_crawl_budget", [0, 0])
    return calls


GBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"


@pytest.mark.parametrize("ptr,fwd,ok", [
    ("crawl-66-249-66-1.googlebot.com", {"66.249.66.1"}, True),           # real Googlebot
    ("crawl-66-249-66-1.googlebot.com.", {"66.249.66.1"}, True),          # trailing dot
    ("crawl-66-249-66-1.googlebot.com", {"1.2.3.4"}, False),              # PTR set by attacker, forward differs
    ("66.249.66.1.bc.googleusercontent.com", {"66.249.66.1"}, False),     # any Google Cloud VM
    ("googlebot.com.evil.example", {"66.249.66.1"}, False),               # suffix trick
    ("evilgooglebot.com", {"66.249.66.1"}, False),                        # not a subdomain
])
def test_crawler_verification(monkeypatch, ptr, fwd, ok):
    _fake_dns(monkeypatch, {"66.249.66.1": ptr}, {ptr.rstrip(".").lower(): fwd})
    assert bool(asyncio.run(F.verified_crawler("66.249.66.1", GBOT))) == ok


def test_crawler_requires_matching_user_agent_and_public_ip(monkeypatch):
    calls = _fake_dns(monkeypatch, {"66.249.66.1": "crawl.googlebot.com", "10.0.0.1": "crawl.googlebot.com"},
                      {"crawl.googlebot.com": {"66.249.66.1", "10.0.0.1"}})
    assert asyncio.run(F.verified_crawler("66.249.66.1", "Mozilla/5.0 Firefox")) is None   # no claim, no lookup
    assert asyncio.run(F.verified_crawler("10.0.0.1", GBOT)) is None                       # private address
    assert asyncio.run(F.verified_crawler("66.249.66.1", "bingbot/2.0")) is None           # wrong engine's domain
    assert calls == ["66.249.66.1"]


def test_crawler_cache_is_per_claim(monkeypatch):
    """A wrong claim from a real crawler's address must neither lock the real crawler out nor relabel it."""
    _fake_dns(monkeypatch, {"157.55.39.1": "msnbot-157-55-39-1.search.msn.com"},
              {"msnbot-157-55-39-1.search.msn.com": {"157.55.39.1"}})
    assert asyncio.run(F.verified_crawler("157.55.39.1", GBOT)) is None                    # Bing's machine is not Google
    assert asyncio.run(F.verified_crawler("157.55.39.1", "bingbot/2.0")) == "bingbot"      # real Bing still verified
    assert asyncio.run(F.verified_crawler("157.55.39.1", GBOT)) is None


def test_crawler_lookups_cached_and_capped(monkeypatch):
    calls = _fake_dns(monkeypatch, {}, {})
    now = (int(time.time()) // 60) * 60 + 1.0          # one fixed moment: the cap is per clock minute
    monkeypatch.setattr(F.time, "time", lambda: now)
    for i in range(500):
        asyncio.run(F.verified_crawler("8.8.%d.%d" % (i // 250, i % 250 + 1), GBOT))
    for _ in range(50):
        asyncio.run(F.verified_crawler("8.8.0.1", GBOT))
    assert len(calls) == F.CRAWLER_DNS_MAX, len(calls)     # a fake-Googlebot flood can't become a DNS flood


def test_verified_crawler_reads_pages_but_cannot_write(monkeypatch):
    patch(monkeypatch, "verified_crawler", lambda addr, ua: asyncio.sleep(0, "googlebot"))
    h = {"host": "127.0.0.1", "user-agent": GBOT, "accept": "text/html"}

    async def gate(method):
        ctx = {"upstream": True, "open": False, "addr": "66.249.66.9"}
        return await F.Fortress(None).gate("66.249.66.9", "/page", method, dict(h), set(), ctx), ctx
    (v, ctx) = asyncio.run(gate("GET"))
    assert v is None and ctx["crawler"] == "googlebot"
    if F.GATEWAY:
        assert asyncio.run(gate("POST"))[0] is not None


@pytest.mark.parametrize("extra,ok", [
    ({"FORWARD_AUTH": "nginx", "TRUSTED_PROXIES": "127.0.0.1"}, True),
    ({"FORWARD_AUTH": "caddy", "TRUSTED_PROXIES": "10.0.0.0/8"}, True),
    ({"FORWARD_AUTH": "envoy", "TRUSTED_PROXIES": "10.0.0.0/8"}, True),
    ({"FORWARD_AUTH": "envoy", "TRUSTED_PROXIES": ""}, False),
    ({"FORWARD_AUTH": "nginx", "TRUSTED_PROXIES": ""}, False),                       # anyone could ask
    ({"FORWARD_AUTH": "apache", "TRUSTED_PROXIES": "127.0.0.1"}, False),
    ({"FORWARD_AUTH": "nginx", "TRUSTED_PROXIES": "127.0.0.1", "UPSTREAM_URL": "http://app"}, False),
])
def test_forward_auth_settings_validated(extra, ok):
    env = dict(os.environ, **extra)
    p = subprocess.run([sys.executable, "-c", "import fortress_app"], cwd=ROOT, env=env, capture_output=True, text=True)
    assert (p.returncode == 0) == ok, p.stderr[-300:]


def test_data_dir_owned_by_someone_else_uses_private_subfolder(monkeypatch, tmp_path):
    """Kubernetes/Docker volumes are often root-owned: use a subfolder we own instead of refusing to start."""
    shared = tmp_path / "vol"
    shared.mkdir(mode=0o777)
    real_lstat, me = os.lstat, os.getuid()
    # the volume belongs to someone else; whatever this process creates belongs to "us" (uid 10001)
    monkeypatch.setattr(F.os, "lstat", lambda p: _as_owner(real_lstat(p), 4242 if p == str(shared) else
                                                            (10001 if real_lstat(p).st_uid == me else 4242)))
    monkeypatch.setattr(F.os, "geteuid", lambda: 10001, raising=False)
    monkeypatch.setenv("FORTRESS_DATA_DIR", str(shared))
    d = F._data_dir()
    assert d == os.path.join(str(shared), "fortress-10001")
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700


def test_data_dir_subfolder_planted_as_symlink_refused(monkeypatch, tmp_path):
    shared = tmp_path / "vol"
    shared.mkdir(mode=0o777)
    real_lstat = os.lstat
    monkeypatch.setattr(F.os, "lstat", lambda p: _as_owner(real_lstat(p), 0) if p == str(shared) else real_lstat(p))
    monkeypatch.setattr(F.os, "geteuid", lambda: 10001, raising=False)
    (shared / "fortress-10001").symlink_to(tmp_path)          # another user got there first
    monkeypatch.setenv("FORTRESS_DATA_DIR", str(shared))
    with pytest.raises(SystemExit):
        F._data_dir()


def _as_owner(st, uid):
    return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, uid) + tuple(st)[5:10])


def test_hung_store_fails_closed_fast():
    class Slow:
        async def get(self, key):
            await asyncio.sleep(60)
    t0 = time.time()
    with pytest.raises(F.StoreDown):
        asyncio.run(F.Guarded(Slow()).get("k"))
    assert time.time() - t0 < F.STORE_TIMEOUT + 1


@pytest.mark.parametrize("extra,ok", [
    ({"ALERT_WEBHOOK_URL": "https://hooks.slack.com/services/T/B/x"}, True),
    ({"ALERT_WEBHOOK_URL": "http://127.0.0.1:9000/hook"}, True),
    ({"ALERT_WEBHOOK_URL": "http://hooks.example.com/x"}, False),                # secret sent in clear text
    ({"ALERT_WEBHOOK_URL": "https://user:pw@hooks.example.com/x"}, False),
    ({"ALERT_WEBHOOK_URL": "file:///etc/passwd"}, False),
    ({"METRICS_TOKEN": "short"}, False),
    ({"METRICS_TOKEN": "m" * 32}, True),
    ({"LOG_FORMAT": "json"}, True),
    ({"LOG_FORMAT": "xml"}, False),
    ({"ADMIN_TOKEN": "short"}, False),
    ({"ADMIN_TOKEN": "a" * 32}, True),
    ({"ALLOW_IPS": "192.0.2.0/24,2001:db8::/48"}, True),
    ({"ALLOW_IPS": "0.0.0.0/0"}, False),                     # would switch Fortress off for everyone
    ({"ALLOW_IPS": "not-an-ip"}, False),
    ({"BLOCK_IPS": "198.51.100.0/24"}, True),
    ({"ADMIN_NETWORKS": "10.0.0.0/8"}, True),
    ({"ADMIN_NETWORKS": "nope"}, False),
])
def test_observability_settings_validated(extra, ok):
    env = dict(os.environ, **extra)
    p = subprocess.run([sys.executable, "-c", "import fortress_app"], cwd=ROOT, env=env, capture_output=True, text=True)
    assert (p.returncode == 0) == ok, p.stderr[-300:]


@pytest.mark.parametrize("evil", ["<!channel>", "<!here>", "@here", "@channel", "<https://evil.example|click>",
                                  "[click](https://evil.example)", "\u202e", "\x1b[31m", "\n*bold*", "`code`"])
def test_alert_text_is_inert(evil):
    out = F._alert_text("/x/" + evil)
    for bad in ("<", ">", "@", "[", "](", "\u202e", "\x1b", "\n", "*", "`"):
        assert bad not in out, (evil, out)


def test_metrics_labels_come_from_code_not_requests():
    m = F.Metrics()
    m.inc("fortress_strikes_total", reason='quote" and \\ slash')
    line = [l for l in m.render({}).splitlines() if l.startswith("fortress_strikes_total{")][0]
    assert line == 'fortress_strikes_total{reason="quote\\" and \\\\ slash"} 1'


@pytest.mark.parametrize("name,extra", [("user-agent", "curl/8"), ("sec-fetch-site", "cross-site"),
                                        ("origin", "https://evil.example"), ("referer", "https://evil.example/")])
def test_decision_headers_may_not_repeat(name, extra):
    """Found by fuzzing: a second User-Agent rode along with a valid session. With two copies the gate judges one
    and the app may read the other, so a repeated decision header is refused even with a valid session."""
    c = client()
    csrf, _, _ = login(c)
    assert c.get("/api/notes").status_code == 200
    first = c.headers.get(name) or ("https://127.0.0.1" if name in ("origin", "referer") else "x")
    r = c.get("/api/notes", headers=[(name, first), (name, extra)])
    assert r.status_code == 400


ENVOY_PROBE = r"""
import asyncio, json, httpx, fortress_app as F

async def main():
    out = {}
    async def ask(path, client="127.0.0.1", method="GET", **h):
        t = httpx.ASGITransport(app=F.app, client=(client, 5000))
        async with httpx.AsyncClient(transport=t, base_url="http://127.0.0.1") as c:
            hh = {"x-forwarded-for": "198.51.100.7", "user-agent": "Mozilla/5.0", "accept": "text/html"}
            hh.update(h)
            return (await c.request(method, path, headers=hh)).status_code
    out["no_session"] = await ask("/.fortress/auth/page")
    out["open_path"] = await ask("/.fortress/auth/hooks/in", method="POST", **{"content-type": "application/json"})
    out["bare"] = await ask("/.fortress/auth")
    out["gate_path"] = await ask("/.fortress/auth/.fortress/verify")
    out["stranger"] = await ask("/.fortress/auth/hooks/in", client="203.0.113.9", method="POST")
    print(json.dumps(out))

asyncio.run(main())
"""


def test_envoy_forward_auth_reads_the_request_from_the_path():
    """Envoy's ext_authz keeps the method and puts the visitor's path after /.fortress/auth."""
    env = dict(os.environ, FORWARD_AUTH="envoy", TRUSTED_PROXIES="127.0.0.1", GATEWAY_SECRET="s" * 32,
               GATEWAY_OPEN_PATHS="/hooks/", STORE="memory", ALLOWED_HOSTS="127.0.0.1", COOKIE_SECURE="false")
    env.pop("UPSTREAM_URL", None)
    p = subprocess.run([sys.executable, "-c", ENVOY_PROBE], cwd=ROOT, env=env, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr[-500:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    assert out["no_session"] == 401          # check page for a visitor without a session
    assert out["open_path"] == 200           # the open path is let through as the POST it is
    assert out["bare"] != 200                # no described request: no verdict
    assert out["gate_path"] != 200           # Fortress's own paths are never "your app"
    assert out["stranger"] == 403            # only the proxy may ask


# ---------------------------------------------------------------- failing closed (errors never skip the gate)
from fortress import middleware as M  # noqa: E402


def _broken_gate(exc):
    async def gate(self, *a, **k):
        raise exc
    return gate


@pytest.mark.parametrize("exc, status", [(RuntimeError("bug"), 400), (F.StoreDown("down"), 503)])
def test_gate_error_refuses_instead_of_letting_through(monkeypatch, exc, status):
    """A bug or malformed input inside the gate, or a store outage (FAIL_OPEN off), must never reach the app."""
    monkeypatch.setattr(M.Fortress, "gate", _broken_gate(exc))
    r = client().get("/api/notes")
    assert r.status_code == status
    assert "notes" not in r.text


def test_forward_auth_gate_error_is_a_refusal(monkeypatch):
    patch(monkeypatch, "FORWARD_AUTH", "traefik")
    monkeypatch.setattr(M.Fortress, "gate", _broken_gate(RuntimeError("bug")))
    r = client(ip="127.0.0.1").get("/security/auth", headers={"x-forwarded-uri": "/app", "x-forwarded-method": "GET"})
    assert r.status_code == 400 and "x-fortress-auth" not in r.headers
    monkeypatch.setattr(M.Fortress, "gate", _broken_gate(F.StoreDown("down")))
    r = client(ip="127.0.0.1").get("/security/auth", headers={"x-forwarded-uri": "/app", "x-forwarded-method": "GET"})
    assert r.status_code == 503


@pytest.mark.parametrize("uri, url", [
    ("/hooks/in", "http://127.0.0.1/admin"),       # two different descriptions: pick neither
    (None, "http://[::1/admin"),                     # unparseable
])
def test_nginx_original_url_cannot_disagree(monkeypatch, uri, url):
    patch(monkeypatch, "FORWARD_AUTH", "nginx")
    allowed = []

    async def gate(self, ip, path, *a, **k):
        allowed.append(path)
        return None
    monkeypatch.setattr(M.Fortress, "gate", gate)
    h = {"x-original-url": url}
    if uri:
        h["x-original-uri"] = uri
    r = client(ip="127.0.0.1").get("/security/auth", headers=h)
    assert r.status_code == 403 and r.headers["x-fortress-status"] == "400"     # nginx only understands 401/403
    assert allowed == []


def test_nginx_original_url_alone_is_judged(monkeypatch):
    patch(monkeypatch, "FORWARD_AUTH", "nginx")
    seen = []

    async def gate(self, ip, path, method, h, dup, ctx):
        seen.append((path, method))
        return None
    monkeypatch.setattr(M.Fortress, "gate", gate)
    r = client(ip="127.0.0.1").get("/security/auth", headers={"x-original-url": "http://127.0.0.1/a%2Fb?x=1",
                                                               "x-original-method": "POST"})
    assert r.status_code == 200 and seen == [("/a/b", "POST")]


async def _asgi(path, chunks, delay=None):
    """Raw ASGI request whose body arrives in `chunks`; with `delay`, the client then stalls."""
    msgs = [{"type": "http.request", "body": c, "more_body": True} for c in chunks]
    out = []

    async def receive():
        if msgs:
            return msgs.pop(0)
        await asyncio.sleep(delay or 0)
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(m):
        out.append(m)
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "http",
             "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "",
             "headers": [(b"host", b"127.0.0.1"), (b"content-type", b"application/json"), (b"user-agent", b"pytest")],
             "client": ("10.9.250.1", 1), "server": ("127.0.0.1", 80), "state": {}}
    await F.app(scope, receive, send)
    return next(m["status"] for m in out if m["type"] == "http.response.start")


def test_stalled_body_times_out(monkeypatch):
    """A client that declares a body and then stops sending can't hold a worker."""
    async def gate(self, *a, **k):
        return None
    monkeypatch.setattr(M.Fortress, "gate", gate)
    patch(monkeypatch, "BODY_TIMEOUT", 0.2)
    assert asyncio.run(_asgi("/security/verify", [b'{"challenge": '], delay=5)) == 408


def test_streamed_body_over_the_limit_is_cut_off(monkeypatch):
    """No Content-Length (chunked): counted as it arrives, refused once it passes MAX_BODY."""
    async def gate(self, *a, **k):
        return None
    monkeypatch.setattr(M.Fortress, "gate", gate)
    patch(monkeypatch, "MAX_BODY", 64)
    assert asyncio.run(_asgi("/security/verify", [b" " * 40, b" " * 40])) == 413


# ---------------------------------------------------------------- admin API refusals and outages
import ipaddress  # noqa: E402

ADMIN_T = "A" * 40


def _admin(monkeypatch, nets="10.9.0.0/16"):
    patch(monkeypatch, "ADMIN_TOKEN", ADMIN_T)
    patch(monkeypatch, "ADMIN_NETWORKS", [ipaddress.ip_network(nets)])
    return {"authorization": "Bearer " + ADMIN_T}


def test_admin_right_token_from_outside_admin_networks_refused(monkeypatch):
    auth = _admin(monkeypatch, nets="192.0.2.0/24")
    r = client().get("/security/admin/status", headers=auth)
    assert r.status_code == 403 and "bans" not in r.text


def test_admin_without_a_usable_address_refused(monkeypatch):
    auth = _admin(monkeypatch)

    def broken(scope):
        raise ValueError("no address")
    monkeypatch.setattr(M, "client_ip", broken)
    assert client().get("/security/admin/status", headers=auth).status_code == 403


def test_admin_refused_cleanly_when_the_exact_address_fails(monkeypatch):
    # v32: ADMIN_NETWORKS is checked against the exact address (client_addr); its failure is a clean 403, not a 500
    auth = _admin(monkeypatch)

    def broken(scope):
        raise ValueError("no address")
    monkeypatch.setattr(M, "client_addr", broken)
    assert client().get("/security/admin/status", headers=auth).status_code == 403


def test_admin_block_listed_then_removed_and_store_outage(monkeypatch):
    auth = _admin(monkeypatch)
    c = client()
    assert c.post("/security/admin/block", json={"cidr": "198.51.100.0/24"}, headers=auth).status_code == 200
    st = c.get("/security/admin/status", headers=auth).json()
    assert {"cidr": "198.51.100.0/24", "seconds_left": None} in st["blocked"]      # no ttl: until removed
    assert c.get("/security/admin/unban", headers=auth).status_code == 405          # changes need POST
    assert c.post("/security/admin/remove", json={"list": "block", "cidr": "198.51.100.0/24"},
                  headers=auth).status_code == 200
    assert not any(b["cidr"] == "198.51.100.0/24" for b in c.get("/security/admin/status", headers=auth).json()["blocked"])

    async def down(*a, **k):
        raise F.StoreDown("down")
    monkeypatch.setattr(F.store, "scan", down)
    assert c.get("/security/admin/status", headers=auth).status_code == 503


def test_in_nets_rejects_non_addresses():
    from fortress.admin_api import _in_nets
    assert not _in_nets("unknown", [ipaddress.ip_network("0.0.0.0/0")])


# ---------------------------------------------------------------- WebSockets: errors and tricks never relay
async def _ws(path, headers=(), extensions=None):
    sent = []

    async def receive():
        return {"type": "websocket.connect"}

    async def send(m):
        sent.append(m)
    scope = {"type": "websocket", "asgi": {"version": "3.0"}, "http_version": "1.1", "scheme": "ws", "path": path,
             "raw_path": path.encode(), "query_string": b"", "root_path": "",
             "headers": [(b"host", b"127.0.0.1"), (b"user-agent", b"pytest"), (b"upgrade", b"websocket"),
                         (b"sec-websocket-key", b"dGhlIHNhbXBsZSBub25jZQ=="), (b"sec-websocket-version", b"13")]
             + list(headers), "client": ("127.0.0.1", 1), "server": ("127.0.0.1", 80), "subprotocols": [],
             "extensions": extensions or {}, "state": {}}
    await F.app(scope, receive, send)
    return sent


@pytest.mark.parametrize("exc", [RuntimeError("bug"), F.StoreDown("down")])
def test_gateway_websocket_gate_error_closes(monkeypatch, exc):
    patch(monkeypatch, "GATEWAY", True)
    monkeypatch.setattr(M.Fortress, "gate", _broken_gate(exc))
    relayed = []

    async def relay(*a, **k):
        relayed.append(1)
    patch(monkeypatch, "ws_relay", relay)
    sent = asyncio.run(_ws("/chat"))
    assert relayed == [] and sent == [{"type": "websocket.close", "code": 1008}]


@pytest.mark.parametrize("headers", [
    [(b"origin", b"http://[::1")],                                          # unparseable Origin
    [(b"origin", b"http://127.0.0.1"), (b"cookie", b"fortress_session=notatime.x")],   # forged session deadline
])
def test_gateway_websocket_tricks_close(monkeypatch, headers):
    patch(monkeypatch, "GATEWAY", True)

    async def gate(self, ip, path, method, h, dup, ctx):
        ctx["sid"] = "0123456789abcdef"
        return None
    monkeypatch.setattr(M.Fortress, "gate", gate)
    patch(monkeypatch, "COOKIE_NAME", "fortress_session")
    relayed = []

    async def relay(*a, **k):
        relayed.append(1)
    patch(monkeypatch, "ws_relay", relay)
    sent = asyncio.run(_ws("/chat", headers))
    assert relayed == [] and sent[-1]["type"] == "websocket.close"


def test_forward_auth_websocket_question_answered_over_http(monkeypatch):
    """Caddy asks about a WebSocket with the Upgrade headers on: the answer is an HTTP response, never an accept."""
    patch(monkeypatch, "FORWARD_AUTH", "caddy")
    monkeypatch.setattr(M.Fortress, "gate", _broken_gate(RuntimeError("bug")))
    h = [(b"x-forwarded-uri", b"/chat"), (b"x-forwarded-method", b"GET")]
    sent = asyncio.run(_ws("/security/auth", h, {"websocket.http.response": {}}))
    assert sent[0]["type"] == "websocket.http.response.start" and sent[0]["status"] == 400
    assert not any(m["type"] == "websocket.accept" for m in sent)
    # a server that can't send an HTTP answer on a WebSocket: refused by closing
    assert asyncio.run(_ws("/security/auth", h)) == [{"type": "websocket.close", "code": 1008}]


def test_gateway_websocket_limit_per_address(monkeypatch):
    patch(monkeypatch, "GATEWAY", True)

    async def gate(self, *a, **k):
        return None
    monkeypatch.setattr(M.Fortress, "gate", gate)
    relayed = []

    async def relay(*a, **k):
        relayed.append(1)
    patch(monkeypatch, "ws_relay", relay)
    from fortress import gateway as G
    monkeypatch.setitem(G._ws_open, "ip:127.0.0.1", M.WS_PER_IP)
    assert asyncio.run(_ws("/chat")) == [{"type": "websocket.close", "code": 1013}] and relayed == []
    monkeypatch.setitem(G._ws_open, "ip:127.0.0.1", 0)
    asyncio.run(_ws("/chat"))
    assert relayed == [1] and G._ws_open["ip:127.0.0.1"] == 0          # counted while open, released after


# ---------------------------------------------------------------- store outage with FAIL_OPEN, bans made elsewhere
class _DownStore:
    """Every store call fails, as when Redis is unreachable."""
    def __getattr__(self, name):
        async def down(*a, **k):
            raise F.StoreDown("down")
        return down


def test_fail_open_skips_counters_but_keeps_every_stateless_check(monkeypatch):
    """FAIL_OPEN keeps a verified visitor working through a store outage; it must not open anything else."""
    c = client()
    csrf, _, _ = login(c)
    patch(monkeypatch, "store", _DownStore())
    patch(monkeypatch, "FAIL_OPEN", True)
    assert c.get("/api/notes").status_code == 200                                   # verified visitor still served
    assert client().get("/api/notes").status_code in (401, 403)                     # no session: still refused
    assert c.post("/api/notes", json={"text": "x"}).status_code in (401, 403)       # no CSRF token: still refused
    assert c.get("/api/notes", headers={"host": "evil.example"}).status_code == 400  # wrong Host: still refused
    assert c.get("/.env").status_code == 404                                        # honeypot never reaches the app
    r = client(modern=False).post("/api/notes", content="x=1", headers={"content-type": "text/plain"})
    assert r.status_code == 415
    patch(monkeypatch, "FAIL_OPEN", False)
    assert c.get("/api/notes").status_code == 503                                   # default: outage refuses


def _ban_elsewhere(key):
    """A ban written by another Fortress replica: in the shared store, not in this process's ban cache."""
    asyncio.run(F.store.set("ban:" + key, 600))
    F.BAN_CACHE.pop(key, None)


def test_session_banned_by_another_replica_is_refused():
    c = client()
    csrf, _, _ = login(c)
    token = c.cookies.get(F.COOKIE_NAME)
    sid = __import__("hashlib").sha256(token.encode()).hexdigest()[:16]
    _ban_elsewhere("s:" + sid)
    assert c.get("/api/notes").status_code == 403
    assert F.BAN_CACHE.get("s:" + sid, 0) > time.time()                             # remembered locally from now on


def test_ip_banned_by_another_replica_only_reaches_the_appeal():
    ip = "10.9.251.7"
    _ban_elsewhere(ip)
    assert client(ip=ip).get("/api/notes").status_code == 403
    F.BAN_CACHE.pop(ip, None)
    r = client(ip=ip).get("/security/challenge")
    assert r.status_code == 200 and r.json()["difficulty"] > F.POW_BITS             # the harder appeal challenge


@pytest.mark.parametrize("cl", ["abc", "-1", "1e3", " 5"])
def test_malformed_content_length_refused(cl):
    async def run():
        out = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(m):
            out.append(m)
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
                 "scheme": "http", "path": "/security/verify", "raw_path": b"/security/verify", "query_string": b"",
                 "root_path": "", "headers": [(b"host", b"127.0.0.1"), (b"content-type", b"application/json"),
                                              (b"content-length", cl.encode()), (b"user-agent", b"pytest")],
                 "client": ("10.9.251.20", 1), "server": ("127.0.0.1", 80), "state": {}}
        await F.app(scope, receive, send)
        return next(m["status"] for m in out if m["type"] == "http.response.start")
    assert asyncio.run(run()) == 400


@pytest.mark.parametrize("method, uri", [
    ("get", "/app"), ("GET", "app"), ("", "/app"), ("GET", None), ("G" * 17, "/app"), ("GET", "/a b"),
    ("GET", "/a\x01"), ("GET", "/" + "a" * 8200),
])
def test_forward_auth_malformed_description_refused(monkeypatch, method, uri):
    patch(monkeypatch, "FORWARD_AUTH", "traefik")
    h = {"x-forwarded-method": method}
    if uri is not None:
        h["x-forwarded-uri"] = uri
    try:
        r = client(ip="127.0.0.1").get("/security/auth", headers=h)
    except Exception:                       # the test client itself refuses some control characters
        return
    assert r.status_code == 400 and "x-fortress-verified" not in r.headers


def test_forward_auth_cross_site_websocket_refused(monkeypatch):
    patch(monkeypatch, "FORWARD_AUTH", "traefik")
    c = client(ip="127.0.0.1")
    login(c)                                # a verified visitor: the Origin check is what has to refuse this
    r = c.get("/security/auth", headers={"x-forwarded-uri": "/ws", "x-forwarded-method": "GET",
                                         "x-forwarded-host": "127.0.0.1", "sec-websocket-key": "dGhlIHNhbXBsZQ==",
                                         "origin": "https://evil.example"})
    assert r.status_code == 403 and "Cross-site WebSocket" in r.text


def test_app_crash_is_a_plain_500(monkeypatch):
    """An error inside the app answers 500 without details, and the gate still ran first."""
    async def boom(scope, receive, send):
        raise RuntimeError("secret detail")
    mw = M.Fortress(boom)

    async def gate(self, *a, **k):
        return None
    monkeypatch.setattr(M.Fortress, "gate", gate)
    out = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(m):
        out.append(m)
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET", "scheme": "http",
             "path": "/api/notes", "raw_path": b"/api/notes", "query_string": b"", "root_path": "",
             "headers": [(b"host", b"127.0.0.1"), (b"user-agent", b"pytest")],
             "client": ("10.9.251.30", 1), "server": ("127.0.0.1", 80), "state": {}}
    asyncio.run(mw(scope, receive, send))
    assert next(m["status"] for m in out if m["type"] == "http.response.start") == 500
    assert b"secret" not in b"".join(m.get("body", b"") for m in out)


def test_block_list_survives_a_store_outage(monkeypatch):
    """The admin block list lives in the shared store; an outage must keep the last good list, not empty it."""
    from fortress.acl import ACL
    monkeypatch.setattr(ACL, "nets", {"block": [ipaddress.ip_network("198.51.100.0/24")], "allow": []})
    monkeypatch.setattr(ACL, "loaded", 0.0)                     # due for a refresh
    patch(monkeypatch, "store", _DownStore())
    assert asyncio.run(ACL.match("198.51.100.9")) == "block"
    assert ACL.loaded > 0 and ACL.loading is None               # no retry storm: next refresh after ACL_REFRESH


def test_corrupt_acl_entries_skipped_without_dropping_the_rest(monkeypatch):
    from fortress.acl import ACL

    class Store:
        async def scan(self, prefix, n):
            return [("acl:block:not-a-net", None), ("acl:weird:10.0.0.0/8", None), ("acl:block:203.0.113.0/24", None)]
    patch(monkeypatch, "store", Store())
    monkeypatch.setattr(ACL, "loaded", 0.0)
    monkeypatch.setattr(ACL, "nets", {"block": [], "allow": []})
    assert asyncio.run(ACL.match("203.0.113.5")) == "block"
    assert asyncio.run(ACL.match("10.1.1.1")) is None


GATEWAY_HEADERS_PROBE = r"""
import http.server, json, os, sys, threading
class App(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("content-type", "text/plain")
        self.send_header("x-powered-by", "PHP/5.2")
        self.send_header("set-cookie", "zt_clearance=forged; Path=/")
        self.send_header("set-cookie", "app=1; Path=/")
        self.send_header("cache-control", "public, s-maxage=600")
        if self.path.endswith("/own-hsts"):
            self.send_header("strict-transport-security", "max-age=60")
        self.send_header("content-length", "2")
        self.end_headers()
        self.wfile.write(b"ok")
    def log_message(self, *a):
        pass
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), App)
threading.Thread(target=srv.serve_forever, daemon=True).start()
os.environ["UPSTREAM_URL"] = "http://127.0.0.1:%d" % srv.server_address[1]
import asyncio, httpx, fortress_app as F

async def main():
    out = {}
    t = httpx.ASGITransport(app=F.app, client=("203.0.113.40", 5000))
    async with httpx.AsyncClient(transport=t, base_url="https://127.0.0.1") as c:
        for p in ("/hooks/plain", "/hooks/own-hsts"):
            r = await c.get(p, headers={"user-agent": "Mozilla/5.0"})
            out[p] = {"status": r.status_code, "hsts": r.headers.get_list("strict-transport-security"),
                      "nosniff": r.headers.get("x-content-type-options"), "powered": r.headers.get("x-powered-by"),
                      "server": r.headers.get("server"), "cookies": r.headers.get_list("set-cookie"),
                      "cache": r.headers.get("cache-control")}
    print(json.dumps(out))

asyncio.run(main())
"""


def test_gateway_response_headers_hsts_and_stripping():
    """Gateway mode with secure cookies: HSTS added unless your app sets its own; the app's leaks, its attempt to
    set Fortress's cookie, and shared caching are removed."""
    env = dict(os.environ, COOKIE_SECURE="true", GATEWAY_OPEN_PATHS="/hooks/", GATEWAY_SECRET="s" * 32,
               STORE="memory", ALLOWED_HOSTS="127.0.0.1")
    env.pop("UPSTREAM_URL", None)
    p = subprocess.run([sys.executable, "-c", GATEWAY_HEADERS_PROBE], cwd=ROOT, env=env, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr[-800:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    plain, own = out["/hooks/plain"], out["/hooks/own-hsts"]
    assert plain["status"] == 200 and own["status"] == 200
    assert plain["hsts"] == ["max-age=63072000; includeSubDomains"]
    assert own["hsts"] == ["max-age=60"]                         # the app's own policy wins, never duplicated
    assert plain["nosniff"] == "nosniff" and plain["powered"] is None and plain["server"] in (None, "")
    assert plain["cookies"] == ["app=1; Path=/"]                 # the app can't plant Fortress's cookie
    assert plain["cache"].startswith("private")


# ---------------------------------------------------------------- limits hold across window boundaries
@pytest.fixture
def forget_load():
    """These tests fake a flood (global and per-address load counters, the minting count). Wipe those counters
    afterwards: with a shared store (Redis) they would make the next tests, and Fortress processes started by
    them, think the site is overloaded for a few seconds."""
    yield

    async def wipe():
        for prefix in ("gl:", "ov:", "gm:"):
            for key, _ttl in await F.store.scan(prefix, 100000):
                await F.store.delete(key)
    asyncio.run(wipe())


def _clock(monkeypatch, start):
    t = [start]
    monkeypatch.setattr(F.time, "time", lambda: t[0])
    return t


def test_session_minting_cap_holds_across_minute_boundary(monkeypatch):
    """A bot that times the minute boundary must not mint 2x AUTH_RATE_MAX sessions (found by attack B17)."""
    patch(monkeypatch, "RATE_LIMIT_MAX", 10_000)                         # isolate the session cap under test
    t = _clock(monkeypatch, (int(time.time()) // 60 + 1) * 60 - 0.5)    # half a second before a new minute
    ip = "10.77.%d.%d" % divmod(_ip[0] % 60000 + 1, 250)
    _ip[0] += 1
    minted = 0
    for i in range(2 * F.AUTH_RATE_MAX):
        if i == F.AUTH_RATE_MAX - 2:
            t[0] += 1.0                                                     # 0.5 s into the next minute
        minted += login(client(ip=ip))[0] is not None
    assert minted <= F.AUTH_RATE_MAX, minted


def test_overload_detected_just_after_a_second_boundary(monkeypatch, forget_load):
    """Overload is judged on a sliding second: a flood can't slip forced requests in at the start of each second
    (found by attack O03)."""
    t = _clock(monkeypatch, int(time.time()) + 0.9)

    async def run():
        for _ in range(F.GLOBAL_RATE_MAX + 50):
            await F.store.incr("gl:%d" % int(t[0]), 3)
        t[0] += 0.15                                                         # 0.05 s into the next second
        h = {"host": "127.0.0.1", "user-agent": "pytest", "sec-fetch-site": "cross-site", "accept": "text/html"}
        ctx = {"upstream": F.GATEWAY, "open": False, "addr": "10.78.0.1"}
        return await F.Fortress(None).gate("10.78.0.1", "/", "GET", h, set(), ctx)
    v = asyncio.run(run())
    assert v is not None and v[0] == 503, v


from fortress import helpers as FH  # noqa: E402
from fortress import routes as FR  # noqa: E402


def test_sliding_count_no_double_burst_at_boundary():
    """Per-connection counter (WebSocket messages): a burst just before the boundary still counts just after it,
    and is forgotten once a whole period has passed."""
    c = FH.SlidingCount(10)
    for _ in range(100):
        c.hit(9.9)
    assert c.hit(10.1) == pytest.approx(100)  # 100 x 99% still counted + 1; a fixed window would say 1
    old = FH.SlidingCount(10)
    for _ in range(100):
        old.hit(9.9)
    assert old.hit(25.0) == 1                # more than a whole period later: nothing carried over


def test_appeal_cap_holds_across_hour_boundary(monkeypatch):
    """A banned address can't get 2x APPEAL_MAX tries at the appeal by timing the hour boundary."""
    patch(monkeypatch, "RATE_LIMIT_MAX", 10_000)
    patch(monkeypatch, "AUTH_RATE_MAX", 10_000)                          # isolate the appeal cap under test
    t = _clock(monkeypatch, (int(time.time()) // 3600 + 1) * 3600 - 0.5)
    ip = "10.79.0.%d" % (_ip[0] % 250 + 1)
    _ip[0] += 1
    asyncio.run(F.store.set("ban:" + ip, 7200))
    ok = 0
    for i in range(2 * F.APPEAL_MAX):
        if i == F.APPEAL_MAX - 2:
            t[0] += 1.0                                                     # 0.5 s into the next hour
        ok += login(client(ip=ip))[0] is not None
    assert ok <= F.APPEAL_MAX, ok


def test_pow_boost_does_not_lapse_at_minute_boundary(monkeypatch, forget_load):
    """During a session-minting flood the harder proof-of-work must not drop back at the start of each minute."""
    t = _clock(monkeypatch, (int(time.time()) // 60 + 1) * 60 - 0.5)
    asyncio.run(F.store.incr("gm:%d" % int(t[0] // 60), 120, 4 * F.GLOBAL_MINT_SOFT))
    t[0] += 1.0
    assert client().get("/security/challenge").json()["difficulty"] > F.POW_BITS


def test_overload_share_holds_across_window_boundary(monkeypatch, forget_load):
    """While overloaded, an unknown address that used up its share can't get a fresh one at the window boundary."""
    W = F.RATE_LIMIT_WINDOW
    t = _clock(monkeypatch, (int(time.time()) // W + 1) * W + 0.05)
    ip = "10.80.0.%d" % (_ip[0] % 250 + 1)
    _ip[0] += 1

    async def run():
        await F.store.incr("ov:%s:%d" % (ip, int(t[0] // W) - 1), 2 * W, F.OVERLOAD_IP_MAX + 5)
        for _ in range(F.GLOBAL_RATE_MAX + 50):
            await F.store.incr("gl:%d" % int(t[0]), 3)
        h = {"host": "127.0.0.1", "user-agent": "pytest", "sec-fetch-site": "same-origin", "accept": "text/html"}
        ctx = {"upstream": F.GATEWAY, "open": False, "addr": ip}
        return await F.Fortress(None).gate(ip, "/", "GET", h, set(), ctx)
    v = asyncio.run(run())
    assert v is not None and v[0] == 503, v


def test_notes_quota_holds_across_hour_boundary(monkeypatch):
    t = _clock(monkeypatch, (int(time.time()) // 3600 + 1) * 3600 + 1.0)   # 1 s into a new hour
    ip = "10.81.0.%d" % (_ip[0] % 250 + 1)
    _ip[0] += 1
    c = client(ip=ip)
    csrf = login(c)[0]
    monkeypatch.setattr(FR.notes, "add", lambda owner, text: asyncio.sleep(0, "ok"))   # only the per-IP cap matters
    asyncio.run(F.store.incr("nq:%s:%d" % (ip, int(t[0] // 3600) - 1), 7200, F.NOTES_PER_IP_HOUR))
    assert c.post("/api/notes", json={"text": "hi"}, headers=H(csrf)).status_code == 429


# ---------------------------------------------------------------- login protection (gateway mode)
LOGIN_PROBE = r"""
import http.server, json, os, random, threading, urllib.parse
R = random.randrange(1, 200)          # fresh accounts and addresses each run: a shared Redis remembers old ones
HITS = []
A = "alice%d" % random.randrange(10**9)
class App(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length") or 0))
        HITS.append(body)
        if self.headers.get("content-type", "").startswith("application/json"):
            pw = json.loads(body).get("password")
        else:
            pw = urllib.parse.parse_qs(body.decode()).get("password", [""])[0]
        self.send_response(302 if pw == "right" else 401)
        self.send_header("content-length", "0")
        self.end_headers()
    def do_GET(self):
        self.send_response(200)
        self.send_header("content-length", "2")
        self.end_headers()
        self.wfile.write(b"ok")
    def log_message(self, *a):
        pass
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), App)
threading.Thread(target=srv.serve_forever, daemon=True).start()
os.environ["UPSTREAM_URL"] = "http://127.0.0.1:%d" % srv.server_address[1]
import asyncio, httpx, fortress_app as F

async def post(ip, data=None, json_=None, path="/login"):
    t = httpx.ASGITransport(app=F.app, client=(ip, 5000))
    async with httpx.AsyncClient(transport=t, base_url="http://127.0.0.1") as c:
        r = await c.post(path, data=data, json=json_, headers={"user-agent": "Mozilla/5.0"})
        return r.status_code

async def main():
    out = {}
    out["owner_first"] = await post("198.51.%d.1" % R, {"username": A, "password": "right"})
    before = len(HITS)
    out["spread"] = [await post("203.0.%d.%d" % (R, i), {"username": A, "password": "guess%d" % i})
                     for i in range(1, 11)]
    n = len(HITS)
    out["locked_new_place"] = await post("203.0.%d.50" % R, {"username": A, "password": "right"})
    out["locked_variants"] = [await post("203.0.%d.51" % R, {"username": "  " + A.upper() + " "}),
                              await post("203.0.%d.52" % R, {"email": "ａ" + A[1:]}),   # fullwidth a
                              await post("203.0.%d.53" % R, json_={"username": A.capitalize(), "password": "x"}),
                              await post("203.0.%d.54" % R, {"username": A}, path="/login/")]
    out["reached_app_while_locked"] = len(HITS) - n
    out["owner_still_in"] = await post("198.51.%d.1" % R, {"username": A, "password": "right"})
    out["other_account_ok"] = await post("203.0.%d.60" % R, {"username": "bob" + A, "password": "right"})
    out["forwarded_body"] = HITS[before].decode()
    stuffing = [await post("192.0.%d.9" % R, {"username": "user%d-%s" % (i, A), "password": "x"}) for i in range(25)]
    out["stuffing"] = stuffing
    t = httpx.ASGITransport(app=F.app, client=("192.0.%d.9" % R, 5000))
    async with httpx.AsyncClient(transport=t, base_url="http://127.0.0.1") as c:
        out["stuffer_after"] = (await c.get("/hooks/x", headers={"user-agent": "Mozilla/5.0"})).status_code
    out["account"] = A
    print(json.dumps(out))

asyncio.run(main())
"""


def test_login_protection_end_to_end():
    """Guessing one account's password from many addresses locks it for new places but not for its owner; one
    visitor trying many accounts is banned; spelling tricks don't dodge the count; the form reaches the app intact."""
    env = dict(os.environ, GATEWAY_OPEN_PATHS="/login,/hooks/", LOGIN_PATHS="/login",
               STORE=os.environ.get("TEST_STORE", "memory"), FORTRESS_DATA_DIR=tempfile.mkdtemp(),
               ALLOWED_HOSTS="127.0.0.1", COOKIE_SECURE="false", TRUSTED_PROXIES="127.0.0.1")
    env.pop("UPSTREAM_URL", None)
    p = subprocess.run([sys.executable, "-c", LOGIN_PROBE], cwd=ROOT, env=env, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr[-1500:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    log = p.stderr[-3000:]                                              # Fortress's own log, shown on a failure
    assert out["owner_first"] == 302, log
    assert out["spread"] == [401] * 10, (out, log)   # each guess reached the app and failed
    assert out["locked_new_place"] == 429, (out, log)   # even the right password, from a new place
    assert out["locked_variants"] == [429] * 4, (out, log)
    assert out["reached_app_while_locked"] == 0
    assert out["owner_still_in"] == 302                                 # the owner's own address still gets in
    assert out["other_account_ok"] == 302                               # other accounts unaffected
    assert out["forwarded_body"] == "username=%s&password=guess1" % out["account"]
    assert out["stuffing"][:20] == [401] * 20 and 403 in out["stuffing"]   # banned after LOGIN_VISITOR_MAX
    assert out["stuffer_after"] == 403


@pytest.mark.parametrize("body,ctype,name", [
    (b"username=Bob&password=x", "application/x-www-form-urlencoded", "bob"),
    (b"email=%20Bob%40Example.com", "application/x-www-form-urlencoded; charset=utf-8", "bob@example.com"),
    (b'{"login": "\\uff22ob"}', "application/json", "bob"),
    (b'{"username": 5}', "application/json", None),
    (b'["username"]', "application/json", None),
    (b"password=only", "application/x-www-form-urlencoded", None),
    (b"username=bob", "multipart/form-data; boundary=x", None),       # no real multipart part: names nothing
    (b'--x\r\nContent-Disposition: form-data; name="username"\r\n\r\nBob\r\n--x--\r\n',
     "multipart/form-data; boundary=x", "bob"),                       # a real multipart sign-in is now read
    (b'--x\r\nContent-Disposition: form-data; name=username\r\n\r\nBob\r\n--x--\r\n',
     "multipart/form-data; boundary=x", "bob"),   # unquoted token name, as a lenient backend reads it: not skipped
    (b'--x\r\nContent-Disposition: form-data; name="username"; dummy="filename="\r\n\r\nBob\r\n--x--\r\n',
     "multipart/form-data; boundary=x", "bob"),   # 'filename=' buried in another param is not a real file part
    (b'--x\nContent-Disposition: form-data; name="username"\n\nBob\n--x--\n',
     "multipart/form-data; boundary=x", "bob"),   # LF-only line endings, which lenient parsers accept
    (b'--realbnd\r\nContent-Disposition: form-data; name="username"\r\n\r\nBob\r\n--realbnd--\r\n',
     'multipart/form-data; x="boundary=fake"; boundary=realbnd', "bob"),   # boundary is the real param, not the decoy
    (b'--x\r\nContent-Disposition: form-data; name="username"; filename="a.txt"\r\n\r\nvictim\r\n--x--\r\n',
     "multipart/form-data; boundary=x", None),    # a real file part named like a login field is still a file
])
def test_login_account_name(body, ctype, name):
    from fortress import login as L
    assert L.account_name(body, ctype) == name


def test_login_account_name_reads_the_query_string():
    # Frameworks that merge query and body (Go FormValue, Rails, PHP $_REQUEST) would take the account from the
    # query while a body-only reader counted nothing. The query is now part of what names the account.
    from fortress import login as L
    assert L.account_name(b"password=guess", "application/x-www-form-urlencoded", b"username=victim") == "victim"
    assert L.account_name(b"", "", b"email=Bob%40Example.com") == "bob@example.com"
    # query and body naming different accounts is parameter pollution -> fail closed
    with pytest.raises(L.MalformedLogin):
        L.account_name(b"username=a", "application/x-www-form-urlencoded", b"username=b")


def test_login_account_name_strips_control_characters():
    # control characters (incl. CR/LF) are never part of a real account and must not ride into logs or the key
    from fortress import login as L
    assert L.account_name(b'{"username": "vic\\ntim"}', "application/json") == "victim"


@pytest.mark.parametrize("body,ctype", [
    (b"\xff\xfe", "application/x-www-form-urlencoded"),                   # not UTF-8
    (b'{"username":' + b"[" * 60000, "application/json"),                 # too deeply nested (RecursionError)
    (b"username=a&username=b", "application/x-www-form-urlencoded"),      # duplicate field: which account?
    (b'{"username":"a","username":"b"}', "application/json"),             # duplicate JSON key
    (b"username=a&email=b", "application/x-www-form-urlencoded"),         # two different login fields
    (b'--x\r\nContent-Disposition: form-data; name*=UTF-8\'\'user\r\n\r\nBob\r\n--x--\r\n',
     "multipart/form-data; boundary=x"),                                  # RFC 2231 extended name: can't be sure
])
def test_login_account_name_malformed_fails_closed(body, ctype):
    from fortress import login as L
    with pytest.raises(L.MalformedLogin):
        L.account_name(body, ctype)


def test_login_account_key_is_keyed_hash():
    from fortress import login as L
    k = L.account_key("alice")
    assert len(k) == 32 and "alice" not in k and k == L.account_key("alice") != L.account_key("bob")


@pytest.mark.parametrize("extra,ok", [
    ({"UPSTREAM_URL": "http://app:3000", "LOGIN_PATHS": "/login,/api/session"}, True),
    ({"LOGIN_PATHS": "/login"}, False),                                       # needs gateway mode
    ({"UPSTREAM_URL": "http://app:3000", "LOGIN_PATHS": "login"}, False),
    ({"UPSTREAM_URL": "http://app:3000", "LOGIN_PATHS": "/login", "LOGIN_FAIL_STATUS": "200,abc"}, False),
    ({"UPSTREAM_URL": "http://app:3000", "LOGIN_PATHS": "/login", "LOGIN_FAIL_STATUS": "200,401"}, True),
])
def test_login_settings_validated(extra, ok):
    env = dict(os.environ, **extra)
    env.pop("UPSTREAM_URL", None) if "UPSTREAM_URL" not in extra else None
    p = subprocess.run([sys.executable, "-c", "import fortress_app"], cwd=ROOT, env=env, capture_output=True, text=True)
    assert (p.returncode == 0) == ok, p.stderr[-300:]


# ---------------------------------------------------------------- block lists of known-bad addresses
from fortress import feeds as FD  # noqa: E402
import ipaddress  # noqa: E402,F811

SPAMHAUS_SAMPLE = """{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
{"cidr":"2.56.192.0/22","sblid":"SBL459831","rir":"ripencc"}
{"type":"metadata","timestamp":1733400000,"size":2,"records":2,"copyright":"(c) 2026 The Spamhaus Project SLU"}
"""
TOR_SAMPLE = "185.220.101.1\n185.220.101.2\n2001:67c:e60:c0c:192:42:116:16\n"


def test_blocklist_parse_formats_and_safety(monkeypatch):
    monkeypatch.setattr(FD, "TRUSTED", [ipaddress.ip_network("80.80.80.0/24")])
    nets = {str(n) for n in FD.parse(SPAMHAUS_SAMPLE + TOR_SAMPLE + "\n".join([
        "; comment 9.9.9.9", "# 8.8.8.8 commented out", "garbage 999.1.1.1 12:30:00",
        "10.0.0.0/8", "192.168.1.1", "127.0.0.1", "::1", "fe80::1",          # private / local: never blocked
        "0.0.0.0/0", "4.0.0.0/7", "2000::/12",                                 # far too broad
        "80.80.80.7", "80.80.0.0/16",                                          # your own proxy, or a range holding it
        "203.0.113.9", "45.155.205.9 ; trailing comment"]))}                  # documentation range: never real
    assert nets == {"1.10.16.0/20", "2.56.192.0/22", "185.220.101.1/32", "185.220.101.2/32",
                    "2001:67c:e60:c0c:192:42:116:16/128", "45.155.205.9/32"}


def test_blocklist_matcher():
    m = FD.Matcher([ipaddress.ip_network(x) for x in ("1.10.16.0/20", "203.0.113.9/32", "2001:db8:1::/48")])
    hit = lambda a: ipaddress.ip_address(a) in m                              # noqa: E731
    assert hit("1.10.31.255") and not hit("1.10.32.0") and hit("203.0.113.9") and not hit("203.0.113.10")
    assert hit("2001:db8:1:ffff::1") and not hit("2001:db8:2::1")
    assert hit("::ffff:203.0.113.9")                                           # IPv4-mapped IPv6
    assert m.size == 3


def test_blocklist_refresh_keeps_last_good_copy(monkeypatch, tmp_path):
    import http.server
    import threading
    served = {"status": 200, "body": SPAMHAUS_SAMPLE + "\n".join("45.%d.%d.1" % divmod(i, 250) for i in range(200))}

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            b = served["body"].encode()
            self.send_response(served["status"])
            self.send_header("content-length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = "http://127.0.0.1:%d/list" % srv.server_address[1]
    monkeypatch.setattr(FD, "URLS", [url])
    monkeypatch.setattr(FD, "CACHE", str(tmp_path / "blocklists.json"))
    monkeypatch.setattr(FD.Feeds, "lists", {})
    monkeypatch.setattr(FD.Feeds, "matcher", FD.Matcher([]))
    try:
        asyncio.run(FD.Feeds.refresh())
        assert FD.Feeds.matcher.size == 202 and ipaddress.ip_address("1.10.16.5") in FD.Feeds.matcher
        assert oct(os.stat(FD.CACHE).st_mode & 0o777) == "0o600"
        for status, body in ((500, "x"), (200, ""), (200, "1.2.3.4\n")):     # down, empty, suspiciously shrunk
            served.update(status=status, body=body)
            asyncio.run(FD.Feeds.refresh())
            assert FD.Feeds.matcher.size == 202, (status, body)
        FD.Feeds.lists, FD.Feeds.matcher = {}, FD.Matcher([])                  # a restart without network
        FD.Feeds.load_cache()
        assert FD.Feeds.matcher.size == 202
    finally:
        srv.shutdown()


def test_blocklisted_address_refused_unless_allowlisted(monkeypatch):
    from fortress import acl as A
    monkeypatch.setattr(FD, "URLS", ["https://lists.example/drop"])
    monkeypatch.setattr(FD.Feeds, "next_refresh", time.time() + 3600)       # no download during the test
    monkeypatch.setattr(FD.Feeds, "matcher", FD.Matcher([ipaddress.ip_network("203.0.113.0/24")]))
    assert client(ip="203.0.113.77").get("/healthz").status_code == 403
    assert client(ip="203.0.114.77").get("/healthz").status_code == 200
    monkeypatch.setattr(A, "ALLOW_IPS", [ipaddress.ip_network("203.0.113.77/32")])
    assert client(ip="203.0.113.77").get("/healthz").status_code == 200    # your own allowlist wins


@pytest.mark.parametrize("value,ok", [
    ("spamhaus-drop", True), ("spamhaus-drop,tor-exits", True), ("https://lists.example/drop.txt", True),
    ("http://lists.example/drop.txt", False), ("ftp://x/y", False), ("spamhaus", False),
])
def test_blocklist_settings_validated(value, ok):
    env = dict(os.environ, BLOCKLIST_URLS=value)
    p = subprocess.run([sys.executable, "-c", "import fortress_app"], cwd=ROOT, env=env, capture_output=True, text=True)
    assert (p.returncode == 0) == ok, p.stderr[-300:]


# ---------------------------------------------------------------- IPv6 visitors and the allow/block lists
def test_ipv6_visitor_matched_by_block_and_allow_lists(monkeypatch):
    """Bans group IPv6 by /64, but the lists must see the exact address (found by attack W40: an IPv6 visitor on
    a block list, BLOCK_IPS or the admin block list was let through, and IPv6 allowlisting never applied)."""
    from fortress import acl as A
    monkeypatch.setattr(A, "BLOCK_IPS", [ipaddress.ip_network("2a0d:5600:1::7/128")])
    assert client(ip="2a0d:5600:1::7").get("/healthz").status_code == 403
    assert client(ip="2a0d:5600:2::7").get("/healthz").status_code == 200
    monkeypatch.setattr(A, "BLOCK_IPS", [])
    monkeypatch.setattr(FD, "URLS", ["https://lists.example/drop"])
    monkeypatch.setattr(FD.Feeds, "next_refresh", time.time() + 3600)
    monkeypatch.setattr(FD.Feeds, "matcher", FD.Matcher([ipaddress.ip_network("2a0d:5600:1::/48")]))
    assert client(ip="2a0d:5600:1:9::1").get("/healthz").status_code == 403
    monkeypatch.setattr(A, "ALLOW_IPS", [ipaddress.ip_network("2a0d:5600:1:9::1/128")])
    assert client(ip="2a0d:5600:1:9::1").get("/healthz").status_code == 200        # allowlist wins, exactly
    assert client(ip="2a0d:5600:1:9::2").get("/healthz").status_code == 403        # ...for that address only


@pytest.mark.parametrize("value,block,allow,expected", [
    ("2001:db8:1:2::/64", ["2001:db8:1:2::5/128"], [], "block"),        # a group touching a blocked address
    ("2001:db8:1:2::/64", [], ["2001:db8:1:2::5/128"], None),           # ...but one allowed address doesn't allow it
    ("2001:db8:1:2::/64", [], ["2001:db8:1::/48"], "allow"),            # an allow entry covering the whole group
    ("::ffff:203.0.113.5", ["203.0.113.0/24"], [], "block"),            # IPv4-mapped IPv6 is the IPv4 address
    ("not-an-ip", ["0.0.0.0/0"], [], None),
])
def test_acl_match_address_groups(monkeypatch, value, block, allow, expected):
    from fortress import acl as A
    monkeypatch.setattr(A, "BLOCK_IPS", [ipaddress.ip_network(x) for x in block])
    monkeypatch.setattr(A, "ALLOW_IPS", [ipaddress.ip_network(x) for x in allow])
    monkeypatch.setattr(A.ACL, "nets", {"block": [], "allow": []})
    monkeypatch.setattr(A.ACL, "loaded", time.time() + 3600)
    assert asyncio.run(A.ACL.match(value)) == expected


def test_acl_entries_in_mapped_form_match_their_ipv4(monkeypatch):
    # A block/allow entry written as an IPv4-mapped IPv6 address must match the same visitors as its plain IPv4
    # form; otherwise it would silently do nothing (incoming addresses are normalized to IPv4, so entries must be).
    from fortress import acl as A
    monkeypatch.setenv("BLOCK_IPS", "::ffff:203.0.113.9, ::ffff:198.51.100.0/120")
    nets = A._nets("BLOCK_IPS", "")
    assert [str(n) for n in nets] == ["203.0.113.9/32", "198.51.100.0/24"]
    monkeypatch.setattr(A, "BLOCK_IPS", nets)
    monkeypatch.setattr(A.ACL, "nets", {"block": [], "allow": []})
    monkeypatch.setattr(A.ACL, "loaded", time.time() + 3600)
    assert asyncio.run(A.ACL.match("203.0.113.9")) == "block"           # the mapped single address
    assert asyncio.run(A.ACL.match("198.51.100.42")) == "block"         # inside the mapped range
    assert asyncio.run(A.ACL.match("203.0.113.10")) is None


@pytest.mark.parametrize("value,expected", [
    ("::ffff:9.9.9.9", "9.9.9.9/32"),
    ("::ffff:1.2.3.0/120", "1.2.3.0/24"),
    ("203.0.113.0/24", "203.0.113.0/24"),       # plain IPv4 unchanged
    ("2001:db8::/48", "2001:db8::/48"),          # ordinary IPv6 unchanged
])
def test_as_network_normalizes_mapped(value, expected):
    from fortress import acl as A
    assert str(A.as_network(value)) == expected


def test_blocklist_matcher_overlaps_address_groups():
    m = FD.Matcher([ipaddress.ip_network(x) for x in ("2001:db8:1::/48", "2001:db8:9:9::5/128")])
    ov = lambda n: m.overlaps(ipaddress.ip_network(n))                         # noqa: E731
    assert ov("2001:db8:1:2::/64") and ov("2001:db8:9:9::/64") and not ov("2001:db8:9:8::/64")
    assert not ov("2001:db8:2::/64")
