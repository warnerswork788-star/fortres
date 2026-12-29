"""The gate's decisions one by one: every refusal, the exact limit where it starts, and what must still get through.
Calls Fortress.gate directly with a fixed clock, so each check is tested on its own (no server, no timing luck)."""
import asyncio
import hashlib
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_security import F, patch  # noqa: E402

import pytest  # noqa: E402

from fortress import apikeys  # noqa: E402
from fortress import helpers as FH  # noqa: E402
from fortress import middleware as FM  # noqa: E402

R = random.randrange(1, 250)         # fresh addresses each run: a shared Redis remembers earlier runs
_n = [0]
UA = "pytest-gate"


def new_ip(prefix="10.%d" % R):
    _n[0] += 1
    return "%s.%d.%d" % (prefix, _n[0] // 250, _n[0] % 250 + 1)


def new_net():
    """A public /24 of its own, for the per-network checks."""
    _n[0] += 1
    return "45.%d.%d" % (100 + R % 100, _n[0] % 250)


def gate(ip, path="/", method="GET", h=None, dup=(), upstream=False, open_path=False, addr=None, ctx=None):
    hh = {"host": "127.0.0.1", "user-agent": UA, "sec-fetch-site": "same-origin"}
    hh.update(h or {})
    hh = {k: v for k, v in hh.items() if v is not None}
    c = {"upstream": upstream, "open": open_path, "addr": addr or ip}
    if ctx is not None:
        ctx.update(c)
        c = ctx
    return asyncio.run(F.Fortress(None).gate(ip, path, method, hh, set(dup), c))


def session(ip):
    token, csrf = FH.issue_session(UA, ip)
    return {"cookie": "%s=%s" % (F.COOKIE_NAME, token)}, csrf, "s:" + hashlib.sha256(token.encode()).hexdigest()[:16]


def get(key):
    async def run():
        for k, v in await F.store.scan(key, 10):
            if k == key:
                return v
        return None
    return asyncio.run(run())


def strikes(who):
    return asyncio.run(F.store.incr("st:" + who, 60, 0))


def setv(key, n, ttl=600):
    asyncio.run(F.store.incr(key, ttl, n))


def ban(key):
    asyncio.run(F.store.set("ban:" + key, 600))


def code(v):
    return v if v is None or v == ("challenge",) else v[0]


# ---------------------------------------------------------------- stateless checks
@pytest.mark.parametrize("h,want", [
    ({"transfer-encoding": "chunked"}, None),
    ({"transfer-encoding": " Chunked "}, None),
    ({"transfer-encoding": "gzip"}, 400),
    ({"transfer-encoding": "chunked", "content-length": "0"}, 400),        # CL + TE: request smuggling
    ({"content-length": "abc"}, 400),
    ({"content-length": "-1"}, 400),
    ({"content-length": "0"}, None),
    ({"host": "evil.example"}, 400),
    ({"host": "127.0.0.1:8080"}, None),
])
def test_request_shape(h, want):
    assert code(gate(new_ip(), h=h)) == want


def test_duplicate_headers_and_control_characters():
    assert code(gate(new_ip(), dup={"host"})) == 400
    assert code(gate(new_ip(), dup={"x-anything"})) is None
    assert code(gate(new_ip(), path="/a\x00b")) == 400


def test_framing_ambiguity_flags_connection_close():
    """A framing-ambiguous request (CL+TE, non-chunked TE, duplicate CL/TE) is rejected AND the connection is
    flagged to close, so no bytes after it are ever parsed as a pipelined second request on the same socket."""
    for h, dup in [({"transfer-encoding": "chunked", "content-length": "0"}, ()),   # CL + TE
                   ({"transfer-encoding": "gzip"}, ()),                              # non-chunked TE
                   ({}, {"content-length"}),                                         # duplicate Content-Length
                   ({}, {"transfer-encoding"})]:                                     # duplicate Transfer-Encoding
        ctx = {}
        assert code(gate(new_ip(), h=h, dup=dup, ctx=ctx)) == 400
        assert ctx.get("close") is True, (h, dup)
    # keep-alive is preserved otherwise: a normal request, a valid chunked request, and an ordinary (non-framing)
    # 400 must NOT force the connection closed.
    for h, want in [({}, None), ({"transfer-encoding": "chunked"}, None), ({"host": "evil.example"}, 400)]:
        ctx = {}
        assert code(gate(new_ip(), h=h, ctx=ctx)) == want
        assert not ctx.get("close"), h


@pytest.mark.parametrize("upstream", [False, True])
def test_methods(upstream):
    for m in ("GET", "HEAD"):
        assert code(gate(new_ip(), method=m, upstream=upstream)) != 405
    assert code(gate(new_ip(), method="TRACE", upstream=upstream)) == 405
    assert (code(gate(new_ip(), method="PUT", upstream=upstream)) == 405) is not upstream


def test_body_size_limits():
    ok = {"content-type": "application/json"}
    assert code(gate(new_ip(), "/security/verify", "POST", dict(ok, **{"content-length": str(F.MAX_BODY)}))) != 413
    assert code(gate(new_ip(), "/security/verify", "POST", dict(ok, **{"content-length": str(F.MAX_BODY + 1)}))) == 413
    big = {"content-length": str(F.MAX_BODY + 1)}
    assert code(gate(new_ip(), "/x", "POST", big, upstream=True)) != 413              # gateway: its own, bigger limit
    over = {"content-length": str(F.GATEWAY_MAX_BODY + 1)}
    assert code(gate(new_ip(), "/x", "POST", over, upstream=True)) == 413


def test_json_only_posts():
    for ct, want in (("text/plain", 415), ("application/x-www-form-urlencoded", 415), (None, 415),
                     ("application/json", None), ("Application/JSON; charset=utf-8", None)):
        v = gate(new_ip(), "/security/verify", "POST", {"content-type": ct})
        assert (code(v) == 415) == (want == 415), (ct, v)
    assert code(gate(new_ip(), "/x", "POST", {"content-type": "text/plain"}, upstream=True)) != 415   # your app decides


def test_cross_site_writes_refused_but_reads_and_open_paths_allowed():
    xs = {"sec-fetch-site": "cross-site", "content-type": "application/json"}
    assert gate(new_ip(), "/security/verify", "POST", xs) == (403, "Cross-site request refused.")
    assert code(gate(new_ip(), "/hook", "POST", xs, upstream=True, open_path=True)) is None
    assert code(gate(new_ip(), "/", "GET", xs)) is None


# ---------------------------------------------------------------- admin lists, block lists, network owners
def _acl(monkeypatch, verdict):
    async def match(addr):
        return verdict
    monkeypatch.setattr(FM.ACL, "match", match)


def test_admin_block_and_allow(monkeypatch):
    _acl(monkeypatch, "block")
    assert gate(new_ip()) == (403, "Access denied.")
    _acl(monkeypatch, "allow")
    ctx = {}
    assert gate(new_ip(), "/", ctx=ctx) is None and ctx.get("allowlisted")
    ctx = {}
    assert gate(new_ip(), "/private", upstream=True, ctx=ctx) is None and ctx.get("allowlisted")
    ctx = {}                                           # non-public route of the built-in app: still needs a session
    assert code(gate(new_ip(), "/api/notes", ctx=ctx)) == 401 and not ctx.get("allowlisted")


def test_block_lists_and_owners_but_your_allowlist_wins(monkeypatch):
    monkeypatch.setattr(FM.Feeds, "blocked", lambda addr: True)
    assert gate(new_ip()) == (403, "Access denied.")
    _acl(monkeypatch, "allow")
    assert gate(new_ip()) is None
    monkeypatch.setattr(FM.Feeds, "blocked", lambda addr: False)
    patch(monkeypatch, "owner_verdict", lambda addr: "block")
    assert gate(new_ip()) is None                      # allowlisted
    _acl(monkeypatch, None)
    assert gate(new_ip()) == (403, "Access denied.")
    patch(monkeypatch, "owner_verdict", lambda addr: "hosting")      # harder check, not a refusal
    assert gate(new_ip()) is None


def test_lists_match_the_exact_address_not_the_collapsed_one(monkeypatch):
    seen = []

    async def match(addr):
        seen.append(addr)
    monkeypatch.setattr(FM.ACL, "match", match)
    gate("2001:db8:5::/64", addr="2001:db8:5::1234")
    assert seen == ["2001:db8:5::1234"]


# ---------------------------------------------------------------- bans
def test_banned_address_only_reaches_the_appeal(clock):
    ip = new_ip()
    ban(ip)
    assert gate(ip, "/api/notes") == (403, "Access denied.")
    assert F.BAN_CACHE.get(ip, 0) > clock[0]                          # remembered without asking the store again
    ctx = {}
    assert gate(ip, "/security/challenge", ctx=ctx) is None and ctx.get("appeal")
    ctx = {}
    assert gate(ip, "/page", upstream=True, h={"sec-fetch-mode": "navigate"}, ctx=ctx) == ("challenge",)
    assert ctx.get("appeal")
    assert gate(ip, "/page", upstream=True, h={"sec-fetch-mode": "cors"}) == (403, "Access denied.")


def test_ban_cache_expires(clock):
    ip = new_ip()
    F.BAN_CACHE[ip] = clock[0] - 1
    assert gate(ip, "/") is None
    F.BAN_CACHE[ip] = clock[0] + 10
    assert gate(ip, "/api/notes") == (403, "Access denied.")
    assert gate(ip, "/") is None                                      # appeal path still open


def test_session_keeps_working_on_a_banned_address_but_mints_only_by_appeal(clock):
    ip = new_ip()
    h, _, who = session(ip)
    ban(ip)
    ctx = {}
    assert gate(ip, "/", h=h, ctx=ctx) is None and not ctx.get("appeal") and ctx.get("sid") == who[2:]
    ctx = {}
    assert gate(ip, "/security/challenge", h=h, ctx=ctx) is None and ctx.get("appeal")
    ctx = {}
    assert gate(ip, "/security/verify", "POST", dict(h, **{"content-type": "application/json"}), ctx=ctx) is None
    assert ctx.get("appeal")


def test_a_made_up_cookie_is_no_session(clock):
    ip = new_ip()
    ban(ip)
    fake = {"cookie": "%s=%s" % (F.COOKIE_NAME, "9999999999.abc.def")}
    assert gate(ip, "/api/notes", h=fake) == (403, "Access denied.")
    ctx = {}
    assert gate(new_ip(), "/", h=fake, ctx=ctx) is None and "sid" not in ctx


def test_banned_session(clock):
    ip = new_ip()
    h, _, who = session(ip)
    ban(who)
    assert gate(ip, "/", h=h) == (403, "Access denied.")
    assert F.BAN_CACHE.get(who, 0) > clock[0]
    assert gate(ip, "/", h=h) == (403, "Access denied.")              # now from the cache
    assert gate(ip, "/") is None                                      # the address itself isn't banned


def test_banned_network(clock):
    net = new_net()
    ban("net:%s.0/24" % net)
    ip = net + ".7"
    assert gate(ip, "/api/notes") == (403, "Access denied.")
    ctx = {}
    assert gate(net + ".8", "/security/challenge", ctx=ctx) is None and ctx.get("appeal")
    h, _, _ = session(net + ".9")
    assert gate(net + ".9", "/", h=h) is None                         # sessions there keep working


def test_logged_out_session_is_anonymous(clock):
    ip = new_ip()
    h, _, who = session(ip)
    asyncio.run(F.store.set("rev:" + who[2:], 600))
    ctx = {}
    assert gate(ip, "/page", upstream=True, h=dict(h, **{"sec-fetch-mode": "navigate"}), ctx=ctx) == ("challenge",)
    assert "sid" not in ctx


def test_revoked_cookie_cannot_skip_a_network_ban(clock):
    # A logged-out (revoked) cookie is downgraded to anonymous; it must then face the anonymous checks, including
    # the ban on its network -- not slip past because the session ops were fetched before the downgrade.
    net = new_net()
    ip = net + ".7"
    h, _, who = session(ip)
    asyncio.run(F.store.set("rev:" + who[2:], 600))
    asyncio.run(F.store.set("ban:net:%s.0/24" % net, 600))
    assert gate(ip, "/account", upstream=True, h=h)[0] == 403        # refused by the network ban
    # a fresh (non-revoked) session from the same banned network still works: the ban is for anonymous visitors
    ip2 = net + ".8"
    h2, _, _ = session(ip2)
    assert gate(ip2, "/account", upstream=True, h=h2) is None


def test_revoked_cookie_gets_the_anonymous_rate_limit(clock, monkeypatch):
    patch(monkeypatch, "RATE_LIMIT_MAX", 5)
    ip = new_ip()
    h, _, who = session(ip)
    asyncio.run(F.store.set("rev:" + who[2:], 600))
    b = int(clock[0] // F.RATE_LIMIT_WINDOW)
    setv("rl:%s:%d" % (ip, b), F.RATE_LIMIT_MAX)                      # anonymous bucket already at the limit
    assert gate(ip, "/account", upstream=True, h=h) == (429, "Too many requests.")


def test_revoked_cookie_faces_the_network_rate_limit(clock, monkeypatch):
    # The re-read must also apply the per-network rate limit to a logged-out cookie (the session ops skip it).
    patch(monkeypatch, "NET_RATE_MAX", 5)
    net = new_net()
    ip = net + ".7"
    h, _, who = session(ip)
    asyncio.run(F.store.set("rev:" + who[2:], 600))
    b = int(clock[0] // F.RATE_LIMIT_WINDOW)
    setv("rn:%s.0/24:%d" % (net, b), F.NET_RATE_MAX)                  # network bucket already at the limit
    assert gate(ip, "/account", upstream=True, h=h) == (429, "Too many requests.")


def test_revoked_cookie_rate_limit_counts_the_previous_window(clock, monkeypatch):
    # The sliding window must include the previous anonymous window for a revoked cookie (not the session one).
    # The clock is mid-window (half the previous window still counts), so 20 * 0.5 = 10 > the limit of 5.
    patch(monkeypatch, "RATE_LIMIT_MAX", 5)
    ip = new_ip()
    h, _, who = session(ip)
    asyncio.run(F.store.set("rev:" + who[2:], 600))
    b = int(clock[0] // F.RATE_LIMIT_WINDOW)
    setv("rl:%s:%d" % (ip, b - 1), 20)                               # previous anonymous window only
    assert gate(ip, "/account", upstream=True, h=h) == (429, "Too many requests.")


def test_revoked_cookie_network_rate_counts_the_previous_window(clock, monkeypatch):
    patch(monkeypatch, "NET_RATE_MAX", 5)
    net = new_net()
    ip = net + ".7"
    h, _, who = session(ip)
    asyncio.run(F.store.set("rev:" + who[2:], 600))
    b = int(clock[0] // F.RATE_LIMIT_WINDOW)
    setv("rn:%s.0/24:%d" % (net, b - 1), 20)                         # previous network window only
    assert gate(ip, "/account", upstream=True, h=h) == (429, "Too many requests.")


# ---------------------------------------------------------------- traps and patterns
@pytest.mark.parametrize("path", ["/backup.sql", "/BACKUP.SQL", "/x/../backup.sql", "/.env", "/.env.local",
                                  "/.git/config", "/%2egit/config"])
def test_trap_pages_ban(path, clock):
    ip = new_ip()
    assert gate(ip, path) == (404, "Not found.")
    assert strikes(ip) >= F.STRIKE_LIMIT
    assert gate(ip, "/api/notes") == (403, "Access denied.")


def test_forced_trap_hits_only_throttle(clock, monkeypatch):
    patch(monkeypatch, "FORCED_RATE_MAX", 1000)                       # the throttle under test, not the rate limit
    ip = new_ip()
    xs = {"sec-fetch-site": "cross-site"}
    for _ in range(F.SOFT_LIMIT - 1):
        assert gate(ip, "/backup.sql", h=xs) == (404, "Not found.")
    assert gate(ip, "/", h=xs) is None                               # one below the limit: not throttled yet
    assert gate(ip, "/backup.sql", h=xs) == (404, "Not found.")
    assert gate(ip, "/", h=xs) == (429, "Too many requests.", F.SOFT_TTL)
    assert gate(ip, "/") is None                                      # the visitor's own requests: untouched
    assert strikes(ip) == 0


@pytest.mark.parametrize("where", ["path", "query"])
def test_attack_patterns(where, clock):
    ip = new_ip()
    bad = "/x/../../etc/passwd" if where == "path" else "q=1' OR 1=1--"
    v = gate(ip, bad if where == "path" else "/", h=None if where == "path" else {"x-query": bad})
    assert v == (400, "Bad request.")
    assert strikes(ip) == 3
    assert gate(new_ip(), "/", h={"x-query": "q=hello world"}) is None


# ---------------------------------------------------------------- rate limits (exact edges)
def _window(clock):
    return int(clock[0] // F.RATE_LIMIT_WINDOW)


def test_address_rate_limit_edge(clock):
    ip = new_ip()
    setv("rl:%s:%d" % (ip, _window(clock)), F.RATE_LIMIT_MAX - 1)
    assert gate(ip, "/") is None                                      # exactly the limit
    assert gate(ip, "/") == (429, "Too many requests.")
    assert strikes(ip) == 1


def test_address_rate_limit_remembers_the_previous_window(clock):
    ip = new_ip()
    W = F.RATE_LIMIT_WINDOW
    clock[0] = _window(clock) * W + W / 2                             # half way: the last window counts half
    setv("rl:%s:%d" % (ip, _window(clock) - 1), 2 * F.RATE_LIMIT_MAX - 2)
    assert gate(ip, "/") is None                                      # (max - 1) + 1
    assert gate(ip, "/") == (429, "Too many requests.")
    old = new_ip()
    setv("rl:%s:%d" % (old, _window(clock) - 2), 10 * F.RATE_LIMIT_MAX)
    assert gate(old, "/") is None                                     # two windows ago: forgotten


def test_session_and_forced_requests_have_their_own_limits(clock):
    ip = new_ip()
    h, _, _ = session(ip)
    setv("ra:%s:%d" % (ip, _window(clock)), 10 * F.RATE_LIMIT_MAX - 1)
    assert gate(ip, "/", h=h) is None
    assert gate(ip, "/", h=h) == (429, "Too many requests.")
    f = new_ip()
    xs = {"sec-fetch-site": "cross-site"}
    setv("rf:%s:%d" % (f, _window(clock)), F.FORCED_RATE_MAX - 1)
    assert gate(f, "/", h=xs) is None
    assert gate(f, "/", h=xs)[0] == 429
    assert gate(f, "/") is None                                       # the visitor's own bucket is untouched


def test_network_rate_limit_edge(clock, monkeypatch):
    patch(monkeypatch, "NET_RATE_MAX", 4)
    net = new_net()
    for i in range(4):
        assert gate("%s.%d" % (net, i + 1), "/") is None
    assert gate(net + ".9", "/") == (429, "Too many requests.")
    assert strikes(net + ".9") == 0                                    # never a strike: the network may be shared
    h, _, _ = session(net + ".10")
    assert gate(net + ".10", "/", h=h) is None                          # visitors with a session aren't counted
    assert gate(new_net() + ".1", "/") is None                         # another network


def test_network_rate_limit_previous_window(clock, monkeypatch):
    patch(monkeypatch, "NET_RATE_MAX", 4)
    net = new_net()
    setv("rn:%s.0/24:%d" % (net, _window(clock) - 1), 4)
    clock[0] = _window(clock) * F.RATE_LIMIT_WINDOW                    # start of the window: all of it counts
    assert gate(net + ".1", "/") == (429, "Too many requests.")


def test_verification_attempt_limits(clock, monkeypatch):
    j = {"content-type": "application/json"}
    ip = new_ip()
    setv("rs:%s:%d" % (ip, int(clock[0] // 60)), F.AUTH_RATE_MAX - 1)
    assert gate(ip, "/security/verify", "POST", j) is None
    assert gate(ip, "/security/verify", "POST", j) == (429, "Too many requests.")
    assert strikes(ip) == 1
    assert gate(ip, "/security/challenge") is None                     # fetching challenges isn't counted
    prev = new_ip()
    clock[0] = int(clock[0] // 60) * 60
    setv("rs:%s:%d" % (prev, int(clock[0] // 60) - 1), F.AUTH_RATE_MAX)
    assert gate(prev, "/security/verify", "POST", j)[0] == 429
    patch(monkeypatch, "NET_SESSION_MAX", 2)
    net = new_net()
    assert gate(net + ".1", "/security/verify", "POST", j) is None
    assert gate(net + ".2", "/security/verify", "POST", j) is None
    assert gate(net + ".3", "/security/verify", "POST", j) == (429, "Too many requests.")
    assert strikes(net + ".3") == 0


# ---------------------------------------------------------------- clearance and sessions
def test_clearance(clock):
    ip = new_ip()
    assert gate(ip, "/api/notes") == (401, "Clearance required.")
    assert strikes(ip) == 1
    g = new_ip()
    assert gate(g, "/page", upstream=True, h={"sec-fetch-mode": "navigate"}) == ("challenge",)
    assert gate(g, "/page", upstream=True, h={"accept": "text/html"}) == ("challenge",)    # old browser, no Sec-Fetch
    assert gate(g, "/page", upstream=True, h={"sec-fetch-mode": "cors"}) == (401, "Clearance required.")
    assert gate(g, "/page", "POST", upstream=True, h={"sec-fetch-mode": "navigate"}) == (401, "Clearance required.")
    assert strikes(g) == 0                                            # a first visit is no offence
    h, csrf, who = session(ip)
    ctx = {}
    assert gate(ip, "/api/notes", h=h, ctx=ctx) is None and ctx["sid"] == who[2:]
    j = dict(h, **{"content-type": "application/json"})
    assert gate(ip, "/api/notes", "POST", j) == (401, "Clearance required.")                  # no CSRF token
    assert gate(ip, "/api/notes", "POST", dict(j, **{"x-csrf-token": "x" + csrf})) == (401, "Clearance required.")
    assert gate(ip, "/api/notes", "POST", dict(j, **{"x-csrf-token": csrf})) is None
    assert gate(ip, "/x", "POST", h, upstream=True) is None                                    # your app's own forms
    if F.BIND_IP:
        assert gate(new_ip(), "/api/notes", h=h) == (401, "Clearance required.")               # bound to its address


def test_open_paths_need_no_session(clock):
    assert gate(new_ip(), "/hook", "POST", upstream=True, open_path=True) is None


def test_session_rate_limit_edge(clock):
    ip = new_ip()
    h, _, who = session(ip)
    m = int(clock[0] // 60)
    setv("rt:%s:%d" % (who[2:], m), F.SESSION_RATE_MAX - 1)
    assert gate(ip, "/", h=h) is None
    assert gate(ip, "/", h=h) == (429, "Too many requests.")
    assert strikes(who) == 1 and strikes(ip) == 0
    other = new_ip()
    h2, _, who2 = session(other)
    clock[0] = m * 60
    setv("rt:%s:%d" % (who2[2:], m - 1), F.SESSION_RATE_MAX)
    assert gate(other, "/", h=h2)[0] == 429


def test_page_pace_and_budget(clock):
    nav = {"sec-fetch-mode": "navigate"}
    ip = new_ip()
    h, _, who = session(ip)
    sid = who[2:]
    m = int(clock[0] // 60)
    setv("nv:%s:%d" % (sid, m), F.SESSION_NAV_MAX - 1)
    assert gate(ip, "/p", upstream=True, h=dict(h, **nav)) is None
    assert gate(ip, "/p", upstream=True, h=dict(h, **nav)) == (429, "Too many pages too fast. Wait a minute.", 60)
    assert gate(ip, "/p", upstream=True, h=dict(h, **{"sec-fetch-mode": "cors"})) is None    # pages only
    ip2 = new_ip()
    h2, _, who2 = session(ip2)
    setv("nb:" + who2[2:], F.SESSION_NAV_BUDGET - 1)
    assert gate(ip2, "/p", upstream=True, h=dict(h2, **nav)) is None
    assert gate(ip2, "/p", upstream=True, h=dict(h2, **nav)) == ("challenge",)
    assert gate(ip2, "/p", upstream=True, h=dict(h2, **{"sec-fetch-mode": "cors"})) == (401, "Clearance required.")


# ---------------------------------------------------------------- API keys
KEY = "fk_" + "g" * 43


def test_api_key_client(keyed, clock):
    ip = new_ip()
    k = {"x-fortress-key": KEY}
    ctx = {}
    assert gate(ip, "/api/x", h=k, upstream=True, ctx=ctx) is None and ctx["api_key"] == keyed
    assert gate(ip, "/api/x", h=k) == (401, "Clearance required.")         # built-in app: keys are for the gateway
    assert gate(ip, "/api/x", h={"x-fortress-key": "fk_" + "h" * 43}, upstream=True) == (401, "Invalid API key.")
    assert strikes(ip) == 3                                               # 1 (no clearance) + 2 (wrong key)
    assert gate(ip, "/api/x", h=k, upstream=True) is None
    assert gate(ip, "/api/x", h=k, upstream=True) is None                 # 3rd in a minute: the limit
    assert gate(ip, "/api/x", h=k, upstream=True) == (429, "Too many requests.", 60)
    assert strikes("k:" + keyed) == 1


def test_api_key_previous_minute_counts(keyed, clock):
    m = int(clock[0] // 60)
    clock[0] = m * 60
    setv("ak:%s:%d" % (keyed, m - 1), 3)
    assert gate(new_ip(), "/api/x", h={"x-fortress-key": KEY}, upstream=True)[0] == 429


def test_api_key_bans_and_traps(keyed, clock):
    k = {"x-fortress-key": KEY}
    ip = new_ip()
    F.BAN_CACHE[ip] = clock[0] + 30
    assert gate(ip, "/api/x", h={"x-fortress-key": "nope"}, upstream=True) == (403, "Access denied.")
    assert strikes(ip) == 0                                               # already banned: nothing more to count
    assert gate(new_ip(), "/backup.sql", h=k, upstream=True) == (404, "Not found.")
    assert strikes("k:" + keyed) >= F.STRIKE_LIMIT
    assert gate(new_ip(), "/api/x", h=k, upstream=True) == (403, "Access denied.")      # the key is banned
    assert F.BAN_CACHE.get("k:" + keyed, 0) > clock[0]


def test_api_key_banned_in_store(keyed, clock):
    ban("k:" + keyed)
    assert gate(new_ip(), "/api/x", h={"x-fortress-key": KEY}, upstream=True) == (403, "Access denied.")
    assert F.BAN_CACHE.get("k:" + keyed, 0) > clock[0]


def test_api_key_attack_patterns(keyed, clock):
    k = {"x-fortress-key": KEY}
    assert gate(new_ip(), "/api/x", h=dict(k, **{"x-query": "a=<script>"}), upstream=True) == (400, "Bad request.")
    assert gate(new_ip(), "/api/../x", h=k, upstream=True) == (400, "Bad request.")
    assert strikes("k:" + keyed) == 6


def test_api_key_ignored_cross_site(keyed, clock):
    v = gate(new_ip(), "/api/x", h={"x-fortress-key": KEY, "sec-fetch-site": "cross-site"}, upstream=True)
    assert v == (401, "Clearance required.")


def test_api_key_paths(keyed, clock, monkeypatch):
    monkeypatch.setattr(apikeys, "PATHS", ("/api/",))
    k = {"x-fortress-key": KEY}
    assert gate(new_ip(), "/api/x", h=k, upstream=True, ctx={"raw": b"/api/x"}) is None
    assert gate(new_ip(), "/account", h=k, upstream=True, ctx={"raw": b"/account"}) == (401, "Invalid API key.")
    assert gate(new_ip(), "/api/x", h=k, upstream=True, ctx={"raw": b"/api/%78"}) == (401, "Invalid API key.")


# ---------------------------------------------------------------- helpers the gate relies on
def test_ban_cache_entries_last_30_seconds_and_the_cache_stays_bounded(monkeypatch):
    now = 1_000_000.0
    monkeypatch.setattr(FH.time, "time", lambda: now)
    cache = {}
    monkeypatch.setattr(FH, "BAN_CACHE", cache)
    FH.cache_ban("a")
    assert cache == {"a": now + 30}
    cache.clear()
    cache.update({"x%d" % i: now for i in range(100_000)})      # expired (v <= now), but not over the limit yet
    FH.cache_ban("b")
    assert len(cache) == 100_001
    FH.cache_ban("c")                                            # over the limit: expired entries are dropped
    assert cache == {"b": now + 30, "c": now + 30}
    cache.clear()
    cache.update({"y%d" % i: now + 5 for i in range(100_001)})  # all live: the whole cache goes (the store keeps bans)
    FH.cache_ban("d")
    assert cache == {"d": now + 30}


def test_proof_of_work_needs_exactly_the_asked_bits():
    for nonce in range(200):
        dg = hashlib.sha256(("ch:%d" % nonce).encode()).digest()
        zeros = 256 - int.from_bytes(dg, "big").bit_length()
        assert FH.pow_ok("ch", str(nonce), zeros)
        assert not FH.pow_ok("ch", str(nonce), zeros + 1)


def test_strikes_never_count_against_no_address_or_your_proxies():
    async def run():
        await FH.strike("unknown", 50, "test", "/")
        await FH.strike("127.0.0.1", 50, "test", "/")           # TRUSTED_PROXIES in the tests
        return await F.store.incr("st:unknown", 60, 0), await F.store.incr("st:127.0.0.1", 60, 0)
    assert asyncio.run(run()) == (0, 0)


def test_banned_session_costs_its_address_five_strikes():
    ip = new_ip()
    asyncio.run(FH.strike(ip, F.STRIKE_LIMIT, "test", "/", "s:%016x" % random.randrange(16 ** 16)))
    assert strikes(ip) == 5


def test_network_ban_switch_and_exemptions(monkeypatch):
    from fortress import networks
    import ipaddress
    monkeypatch.setattr(networks, "NET_BAN_AFTER", 1)
    net = new_net()
    asyncio.run(FH._net_strike(net + ".1"))
    assert get("ban:net:%s.0/24" % net) is not None
    monkeypatch.setattr(networks, "NET_BAN_AFTER", 0)          # 0 turns it off
    off = new_net()
    asyncio.run(FH._net_strike(off + ".1"))
    assert get("ban:net:%s.0/24" % off) is None
    monkeypatch.setattr(networks, "NET_BAN_AFTER", 1)
    mine = new_net()
    monkeypatch.setattr(FH, "TRUSTED", FH.TRUSTED + [ipaddress.ip_network("::/0"), ipaddress.ip_network(mine + ".5")])
    asyncio.run(FH._net_strike(mine + ".1"))                    # one of your proxies is in it
    assert get("ban:net:%s.0/24" % mine) is None


def test_in_checks_versions_and_ranges():
    import ipaddress
    nets = [ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("2001:db8::/32")]
    assert FH._in("10.1.2.3", nets) and FH._in("::ffff:10.1.2.3", nets)
    assert FH._in("2001:db8:1::/64", nets) and not FH._in("2001:db9::/64", nets)
    assert not FH._in("10.0.0.0/7", nets)                       # bigger than the listed range
    assert FH._in("10.0.0.0/16", nets) and not FH._in("bogus", nets)


def test_header_parsing():
    scope = {"headers": [(b"Cookie", b"a=1"), (b"cookie", b"b=2"), (b"Host", b"x"), (b"host", b"y")]}
    h, dup = FH.parse_headers(scope)
    assert h["cookie"] == "a=1; b=2" and h["host"] == "x" and dup == {"host"}


def test_hostname_and_canon():
    assert FH.hostname("[::1]:8080") == "[::1]"
    assert FH.hostname("Example.COM.:443") == "example.com"
    assert FH.canon("/a%252525") == "/a%"                       # decoded to a fixed point (%2525->%25->%)
    assert FH.canon("/A/./b/../%252egit/") == "/a/.git"
    # servlet containers drop ;matrix params before routing, so canon must too or /login;x dodges is_login
    assert FH.canon("/login;jsessionid=abc") == "/login"
    assert FH.canon("/a;p1/b;p2/login;x=y") == "/a/b/login"
    assert FH.canon("/login%3Bx=y") == "/login"                 # even when the ';' arrives percent-encoded


def test_sliding_incr_counts_half_of_the_last_period(monkeypatch):
    p = "si%d" % random.randrange(10 ** 9)
    monkeypatch.setattr(FH.time, "time", lambda: 1000 * 60 + 30.0)       # half way through a minute
    asyncio.run(F.store.incr("%s:%d" % (p, 999), 120, 10))
    assert asyncio.run(FH.sliding_incr(p, 60)) == pytest.approx(6)        # 10 x 1/2 + 1


def test_json_integers_bounded():
    assert FH._json_int("9" * 20) == int("9" * 20)
    with pytest.raises(FH.BadJSON):
        FH._json_int("9" * 21)


def test_json_rejects_non_finite_floats():
    # parse_constant catches the literal NaN/Infinity tokens; an overflowing exponent must be refused too.
    assert FH._json_float("1.5") == 1.5
    for lit in ("1e999", "-1e999", "1e400"):
        with pytest.raises(FH.BadJSON):
            FH._json_float(lit)


def test_session_expiry_edge_and_csrf_length(monkeypatch):
    token, csrf = FH.issue_session(UA, "1.2.3.4")
    assert len(csrf) == 32
    exp = int(token.split(".")[0])
    monkeypatch.setattr(FH.time, "time", lambda: float(exp))
    assert FH.check_session(token, UA, "1.2.3.4", None)                   # valid up to its last second
    monkeypatch.setattr(FH.time, "time", lambda: exp + 0.5)
    assert not FH.check_session(token, UA, "1.2.3.4", None)


def test_check_session_rejects_an_overlong_expiry_field():
    # A huge all-digit expiry must be rejected on length before int() parses it (quadratic on Python < 3.11).
    token = "9" * 100000 + ".csrf.sig"
    assert FH.check_session(token, UA, "1.2.3.4", None) is False


@pytest.mark.parametrize("digits,ok", [(20, True), (21, False)])
def test_check_session_expiry_digit_cap_boundary(digits, ok):
    # A validly-signed far-future expiry of exactly 20 digits is accepted; 21 is rejected by the length cap
    # (before int()). Pins both the cap value (20) and that it is a strict '> 20'.
    exp_s = "9" * digits
    body = "%s.%s" % (exp_s, "c" * 32)
    token = "%s.%s" % (body, FH._sess_sig(UA, "1.2.3.4", body))
    assert FH.check_session(token, UA, "1.2.3.4", None) is ok


def test_hsts_only_over_https(monkeypatch):
    monkeypatch.setattr(FH, "COOKIE_SECURE", True)
    assert FH.security_headers("n")["Strict-Transport-Security"].startswith("max-age=63072000")
    monkeypatch.setattr(FH, "COOKIE_SECURE", False)
    assert "Strict-Transport-Security" not in FH.security_headers("n")
