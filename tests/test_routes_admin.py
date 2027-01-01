"""Edges of the verification routes, the built-in app's routes and the admin API: every field check, age, size and
count limit at its exact boundary."""
import asyncio
import itertools
import json
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_security import F, H, client, login, patch  # noqa: E402

import pytest  # noqa: E402

from fortress import helpers as FH  # noqa: E402
from fortress import routes as FR  # noqa: E402


_IP_SEQ = itertools.count()


def new_ip():
    # Unique per call. This was random 10.75.x.x, which could collide within the 60s strike TTL and make the
    # exact strike-count assertions below flaky under the persistent stores (sqlite/redis) -- a random two-test
    # collision read as 4 strikes where 2 was asserted. A monotonic counter never collides.
    n = next(_IP_SEQ)
    return "10.%d.%d.%d" % (n // 64516 % 256, n // 254 % 256, 1 + n % 254)


def strikes(ip):
    return asyncio.run(F.store.incr("st:" + ip, 60, 0))


def make(ua="pytest", ts=None, d=None, rnd=None):
    ts, d, rnd = int(time.time()) if ts is None else ts, F.POW_BITS if d is None else d, rnd or "%016x" % random.randrange(16 ** 16)
    return "%d.%s.%d.%s" % (ts, rnd, d, FH._h("ch", ts, rnd, d, FH._ua_hash(ua)))


def solve(ch, bits, fmt="%d"):
    n = 0
    while not FH.pow_ok(ch, fmt % n, bits):
        n += 1
    return fmt % n


def verify(c, ch, nonce, **extra):
    return c.post("/security/verify", json=dict({"challenge": ch, "nonce": nonce}, **extra))


# ---------------------------------------------------------------- verify
def test_challenge_age_edges(monkeypatch):
    now = int(time.time())
    monkeypatch.setattr(FR.time, "time", lambda: float(now))
    for age, ok in ((0, True), (120, True), (121, False), (-1, False)):
        c = client(ip=new_ip())
        ch = make(ts=now - age)
        assert (verify(c, ch, solve(ch, F.POW_BITS)).status_code == 200) is ok, age


def test_difficulty_edges():
    top = F.POW_BITS + 3 + F.APPEAL_BITS + FR.HOSTING_BITS
    for d, status in ((F.POW_BITS - 1, 403), (top + 1, 403)):
        ch = make(d=d)
        assert verify(client(ip=new_ip()), ch, solve(ch, d)).status_code == status, d
    ch = make(d=F.POW_BITS + 1)
    assert verify(client(ip=new_ip()), ch, solve(ch, F.POW_BITS + 1)).status_code == 200


def test_challenge_length_edge():
    tag = "%08x" % random.randrange(16 ** 8)             # unique: challenges are single-use
    base = make(rnd=tag)
    rnd = tag + "r" * (F.MAX_CHALLENGE_LEN - len(base))
    ch = make(rnd=rnd)
    assert len(ch) == F.MAX_CHALLENGE_LEN
    assert verify(client(ip=new_ip()), ch, solve(ch, F.POW_BITS)).status_code == 200
    ch = make(rnd=rnd + "r")
    assert verify(client(ip=new_ip()), ch, solve(ch, F.POW_BITS)).status_code == 403


def test_only_the_first_32_nonce_characters_count():
    ch = make()
    nonce = solve(ch, F.POW_BITS, "%032d")
    assert verify(client(ip=new_ip()), ch, nonce + "zzz").status_code == 200


@pytest.mark.parametrize("field", ["int", "bool", "float", "list_challenge", "unicode_ts", "unicode_d", "missing"])
def test_field_types(field):
    ip = new_ip()
    c = client(ip=ip)
    ch = make()
    nonce = solve(ch, F.POW_BITS)
    body = {"challenge": ch, "nonce": nonce}
    if field == "int":
        assert verify(c, ch, int(nonce)).status_code == 200
        return
    if field == "bool":
        ch = make()
        body = {"challenge": ch, "nonce": True if FH.pow_ok(ch, "True", F.POW_BITS) else False}
    elif field == "float":
        body["nonce"] = float(nonce)
    elif field == "list_challenge":
        body["challenge"] = [ch]
    elif field == "unicode_ts":
        body["challenge"] = "١" + ch[1:]
    elif field == "unicode_d":
        parts = ch.split(".")
        body["challenge"] = ".".join(parts[:2] + ["٨"] + parts[3:])
    else:
        del body["nonce"]
    assert c.post("/security/verify", json=body).status_code == 403
    assert strikes(ip) == 2                                         # a bad answer is an offence


@pytest.mark.parametrize("ua,env,ok", [("Mozilla/5.0 HeadlessChrome/120", None, False),
                                       ("Mozilla/5.0", {"wd": True}, False), ("Mozilla/5.0", {"hl": True}, False),
                                       ("Mozilla/5.0", {"wd": "true"}, True), ("Mozilla/5.0", {"wd": False}, True),
                                       ("Mozilla/5.0", "wd", True)])
def test_automated_browsers(ua, env, ok, monkeypatch):
    patch(monkeypatch, "ALLOW_AUTOMATION", False)
    c = client(ip=new_ip())
    c.headers["user-agent"] = ua
    ch = make(ua=ua)
    r = verify(c, ch, solve(ch, F.POW_BITS), env=env)
    assert (r.status_code == 200) is ok, r.text
    patch(monkeypatch, "ALLOW_AUTOMATION", True)
    ch = make(ua=ua)
    assert verify(c, ch, solve(ch, F.POW_BITS), env=env).status_code == 200


def test_verified_session_cookie_and_overload_pass():
    ip = new_ip()
    c = client(ip=ip)
    ch = make()
    r = verify(c, ch, solve(ch, F.POW_BITS))
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "max-age=%d" % F.SESSION_TTL in cookie
    assert asyncio.run(F.store.exists("ok:" + ip))                      # kept in service during overload
    assert verify(c, ch, solve(ch, F.POW_BITS)).status_code == 403        # replay
    assert strikes(ip) == 2


def test_appeal_needs_harder_work_and_is_capped(monkeypatch):
    ip = new_ip()
    asyncio.run(F.store.set("ban:" + ip, 600))
    c = client(ip=ip)
    ch = make()
    r = verify(c, ch, solve(ch, F.POW_BITS))
    assert r.status_code == 403 and r.json()["retry"] is True and strikes(ip) == 0
    patch(monkeypatch, "APPEAL_MAX", 1)
    hard = F.POW_BITS + F.APPEAL_BITS
    ch = make(d=hard)
    assert verify(c, ch, solve(ch, hard)).status_code == 200
    ch = make(d=hard)
    assert verify(c, ch, solve(ch, hard)).status_code == 429
    assert not asyncio.run(F.store.exists("ok:" + ip))                  # appeals get no overload priority


# ---------------------------------------------------------------- the built-in app's routes
def test_logout_revokes_until_expiry():
    ip = new_ip()
    c = client(ip=ip)
    csrf, _, _ = login(c)
    token = c.cookies.get(F.COOKIE_NAME)
    sid = __import__("hashlib").sha256(token.encode()).hexdigest()[:16]
    r = c.post("/security/logout", json={}, headers=H(csrf))
    assert r.status_code == 200 and F.COOKIE_NAME + '=""' in r.headers["set-cookie"]
    ttl = dict(asyncio.run(F.store.scan("rev:" + sid, 5)))["rev:" + sid]
    assert F.SESSION_TTL - 5 <= ttl <= F.SESSION_TTL + 1
    c.cookies.set(F.COOKIE_NAME, token)
    assert c.get("/security/csrf").json() == {"csrf": None}            # revoked: nothing to give back


def test_logout_store_down(monkeypatch):
    c = client()
    csrf, _, _ = login(c)

    async def down(*a, **k):
        raise F.StoreDown("down")
    monkeypatch.setattr(F.store, "set", down)
    patch(monkeypatch, "FAIL_OPEN", True)
    assert c.post("/security/logout", json={}, headers=H(csrf)).status_code == 503


def test_csrf_given_back_only_to_a_session():
    c = client()
    assert c.get("/security/csrf").json() == {"csrf": None}
    csrf, _, _ = login(c)
    assert client().get("/security/csrf").json() == {"csrf": None}
    assert c.get("/security/csrf").json() == {"csrf": csrf}


def test_search_fields():
    ip = new_ip()
    c = client(ip=ip)
    csrf, _, _ = login(c)
    assert c.post("/api/search", json={"q": "x" * 300}, headers=H(csrf)).json() == {"echo": "x" * 200}
    assert c.post("/api/search", json={"q": 5}, headers=H(csrf)).status_code == 400
    assert c.post("/api/search", json={"q": "a", "hp_confirm": 1}, headers=H(csrf)).status_code == 400
    assert c.post("/api/search", json={"q": "a", "hp_confirm": ""}, headers=H(csrf)).status_code == 200
    assert strikes(ip) == 0
    assert c.post("/api/search", json={"q": "a", "hp_confirm": "yes"}, headers=H(csrf)).status_code == 400
    sid = __import__("hashlib").sha256(c.cookies.get(F.COOKIE_NAME).encode()).hexdigest()[:16]
    assert strikes("s:" + sid) >= F.STRIKE_LIMIT                       # the session is banned


@pytest.mark.parametrize("text,ok", [("a", True), (" a ", True), ("a" * 200, True), ("a" * 201, False), ("", False),
                                     ("  ", False), ("a\x00", False), ("a\x9f", False), ("a b", False),
                                     ("a‮b", False), (5, False)])
def test_clean_text(text, ok):
    assert (FR.clean_text(text) is not None) is ok


def test_notes_hourly_cap_and_outage(monkeypatch):
    ip = new_ip()
    c = client(ip=ip)
    csrf, _, _ = login(c)
    monkeypatch.setattr(FR.notes, "add", lambda owner, text: asyncio.sleep(0, "ok"))
    patch(monkeypatch, "NOTES_PER_IP_HOUR", 2)
    assert [c.post("/api/notes", json={"text": "hi"}, headers=H(csrf)).status_code for _ in range(3)] == [200, 200, 429]
    assert c.post("/api/notes", json={"text": ""}, headers=H(csrf)).status_code == 400

    async def down(*a, **k):
        raise F.StoreDown("down")
    monkeypatch.setattr(FR, "sliding_incr", down)
    patch(monkeypatch, "FAIL_OPEN", False)
    assert c.post("/api/notes", json={"text": "hi"}, headers=H(csrf)).status_code == 503
    patch(monkeypatch, "FAIL_OPEN", True)
    assert c.post("/api/notes", json={"text": "hi"}, headers=H(csrf)).status_code == 200


# ---------------------------------------------------------------- admin API
@pytest.fixture
def adm(monkeypatch):
    patch(monkeypatch, "ADMIN_TOKEN", "a" * 32)
    c = client()
    c.headers["authorization"] = "Bearer " + "a" * 32
    return c


def test_admin_body_size_edge(adm):
    pad = lambda n: json.dumps({"cidr": "198.51.100.7", "pad": "x" * n}).encode()   # noqa: E731
    n = 4096 - len(pad(0))
    assert adm.post(F.ADMIN_PATH + "remove", content=pad(n), headers={"content-type": "application/json"}
                    ).status_code != 413
    assert adm.post(F.ADMIN_PATH + "remove", content=pad(n + 1), headers={"content-type": "application/json"}
                    ).status_code == 413


def test_admin_lists_apply_at_once_and_report_time_left(adm):
    tag = random.randrange(250)
    net = "198.18.%d.0/24" % tag
    assert adm.post(F.ADMIN_PATH + "block", json={"cidr": net}).json()["done"] == "blocked %s" % net
    assert client(ip="198.18.%d.9" % tag).get("/healthz").status_code == 403         # no wait for the refresh
    assert adm.post(F.ADMIN_PATH + "block", json={"cidr": "198.19.%d.0/24" % tag, "ttl": 60}).status_code == 200
    st = adm.get(F.ADMIN_PATH + "status").json()
    left = {b["cidr"]: b["seconds_left"] for b in st["blocked"]}
    assert left[net] is None and 0 < left["198.19.%d.0/24" % tag] <= 60
    for n in (net, "198.19.%d.0/24" % tag):
        assert adm.post(F.ADMIN_PATH + "remove", json={"list": "block", "cidr": n}).status_code == 200
    assert client(ip="198.18.%d.9" % tag).get("/healthz").status_code == 200


@pytest.mark.parametrize("ttl,ok", [(0, True), (1, True), (-1, False), (True, False), (1.5, False), ("5", False),
                                    ("max", True), ("max+1", False)])
def test_admin_ttl(adm, ttl, ok):
    from fortress import admin_api as AA
    ttl = AA.ADMIN_FOREVER if ttl == "max" else AA.ADMIN_FOREVER + 1 if ttl == "max+1" else ttl
    net = "198.18.%d.%d" % (random.randrange(250), random.randrange(1, 250))
    r = adm.post(F.ADMIN_PATH + "allow", json={"cidr": net, "ttl": ttl})
    assert (r.status_code == 200) is ok, r.text
    adm.post(F.ADMIN_PATH + "remove", json={"list": "allow", "cidr": net})


def test_admin_unban_clears_the_cache_and_network_count(adm):
    net = "45.%d.%d.0/24" % (random.randrange(200, 250), random.randrange(250))
    asyncio.run(F.store.set("ban:net:" + net, 600))
    asyncio.run(F.store.incr("pb:" + net, 600, 3))
    assert adm.post(F.ADMIN_PATH + "unban", json={"who": "net:" + net}).status_code == 200
    assert asyncio.run(F.store.incr("pb:" + net, 600, 0)) == 0
    ip = new_ip()
    F.BAN_CACHE[ip] = time.time() + 30
    assert adm.post(F.ADMIN_PATH + "unban", json={"who": ip}).json()["done"] == "unbanned " + ip
    assert ip not in F.BAN_CACHE


def test_admin_unknown_action_and_store_down(adm, monkeypatch):
    assert adm.post(F.ADMIN_PATH + "nothing", json={}).status_code == 404

    async def down(*a, **k):
        raise F.StoreDown("down")
    monkeypatch.setattr(F.store, "delete", down)
    assert adm.post(F.ADMIN_PATH + "unban", json={"who": new_ip()}).status_code == 503
