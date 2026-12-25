"""API keys for apps and scripts, limits and bans per network, network owners (ASN_DB), unbanning, and the
firewall export (tools/fortress_firewall.py)."""
import asyncio
import ipaddress
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile

import pytest

from test_security import F, ROOT, _admin, client, login, patch

R = random.randrange(1, 250)            # fresh networks each run: a shared Redis remembers earlier runs


def net_ip(a, b, host):
    return "%d.%d.%d.%d" % (a, b, R, host)


# ---------------------------------------------------------------- per-network limits
def test_network_rate_limit_counts_neighbours_not_strangers(monkeypatch):
    """Rented addresses side by side share one budget; a visitor from another network is unaffected; no strikes."""
    patch(monkeypatch, "NET_RATE_MAX", 6)
    codes = [client(ip=net_ip(45, 61, h)).get("/security/challenge").status_code for h in range(1, 11)]
    assert codes[:6] == [200] * 6 and codes[6:] == [429] * 4, codes
    assert client(ip=net_ip(45, 62, 1)).get("/security/challenge").status_code == 200
    assert asyncio.run(F.store.get("st:" + net_ip(45, 61, 9))) in (None, 0, b"0", "0")   # refused, never a strike


def test_network_rate_limit_ignores_visitors_with_a_session(monkeypatch):
    patch(monkeypatch, "NET_RATE_MAX", 4)
    c = client(ip=net_ip(45, 63, 1))
    csrf, _, _ = login(c)                         # 2 requests from the network (challenge, verify)
    for h in range(2, 5):
        client(ip=net_ip(45, 63, h)).get("/security/challenge")
    assert client(ip=net_ip(45, 63, 9)).get("/security/challenge").status_code == 429
    assert c.post("/api/search", json={"q": "x"}, headers={"x-csrf-token": csrf}).status_code == 200


def test_network_session_limit(monkeypatch):
    patch(monkeypatch, "NET_SESSION_MAX", 3)
    got = [login(client(ip=net_ip(45, 64, h)))[0] is not None for h in range(1, 6)]
    assert got == [True, True, True, False, False], got
    assert login(client(ip=net_ip(45, 65, 1)))[0]


def test_network_banned_after_several_of_its_addresses(monkeypatch):
    """NET_BAN_AFTER banned addresses ban the network: a neighbour without a session is refused, one with a
    session keeps it, other networks are untouched, and an admin can lift it."""
    patch(monkeypatch, "NET_BAN_AFTER", 2)
    keep = client(ip=net_ip(45, 66, 50))
    csrf, _, _ = login(keep)
    for h in (1, 2):
        client(ip=net_ip(45, 66, h)).get("/.env")          # trap page: an instant ban for that address
    assert client(ip=net_ip(45, 66, 3)).get("/api/notes").status_code == 403
    assert keep.post("/api/search", json={"q": "x"}, headers={"x-csrf-token": csrf}).status_code == 200
    assert client(ip=net_ip(45, 67, 3)).get("/security/challenge").status_code == 200
    auth = _admin(monkeypatch)
    st = client().get("/security/admin/status", headers=auth).json()
    net = "net:%s" % ipaddress.ip_network(net_ip(45, 66, 0) + "/24")
    assert any(b["who"] == net for b in st["bans"]), st["bans"]
    assert client().post("/security/admin/unban", json={"who": net}, headers=auth).status_code == 200
    F.BAN_CACHE.clear()
    assert client(ip=net_ip(45, 66, 4)).get("/security/challenge").status_code == 200


def test_private_networks_and_your_proxies_are_never_network_banned(monkeypatch):
    patch(monkeypatch, "NET_BAN_AFTER", 1)
    patch(monkeypatch, "TRUSTED", [ipaddress.ip_network("127.0.0.1/32"), ipaddress.ip_network(net_ip(45, 68, 200))])
    client(ip="10.77.%d.1" % R).get("/.env")
    client(ip=net_ip(45, 68, 1)).get("/.env")
    assert client(ip="10.77.%d.2" % R).get("/security/challenge").status_code == 200
    assert client(ip=net_ip(45, 68, 2)).get("/security/challenge").status_code == 200


def test_network_of():
    from fortress.networks import network_of
    assert network_of("45.1.2.3") == "45.1.2.0/24"
    assert network_of("2001:db8:1:2::/64") == network_of("2001:db8:1:ffff::1") == "2001:db8:1::/48"
    assert network_of("::ffff:45.1.2.3") == "45.1.2.0/24"
    assert network_of("unknown") is None


# ---------------------------------------------------------------- unbanning IPv6 visitors
def test_admin_unban_ipv6_visitor(monkeypatch):
    """Bans record an IPv6 visitor's /64; unban accepts that /64 or any address in it."""
    auth = _admin(monkeypatch)
    for i, how in enumerate(("2001:db8:%x:1::/64", "2001:db8:%x:2::99")):
        bad = "2001:db8:%x:%d::5" % (R, i + 1)
        client(ip=bad).get("/.env")
        assert client(ip=bad).get("/api/notes").status_code == 403
        r = client().post("/security/admin/unban", json={"who": how % R}, headers=auth)
        assert r.status_code == 200, r.text
        F.BAN_CACHE.clear()
        assert client(ip=bad).get("/api/notes").status_code == 401         # no session yet, but not banned
    assert client().post("/security/admin/unban", json={"who": "2001:db8::/48"}, headers=auth).status_code == 400


# ---------------------------------------------------------------- API keys (gateway mode)
KEY = "fk_" + "a" * 43
KEY_PROBE = r"""
import http.server, json, os, threading
SEEN = []
class App(http.server.BaseHTTPRequestHandler):
    def _any(self):
        SEEN.append({k.lower(): v for k, v in self.headers.items()})
        self.send_response(200)
        self.send_header("content-length", "2")
        self.end_headers()
        self.wfile.write(b"ok")
    do_GET = do_POST = _any
    def log_message(self, *a):
        pass
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), App)
threading.Thread(target=srv.serve_forever, daemon=True).start()
os.environ["UPSTREAM_URL"] = "http://127.0.0.1:%d" % srv.server_address[1]
import asyncio, httpx, fortress_app as F
R = int(os.environ["PROBE_R"])
KEY = os.environ["PROBE_KEY"]

async def req(ip, path, key=None, method="GET", **h):
    t = httpx.ASGITransport(app=F.app, client=(ip, 5000))
    hdr = {"user-agent": "probe/1.0"}
    if key is not None:
        hdr["x-fortress-key"] = key
    hdr.update({k.replace("_", "-"): v for k, v in h.items()})
    async with httpx.AsyncClient(transport=t, base_url="http://127.0.0.1") as c:
        r = await c.request(method, path, headers=hdr)
        return r.status_code

async def main():
    out = {}
    out["no_key"] = await req("45.70.%d.1" % R, "/api/orders")
    out["key"] = await req("45.70.%d.1" % R, "/api/orders", KEY)
    out["key_post"] = await req("45.70.%d.1" % R, "/api/orders", KEY, method="POST")
    out["app_saw"] = SEEN[-1]
    out["outside_paths"] = await req("45.70.%d.2" % R, "/account", KEY)
    out["dot_segments"] = await req("45.70.%d.2" % R, "/api/../account", KEY)
    out["cross_site"] = await req("45.70.%d.3" % R, "/api/orders", KEY, sec_fetch_site="cross-site", method="POST")
    out["guessing"] = [await req("45.70.%d.4" % R, "/api/orders", "fk_" + "b" * 43) for _ in range(6)]
    out["guesser_then_valid"] = await req("45.70.%d.4" % R, "/api/orders", KEY)
    out["fast"] = [await req("45.70.%d.5" % R, "/api/x", KEY) for _ in range(8)]
    out["trap"] = await req("45.70.%d.6" % R, "/api/debug", KEY)
    out["after_trap"] = await req("45.70.%d.7" % R, "/api/orders", KEY)
    print(json.dumps(out))

asyncio.run(main())
"""


def test_api_keys_end_to_end():
    """A key lets a script past the browser check, under its own limits; the key never reaches the app; wrong
    keys are offences; keys stay inside API_KEY_PATHS; a misbehaving key is banned on its own."""
    from fortress.apikeys import key_hash
    name = "billing%d" % random.randrange(10 ** 9)        # a shared Redis remembers a name's bans and counts
    env = dict(os.environ, API_KEYS=name + "=" + key_hash(KEY), API_KEY_PATHS="/api/", API_KEY_RATE_MAX="6",
               HONEYPOTS="/api/debug,/backup.sql",
               PROBE_R=str(R), PROBE_KEY=KEY, STRIKE_LIMIT="10", FORTRESS_DATA_DIR=tempfile.mkdtemp(),
               STORE=os.environ.get("TEST_STORE", "memory"), ALLOWED_HOSTS="127.0.0.1", COOKIE_SECURE="false",
               TRUSTED_PROXIES="127.0.0.1")
    env.pop("UPSTREAM_URL", None)
    p = subprocess.run([sys.executable, "-c", KEY_PROBE], cwd=ROOT, env=env, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr[-1500:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    log = p.stderr[-2000:]
    assert out["no_key"] == 401, log                       # a script without a key can't pass the browser check
    assert out["key"] == 200 and out["key_post"] == 200, (out, log)
    assert "x-fortress-key" not in out["app_saw"] and out["app_saw"]["x-fortress-verified"] == "key:" + name
    assert out["outside_paths"] == 401 and out["dot_segments"] == 401
    assert out["cross_site"] == 403                        # a hostile page's request is never the key's
    assert out["guessing"][:5] == [401] * 5 and out["guessing"][5] == 403, out["guessing"]   # 5 x 2 strikes: banned
    assert out["guesser_then_valid"] == 200               # the key is its own identity, not that address's
    assert out["fast"][:2] == [200, 200] and 429 in out["fast"], out["fast"]
    assert out["trap"] == 404 and out["after_trap"] == 403   # banned key, from any address


def test_api_key_names_and_matching(monkeypatch):
    from fortress import apikeys
    monkeypatch.setattr(apikeys, "KEYS", {apikeys.key_hash(KEY): "app"})
    assert apikeys.client_name(KEY) == "app"
    for bad in ("fk_" + "a" * 42 + "b", KEY + " ", "fk_short", None, 5, KEY.upper()):
        assert apikeys.client_name(bad) is None
    monkeypatch.setattr(apikeys, "PATHS", ("/api/", "/v2"))
    for path, ok in (("/api/x", True), ("/api", True), ("/v2", True), ("/v2/a", True), ("/apix", False),
                     ("/v2x", False), ("/", False)):
        assert apikeys.path_allowed(path, path.encode()) is ok, path
    assert not apikeys.path_allowed("/api/x", b"/api/%78")
    assert not apikeys.path_allowed("/api/x", b"/api//x")
    assert not apikeys.path_allowed("/api/x", None)
    monkeypatch.setattr(apikeys, "PATHS", ())
    assert apikeys.path_allowed("/anything", b"/any%20thing")


def test_new_key_command_prints_a_working_entry():
    p = subprocess.run([sys.executable, "tools/fortress_admin.py", "new-key", "ci-job"], cwd=ROOT,
                       capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    key = next(w for w in p.stdout.split() if w.startswith("fk_"))
    entry = next(w for w in p.stdout.split() if w.startswith("ci-job="))
    from fortress.apikeys import _parse, key_hash
    assert _parse(entry) == {key_hash(key): "ci-job"}
    assert subprocess.run([sys.executable, "tools/fortress_admin.py", "new-key", "Bad Name"], cwd=ROOT,
                          capture_output=True).returncode != 0


@pytest.mark.parametrize("env,ok", [
    ({"API_KEYS": "app=" + "0" * 64}, True),
    ({"API_KEYS": "app=" + "0" * 63}, False),
    ({"API_KEYS": "App=" + "0" * 64}, False),
    ({"API_KEYS": "a=%s,a=%s" % ("0" * 64, "1" * 64)}, False),
    ({"API_KEY_PATHS": "/api/../x"}, False),
    ({"API_KEY_PATHS": "api"}, False),
    ({"BLOCK_ASNS": "64496"}, False),                  # needs ASN_DB
    ({"HOSTING_ASNS": "x"}, False),
    ({"NET_BAN_AFTER": "-1"}, False),
    ({"HOSTING_BITS": "5"}, False),
])
def test_key_and_network_settings_checked_at_startup(env, ok):
    e = dict(os.environ, **env)
    p = subprocess.run([sys.executable, "-c", "import fortress_app"], cwd=ROOT, env=e, capture_output=True, text=True)
    assert (p.returncode == 0) is ok, p.stderr[-500:]


# ---------------------------------------------------------------- network owners (ASN_DB)
ASN_PROBE = r"""
import json, fortress_app as F
from fastapi.testclient import TestClient
from fortress.networks import Owners
def c(ip):
    t = TestClient(F.app, base_url="http://127.0.0.1", client=(ip, 1))
    t.headers.update({"user-agent": "pytest", "sec-fetch-site": "same-origin"})
    return t
out = {"owner": [Owners.of(x) for x in ("45.80.1.1", "45.80.255.255", "45.81.0.0", "2a0d:1::5", "9.9.9.9")]}
out["blocked"] = c("45.90.0.1").get("/security/challenge").status_code
out["home_bits"] = c("45.81.0.1").get("/security/challenge").json()["difficulty"]
ch = c("45.80.0.1").get("/security/challenge").json()
out["hosting_bits"] = ch["difficulty"]
easy = c("45.81.0.2").get("/security/challenge").json()        # fetched from a home address ...
n = 0
while not F.pow_ok(easy["challenge"], str(n), easy["difficulty"]):
    n += 1
r = c("45.80.0.2").post("/security/verify", json={"challenge": easy["challenge"], "nonce": str(n)})  # ... used from hosting
out["easy_from_hosting"] = [r.status_code, r.json()]
n = 0
while not F.pow_ok(ch["challenge"], str(n), ch["difficulty"]):
    n += 1
out["hard_from_hosting"] = c("45.80.0.1").post("/security/verify", json={"challenge": ch["challenge"], "nonce": str(n)}).status_code
print(json.dumps(out))
"""


@pytest.mark.parametrize("gz", [False, True])
def test_network_owners(gz):
    d = tempfile.mkdtemp()
    rows = ("45.80.0.0\t45.80.255.255\t64500\tXX\tHOSTING-CO\n45.81.0.0\t45.81.255.255\t64501\tXX\tHOME-ISP\n"
            "45.90.0.0\t45.90.0.255\t64502\tXX\tBAD\n2a0d::\t2a0d:ffff:ffff:ffff:ffff:ffff:ffff:ffff\t64500\tXX\tH\n"
            "9.9.9.0\t9.9.9.255\t0\tNone\tNot routed\nbroken line\n")
    path = os.path.join(d, "asn.tsv" + (".gz" if gz else ""))
    if gz:
        import gzip
        with gzip.open(path, "wt") as f:
            f.write(rows)
    else:
        open(path, "w").write(rows)
    dd = tempfile.mkdtemp()
    env = dict(os.environ, ASN_DB=path, BLOCK_ASNS="AS64502", HOSTING_ASNS="64500", HOSTING_BITS="2",
               FORTRESS_DATA_DIR=dd,
               # This test checks the HOSTING_BITS offset, not adaptive PoW. Pin the adaptive thresholds sky-high
               # and give the probe its own store, so a loaded/shared suite run can't push the global mint/strike
               # boost >= 2 (which would make the "easy" home challenge coincidentally pass the hosting check and
               # flip easy_from_hosting from 403 to 200). Keeps the assertion deterministic.
               GLOBAL_MINT_SOFT="100000000", ATTACK_SOFT="100000000",
               STORE_PATH=os.path.join(dd, "probe-state.db"))
    env.pop("UPSTREAM_URL", None)
    p = subprocess.run([sys.executable, "-c", ASN_PROBE], cwd=ROOT, env=env, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr[-1500:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    assert out["owner"] == [64500, 64500, 64501, 64500, None]
    assert out["blocked"] == 403
    assert out["hosting_bits"] == out["home_bits"] + 2
    assert out["easy_from_hosting"][0] == 403 and out["easy_from_hosting"][1].get("retry") is True
    assert out["hard_from_hosting"] == 200


def test_asn_db_without_usable_rows_refuses_to_start():
    path = os.path.join(tempfile.mkdtemp(), "empty.tsv")
    open(path, "w").write("nothing here\n")
    e = dict(os.environ, ASN_DB=path)
    p = subprocess.run([sys.executable, "-c", "import fortress_app"], cwd=ROOT, env=e, capture_output=True, text=True)
    assert p.returncode != 0 and "no usable ranges" in p.stderr


# ---------------------------------------------------------------- firewall export
sys.path.insert(0, os.path.join(ROOT, "tools"))
import fortress_firewall as FW  # noqa: E402

STATUS = {"bans": [{"who": "45.155.205.7", "seconds_left": 300},          # inside the banned network below
                   {"who": "2a0d:5600:1:2::/64", "seconds_left": 100},
                   {"who": "s:0123456789abcdef", "seconds_left": 9}, {"who": "k:billing", "seconds_left": 9},
                   {"who": "net:45.155.205.0/24", "seconds_left": 200},
                   {"who": "10.1.2.3", "seconds_left": 50}, {"who": "104.16.0.9", "seconds_left": 50},
                   {"who": "46.1.1.1", "seconds_left": 0}, {"who": "garbage", "seconds_left": 5}],
          "blocked": [{"cidr": "185.220.101.0/24", "seconds_left": None}, {"cidr": "47.1.1.1/32", "seconds_left": 60}],
          "static_blocked": ["0.0.0.0/0", "91.92.0.0/16", "127.0.0.0/8", "2001:db8::/32"]}


def test_firewall_entries_are_safe():
    got = {str(n): left for n, left in FW.entries(STATUS, [ipaddress.ip_network("104.16.0.0/13")])}
    assert got == {"45.155.205.0/24": 200, "2a0d:5600:1:2::/64": 100, "185.220.101.0/24": None,
                   "47.1.1.1/32": 60, "91.92.0.0/16": None}, got


def test_firewall_script_loads_into_nftables():
    text = FW.script(FW.entries(STATUS, []))
    assert "47.1.1.1 timeout 60s" in text and "91.92.0.0/16," in text and "ip6 saddr @ban6 drop" in text
    assert text.startswith("add table inet fortress\ndelete table inet fortress\n")   # one replace, never half
    empty = FW.script([])
    assert "elements" not in empty
    nft = shutil.which("nft")
    if not nft:
        pytest.skip("nftables not installed")
    for t in (text, empty):
        p = subprocess.run([nft, "-c", "-f", "-"], input=t, text=True, capture_output=True)
        if p.returncode and "Operation not permitted" in p.stderr:
            pytest.skip("no permission to use nftables here")
        assert p.returncode == 0, p.stderr


def test_firewall_tool_end_to_end(monkeypatch, capsys):
    monkeypatch.setattr(FW, "call", lambda *a: STATUS)
    assert FW.main(["--url", "https://x", "--token", "t", "--never", "91.92.0.0/16"]) == 0
    out = capsys.readouterr().out
    assert "185.220.101.0/24" in out and "91.92.0.0/16" not in out
    with pytest.raises(SystemExit):
        FW.main(["--url", "https://x", "--token", "t", "--never", "nope"])
    with pytest.raises(SystemExit):
        FW.main(["--url", "https://x", "--token", "t", "--every", "5"])
