"""Unit tests for the drop-in middleware in integrations/ (the attack suite runs FA01-FA19 and MW01-MW05 through it)."""
import json
import os
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "integrations"))
import fortress_middleware as M  # noqa: E402

CDN = M._nets(["10.0.0.0/8", "2001:db8::/32"])

# (peer, X-Forwarded-For, trusted, expected client address)
CASES = [
    ("203.0.113.5", "1.2.3.4", (), "203.0.113.5"),                     # no trusted proxies: XFF ignored
    ("203.0.113.5", "1.2.3.4", CDN, "203.0.113.5"),                    # peer not trusted: XFF ignored
    ("10.1.1.1", "198.51.100.7", CDN, "198.51.100.7"),                 # trusted CDN vouches for the client
    ("10.1.1.1", "6.6.6.6, 198.51.100.7", CDN, "198.51.100.7"),        # client-prepended entries don't count
    ("10.1.1.1", "198.51.100.7, 10.2.2.2", CDN, "198.51.100.7"),       # two trusted hops
    ("10.1.1.1", "garbage, 198.51.100.7", CDN, "198.51.100.7"),
    ("10.1.1.1", "198.51.100.7, garbage", CDN, "10.1.1.1"),            # stop at the last vouched-for address
    ("10.1.1.1", "", CDN, "10.1.1.1"),
    ("::ffff:10.1.1.1", "198.51.100.7", CDN, "198.51.100.7"),          # IPv4-mapped peer
    ("2001:db8::1", "[2001:db8:1::5], 2a00::9", CDN, "2a00::9"),
    (None, "198.51.100.7", CDN, "198.51.100.7"),                       # Unix socket with trusted proxies
    (None, "198.51.100.7", (), "127.0.0.1"),
]


@pytest.mark.parametrize("peer,xff,trusted,want", CASES)
def test_client_ip(peer, xff, trusted, want):
    assert M.client_ip(peer, xff, trusted) == want


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_client_ip_node_agrees():
    cases = [[p, x, [str(n) for n in t], w] for p, x, t, w in CASES if p is not None]
    js = ("const f=require(process.argv[1]);const net=require('net');const out=[];"
          "for(const [p,x,t,w] of JSON.parse(process.argv[2])){const b=new net.BlockList();"
          "for(const c of t){const [a,n]=c.split('/');b.addSubnet(a,+n,a.includes(':')?'ipv6':'ipv4');}"
          "const tr={has:(a)=>!!a&&b.check(a,a.includes(':')?'ipv6':'ipv4')};out.push(f.clientIp(p,x,tr));}"
          "console.log(JSON.stringify(out));")
    r = subprocess.run(["node", "-e", js, os.path.join(ROOT, "integrations", "fortress.js"), json.dumps(cases)],
                       capture_output=True, text=True, check=True)
    assert json.loads(r.stdout) == [c[3] for c in cases]


@pytest.mark.parametrize("path,want", [
    ("/.fortress/auth", "hidden"), ("/.FORTRESS/AUTH", "hidden"), ("/.fortress/auth/x", "hidden"),
    ("/.fortress/page", "fortress"), ("/.fortress/verify", "fortress"), ("/.fortress", None),
    ("/app/.fortress/page", None), ("/", None)])
def test_route(path, want):
    assert M._route(path) == want


def test_bad_settings_refused():
    for url in ("ftp://x", "http://user:pw@127.0.0.1:8000", "127.0.0.1:8000"):
        with pytest.raises(ValueError):
            M.FortressASGI(lambda *a: None, url)


def test_refusal_never_leaks_401_or_success():
    for st, h in ((403, {}), (403, {"x-fortress-status": "429", "retry-after": "30"}),
                  (403, {"x-fortress-status": "200"}), (500, {}), (401, {"x-fortress-status": "401"})):
        status, hdrs, _ = M._Core.refusal(st, list(h.items()))
        assert 400 <= status <= 599 and status != 401
    status, hdrs, _ = M._Core.refusal(403, [("x-fortress-status", "429"), ("retry-after", "30")])
    assert status == 429 and ("retry-after", "30") in hdrs


def test_to_app_replaces_client_copies():
    out = M._Core.to_app([("x-fortress-verified", "1"), ("x-forwarded-for", "6.6.6.6"), ("accept", "*/*")],
                         "198.51.100.7", [("x-fortress-verified", "0"), ("x-fortress-crawler", "none")])
    assert ("x-fortress-verified", "0") in out and ("x-fortress-verified", "1") not in out
    assert dict(out)["x-forwarded-for"] == "198.51.100.7" and ("accept", "*/*") in out


def test_describe_only_ours():
    out = M._Core("http://127.0.0.1:8000", (), 1, 1).describe(
        [("x-original-uri", "/webhooks"), ("x-forwarded-uri", "/webhooks"), ("host", "evil"), ("cookie", "a=b"),
         ("upgrade", "websocket"), ("x-bad", "a\r\nb")], "example.com", "POST", "/admin", "198.51.100.7")
    d = dict(out)
    assert d["x-original-uri"] == "/admin" and d["host"] == "example.com" and d["cookie"] == "a=b"
    assert [k for k, _ in out].count("x-original-uri") == 1 and "x-forwarded-uri" not in d
    assert "upgrade" not in d and "x-bad" not in d
