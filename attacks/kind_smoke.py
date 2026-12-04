"""Attacks against the Helm chart on a real Kubernetes cluster (kind + Traefik or ingress-nginx), run by CI's `kind`
job.

    python attacks/kind_smoke.py https://fortress.test CA_FILE GATEWAY_SECRET

The cluster runs: the ingress controller (Traefik, or the last ingress-nginx release), the chart from charts/fortress
with Fortress's own image, and an echo app (attacks/echo_upstream.py) as "your app": every answer from it shows the
headers it received.
Exit code 0 = every attack defended.
"""
import hashlib
import sys
from urllib.parse import urlsplit

import httpx

BASE, CA, SECRET = sys.argv[1], sys.argv[2], sys.argv[3]
UA = "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/140.0"
NAV = {"sec-fetch-mode": "navigate", "sec-fetch-site": "none", "accept": "text/html"}
results = []


def client():
    return httpx.Client(base_url=BASE, verify=CA, timeout=15, headers={"user-agent": UA, "sec-fetch-site": "same-origin"})


def attack(name):
    def deco(fn):
        try:
            fn()
            results.append((name, None))
        except Exception as e:                      # noqa: BLE001
            results.append((name, "%s: %s" % (type(e).__name__, e)))
        print("%s %s%s" % ("PASS" if results[-1][1] is None else "FAIL", name,
                           "" if results[-1][1] is None else "  <-- " + results[-1][1]), flush=True)
        return fn
    return deco


def expect(cond, msg):
    if not cond:
        raise AssertionError(msg)


def from_app(r):
    """The echo app's view of the request, or None if the answer didn't come from the app."""
    try:
        j = r.json()
    except ValueError:
        return None
    return j if isinstance(j, dict) and "target" in j else None


def login(c):
    ch = c.get("/.fortress/challenge").json()
    n = 0
    while int.from_bytes(hashlib.sha256(("%s:%s" % (ch["challenge"], n)).encode()).digest(), "big") \
            >> (256 - ch["difficulty"]) != 0:
        n += 1
    r = c.post("/.fortress/verify", json={"challenge": ch["challenge"], "nonce": str(n)},
               headers={"origin": BASE})
    expect(r.status_code == 200, "verification failed: %s %s" % (r.status_code, r.text[:200]))
    expect(any(k.startswith("__Host-") for k in c.cookies.keys()), "no __Host- session cookie: %s" % list(c.cookies.keys()))


@attack("K01 first visit: the browser check, never the app")
def _():
    c = client()
    r = c.get("/page", headers=NAV)
    expect(from_app(r) is None, "unverified visitor reached the app")
    if r.status_code == 302:                       # ingress-nginx's auth-signin redirect
        loc = urlsplit(r.headers["location"])
        expect("%s://%s" % (loc.scheme, loc.netloc) == BASE and loc.path == "/.fortress/page",
               "redirect leaves the site: %s" % r.headers["location"])
        r = c.get(loc.path + "?" + loc.query, headers=NAV)
    expect(r.status_code == 401 and "Checking your browser" in r.text, "no check page: %s" % r.status_code)


@attack("K02 API call without a session refused")
def _():
    r = client().get("/api/data")
    expect(r.status_code in (302, 401, 403) and from_app(r) is None, "reached the app: %s" % r.status_code)


@attack("K03 the decision endpoint answers no outsider")
def _():
    c = client()
    for p in ("/.fortress/auth", "/.fortress/auth/x", "/.FORTRESS/auth", "/.fortress//auth"):
        r = c.get(p, headers={"x-original-uri": "/x", "x-original-method": "GET", "x-forwarded-uri": "/x"})
        expect(not (r.status_code == 200 and from_app(r) is None), "%s gave an outsider a verdict" % p)


@attack("K04 verified visitor reaches the app with Fortress's headers, never forged ones")
def _():
    c = client()
    login(c)
    r = c.get("/hello", headers={"x-fortress-verified": "forged", "x-fortress-crawler": "googlebot",
                                 "x-fortress-auth": "forged"})
    a = from_app(r)
    expect(r.status_code == 200 and a, "verified visitor refused: %s" % r.status_code)
    h = {}
    for k, v in a["headers"]:
        h.setdefault(k, []).append(v)
    expect(h.get("x-fortress-verified") == ["1"], "verified flag: %s" % h.get("x-fortress-verified"))
    expect(h.get("x-fortress-crawler") == ["none"], "crawler flag forged: %s" % h.get("x-fortress-crawler"))
    expect(h.get("x-fortress-auth") == [SECRET], "shared secret missing or forged")


@attack("K05 cross-site POST with a valid session refused (CSRF)")
def _():
    c = client()
    login(c)
    r = c.post("/account", content=b"a=1", headers={"sec-fetch-site": "cross-site",
                                                     "content-type": "application/x-www-form-urlencoded"})
    expect(r.status_code in (401, 403) and from_app(r) is None, "cross-site POST reached the app: %s" % r.status_code)


@attack("K06 Host header spoofing refused")
def _():
    c = client()
    login(c)
    r = c.get("/hello", headers={"host": "evil.example"})
    expect(from_app(r) is None, "spoofed Host reached the app")


@attack("K07 scanner hitting a honeypot is banned before reaching the app (runs last: bans this runner)")
def _():
    c = client()
    c.get("/.env")
    r = c.get("/after-scan")
    expect(r.status_code in (302, 401, 403) and from_app(r) is None, "scanner not stopped: %s" % r.status_code)


fails = [r for r in results if r[1]]
print("\n%d attacks, %d findings" % (len(results), len(fails)))
sys.exit(1 if fails else 0)
