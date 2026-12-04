"""Load test: how much time Fortress adds per request, and how many requests a second one process handles.

    python attacks/benchmark.py [memory sqlite redis]      (needs wrk; redis needs REDIS_URL)

Scenarios (each 10 s, 64 connections, every request from a different client address):
  app alone        the stand-in app with nothing in front (baseline)
  gateway/session  verified visitors through gateway mode to the app
  gateway/new      first visits: the browser-check page
  plug-in/session  decisions only (/.fortress/auth, as nginx/Traefik/Caddy ask them)
Rate limits are raised so the numbers measure Fortress's own cost, not its limits.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(__file__))
sys.argv = sys.argv[:1] + [a for a in sys.argv[1:]]
STORES = sys.argv[1:] or ["memory", "sqlite"]
sys.argv = sys.argv[:1]
import run_attacks as R            # noqa: E402  (reuses its Server and helpers)
import echo_upstream               # noqa: E402

LIMITS = {"RATE_LIMIT_MAX": "1000000", "SESSION_RATE_MAX": "100000000", "SESSION_NAV_MAX": "100000000",
          "SESSION_NAV_BUDGET": "100000000", "GLOBAL_RATE_MAX": "1000000", "CONN_PER_IP_MAX": "100000",
          "LOG_LEVEL": "ERROR"}
LUA = r"""
local n = 0
local os = os
local cookie = os.getenv("BENCH_COOKIE") or ""
local extra = os.getenv("BENCH_HEADERS") or ""
request = function()
  n = n + 1
  local h = {["X-Forwarded-For"] = string.format("198.18.%d.%d", (n / 250) %% 250, n %% 250 + 1),
             ["User-Agent"] = os.getenv("BENCH_UA"), ["Sec-Fetch-Site"] = "same-origin", ["Accept"] = "text/html"}
  if cookie ~= "" then h["Cookie"] = cookie end
  for k, v in string.gmatch(extra, "([^:|]+):([^|]*)") do h[k] = v end
  return wrk.format("GET", nil, h)
end
""".replace("%%", "%")


def wrk(url, cookie="", headers="", seconds=10, conns=64, expect=200):
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "s.lua"), "w") as f:
        f.write(LUA)
    env = dict(os.environ, BENCH_COOKIE=cookie, BENCH_HEADERS=headers, BENCH_UA=R.UA)
    out = subprocess.run(["wrk", "-t2", "-c%d" % conns, "-d%ds" % seconds, "--latency", "-s",
                          os.path.join(d, "s.lua"), url], env=env, capture_output=True, text=True).stdout
    rps = float(re.search(r"Requests/sec:\s+([\d.]+)", out).group(1))
    lat = dict(re.findall(r"^\s+(50|99)%\s+([\d.]+\w+)", out, re.M))
    codes = re.search(r"Non-2xx or 3xx responses: (\d+)", out)
    total = int(re.search(r"(\d+) requests in", out).group(1))
    bad = int(codes.group(1)) if codes else 0
    if expect != 200:                  # the check page is a 401 by design: count responses that weren't it
        bad = total - bad
    return rps, lat.get("50", "?"), lat.get("99", "?"), bad, total


def session_cookie(port):
    R.S = type("P", (), {"port": port})
    c = R.client(ip="198.18.255.250")
    R.gw_login(c)
    return "zt_clearance=" + c.cookies.get("zt_clearance")


def main():
    if not shutil.which("wrk"):
        sys.exit("wrk is required (apt install wrk / brew install wrk)")
    up = echo_upstream.start()
    rows = [("app alone (baseline)", "-") + wrk("http://127.0.0.1:%d/page" % up.server_address[1])]
    for store in STORES:
        gw = R.Server(store, extra=dict(R.gw_extra(up.server_address[1]), **LIMITS))
        try:
            ck = session_cookie(gw.port)
            rows.append(("gateway/session", store) + wrk("http://127.0.0.1:%d/page" % gw.port, cookie=ck))
            rows.append(("gateway/new visitor", store) + wrk("http://127.0.0.1:%d/page" % gw.port, expect=401))
        finally:
            gw.stop()
        fa = R.Server(store, extra=dict(LIMITS, FORWARD_AUTH="nginx"))
        try:
            ck = session_cookie(fa.port)
            rows.append(("plug-in/session", store) + wrk(
                "http://127.0.0.1:%d/.fortress/auth" % fa.port, cookie=ck,
                headers="X-Original-URI:/page|X-Original-Method:GET"))
        finally:
            fa.stop()
    print("\n%-22s %-7s %10s %9s %9s %10s" % ("scenario", "store", "req/s", "p50", "p99", "unexpected"))
    for name, store, rps, p50, p99, bad, total in rows:
        print("%-22s %-7s %10.0f %9s %9s %7.1f%%" % (name, store, rps, p50, p99, 100.0 * bad / max(total, 1)))
    up.shutdown()


if __name__ == "__main__":
    main()
