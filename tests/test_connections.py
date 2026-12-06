"""Connection-level protection (GuardedH11Protocol) against a real uvicorn server: open connections per address,
the time allowed to send a request head, and eviction of idle connections under pressure. Clients connect from
127.0.0.x addresses other than the trusted proxy (127.0.0.1), so they count as visitors.
Also the search-engine check's cache and DNS budget."""
import asyncio
import os
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_security import F, GBOT, _fake_dns  # noqa: E402

import pytest  # noqa: E402

from fortress import crawlers as CR  # noqa: E402
from fortress import protocol as P  # noqa: E402

pytestmark = pytest.mark.skipif(P._H11Protocol is None, reason="uvicorn not installed")
REQ = b"GET /healthz HTTP/1.1\r\nhost: 127.0.0.1\r\nuser-agent: pytest\r\n\r\n"


@pytest.fixture
def server(monkeypatch):
    import uvicorn
    monkeypatch.setattr(P, "HEADER_TIMEOUT", 1)
    monkeypatch.setattr(P, "CONN_PER_IP_MAX", 3)
    monkeypatch.setattr(P.GuardedH11Protocol, "_per_ip", __import__("collections").Counter())
    monkeypatch.setattr(P.GuardedH11Protocol, "_waiting", __import__("collections").OrderedDict())
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    cfg = uvicorn.Config(F.app, host="127.0.0.1", port=port, http=P.GuardedH11Protocol, limit_concurrency=10,
                         log_level="critical", lifespan="off", timeout_keep_alive=30)
    srv = uvicorn.Server(cfg)
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield port
    srv.should_exit = True
    t.join(5)


def connect(port, src):
    s = socket.socket()
    s.bind((src, 0))
    s.settimeout(3)
    s.connect(("127.0.0.1", port))
    return s


def closed(s, wait=0.5):
    """True if the server closed this connection (within `wait` seconds)."""
    end = time.monotonic() + wait
    try:
        while True:                     # read past anything already sent (an answer), up to the close
            s.settimeout(max(0.01, end - time.monotonic()))
            if s.recv(65536) == b"":
                return True
    except socket.timeout:
        return False
    except OSError:
        return True


def read_answer(s):
    """One whole HTTP answer (head and Content-Length body); b"" if the connection closed first."""
    s.settimeout(3)
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = s.recv(4096)
        if not chunk:
            return b""
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    n = next((int(x.split(b":")[1]) for x in head.lower().split(b"\r\n") if x.startswith(b"content-length:")), 0)
    while len(body) < n:
        body += s.recv(4096)
    return head


def answered(s):
    s.sendall(REQ)
    return read_answer(s).startswith(b"HTTP/1.1 ")


def test_connections_per_address(server):
    a = [connect(server, "127.0.0.2") for _ in range(3)]
    extra = connect(server, "127.0.0.2")
    assert closed(extra)                                          # the 4th from one address
    assert not any(closed(s, 0.1) for s in a)
    other = connect(server, "127.0.0.3")                          # another address has its own allowance
    assert not closed(other, 0.2)
    a[0].close()
    time.sleep(0.2)
    again = connect(server, "127.0.0.2")                          # a closed one frees its slot
    assert not closed(again, 0.2) and answered(again)
    for s in a[1:] + [other, again]:
        s.close()


def test_your_proxy_is_never_limited(server):
    conns = [connect(server, "127.0.0.1") for _ in range(5)]
    assert not any(closed(s, 0.1) for s in conns)
    for s in conns:
        s.close()


def test_request_head_must_arrive_in_time(server):
    silent = connect(server, "127.0.0.4")
    slow = connect(server, "127.0.0.5")
    slow.sendall(REQ[:20])                                         # starts, never finishes
    t = time.monotonic()
    assert closed(silent, 3) and closed(slow, 3)
    assert 0.8 < time.monotonic() - t < 2.5
    ok = connect(server, "127.0.0.6")
    assert answered(ok)                                            # a normal request is served ...
    assert closed(ok, 3)                                          # ... and an idle keep-alive is timed too
    busy = connect(server, "127.0.0.7")
    assert answered(busy) and answered(busy)                       # a second request on the same connection


def test_idle_connections_evicted_under_pressure(server):
    # limit_concurrency=10: from 8 open connections, the oldest one still waiting for its request goes first
    idle = [connect(server, "127.0.0.%d" % (10 + i)) for i in range(8)]
    time.sleep(0.2)
    assert not any(closed(s, 0.05) for s in idle)
    newest = connect(server, "127.0.0.30")
    time.sleep(0.2)
    assert closed(idle[0], 0.5) and not closed(idle[1], 0.05) and not closed(newest, 0.05)
    for s in idle[1:] + [newest]:
        s.close()


def test_pressure_limit():
    p = P.GuardedH11Protocol.__new__(P.GuardedH11Protocol)
    for limit, cap in ((None, None), (0, None), (1, 1), (10, 8), (100, 80)):
        p.limit_concurrency = limit
        assert p._pressure_limit() == cap


# ---------------------------------------------------------------- search engines: cache and DNS budget
def test_crawler_answers_cached_for_their_time(monkeypatch):
    calls = _fake_dns(monkeypatch, {"66.249.66.1": "crawl.googlebot.com"}, {"crawl.googlebot.com": {"66.249.66.1"}})
    t = [1_000_000.0]
    monkeypatch.setattr(CR.time, "time", lambda: t[0])
    assert asyncio.run(CR.verified_crawler("66.249.66.1", GBOT)) == "googlebot"
    t[0] += 3599
    assert asyncio.run(CR.verified_crawler("66.249.66.1", GBOT)) == "googlebot" and len(calls) == 1
    t[0] += 1                                                      # an hour: asked again
    asyncio.run(CR.verified_crawler("66.249.66.1", GBOT))
    assert len(calls) == 2
    assert asyncio.run(CR.verified_crawler("66.249.66.2", GBOT)) is None   # fake: remembered for 10 minutes
    t[0] += 599
    asyncio.run(CR.verified_crawler("66.249.66.2", GBOT))
    assert len(calls) == 3
    t[0] += 1
    asyncio.run(CR.verified_crawler("66.249.66.2", GBOT))
    assert len(calls) == 4


def test_crawler_budget_renews_each_minute_and_cache_stays_bounded(monkeypatch):
    calls = _fake_dns(monkeypatch, {}, {})
    t = [60 * 100_000 + 1.0]
    monkeypatch.setattr(CR.time, "time", lambda: t[0])
    monkeypatch.setattr(CR, "CRAWLER_DNS_MAX", 2)
    for i in range(4):
        asyncio.run(CR.verified_crawler("8.8.8.%d" % (i + 1), GBOT))
    assert len(calls) == 2
    t[0] += 60
    asyncio.run(CR.verified_crawler("8.8.8.9", GBOT))
    assert len(calls) == 3
    monkeypatch.setattr(CR, "CRAWLER_DNS_MAX", 10 ** 6)
    CR._crawl_cache.clear()
    CR._crawl_cache.update({("x%d" % i, "googlebot"): (t[0] + 999, "") for i in range(50_000)})
    asyncio.run(CR.verified_crawler("8.8.4.1", GBOT))
    assert len(CR._crawl_cache) == 50_001                          # at the limit: kept
    asyncio.run(CR.verified_crawler("8.8.4.2", GBOT))
    assert len(CR._crawl_cache) == 1                               # over it: started afresh


def test_slow_dns_fails_closed(monkeypatch):
    _fake_dns(monkeypatch, {}, {})

    def slow(addr):
        time.sleep(2.5)
        return "crawl.googlebot.com"
    monkeypatch.setattr(CR, "_resolve_ptr", slow)
    async def run():
        t = time.monotonic()
        r = await CR.verified_crawler("66.249.66.5", GBOT)
        return r, time.monotonic() - t
    r, took = asyncio.run(run())
    assert r is None and took < 2.4                                 # gave up after 2 s
