"""Fortress: crawlers. Part of the fortress package; see fortress_app.py for the documentation."""
from __future__ import annotations
import asyncio
import ipaddress
import socket
import time
from .config import (CRAWLER_DNS_MAX, VERIFIED_CRAWLERS)

# User-Agent token -> host name suffixes the crawler's address must reverse-resolve to (and resolve back from).
# googleusercontent.com is deliberately absent: any Google Cloud customer's machine resolves there.
CRAWLERS = {
    "googlebot": (".googlebot.com", ".google.com"), "google-inspectiontool": (".googlebot.com", ".google.com"),
    "storebot-google": (".googlebot.com", ".google.com"), "adsbot-google": (".googlebot.com", ".google.com"),
    "bingbot": (".search.msn.com",), "adidxbot": (".search.msn.com",), "msnbot": (".search.msn.com",),
    "applebot": (".applebot.apple.com",), "yandexbot": (".yandex.ru", ".yandex.net", ".yandex.com"),
    "baiduspider": (".baidu.com", ".baidu.jp"), "duckduckbot": (".duckduckgo.com",),
}
_crawl_cache = {}                 # (address, claimed crawler) -> (expiry, crawler name or "")
_crawl_budget = [0, 0]            # [minute, lookups]
_crawl_sem = None

def crawler_claim(ua):
    u = ua.lower()
    return next((name for name in CRAWLERS if name in u), None)

def _resolve_ptr(addr):
    return socket.gethostbyaddr(addr)[0]

def _resolve_fwd(name):
    return {i[4][0] for i in socket.getaddrinfo(name, None)}

async def verified_crawler(addr, ua):
    """Name of the search engine this request really comes from, or None. Fails closed: no DNS, no bypass.
    Lookups are cached and capped per minute, so fake 'Googlebot' floods can't turn into a DNS flood."""
    global _crawl_sem
    name = crawler_claim(ua)
    if not VERIFIED_CRAWLERS or not name or not addr:
        return None
    try:
        a = ipaddress.ip_address(addr)
    except ValueError:
        return None
    if not a.is_global:
        return None
    now = time.time()
    key = (addr, name)            # per claim: one engine's answer is never reused for another's claim
    hit = _crawl_cache.get(key)
    if hit and hit[0] > now:
        return hit[1] or None
    minute = int(now // 60)
    if _crawl_budget[0] != minute:
        _crawl_budget[:] = [minute, 0]
    if _crawl_budget[1] >= CRAWLER_DNS_MAX:
        return None
    _crawl_budget[1] += 1
    _crawl_sem = _crawl_sem or asyncio.Semaphore(8)
    result = ""
    loop = asyncio.get_running_loop()
    try:
        async with _crawl_sem:
            host = (await asyncio.wait_for(loop.run_in_executor(None, _resolve_ptr, addr), 2)).lower().rstrip(".")
            if host.endswith(CRAWLERS[name]):
                back = await asyncio.wait_for(loop.run_in_executor(None, _resolve_fwd, host), 2)
                if any(ipaddress.ip_address(x.split("%")[0]) == a for x in back):
                    result = name
    except (OSError, ValueError, asyncio.TimeoutError):
        result = ""
    if len(_crawl_cache) > 50000:
        _crawl_cache.clear()
    _crawl_cache[key] = (now + (3600 if result else 600), result)
    return result or None
