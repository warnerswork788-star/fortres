"""Fortress: crawlers. Part of the fortress package; see fortress_app.py for the documentation."""
from __future__ import annotations
import asyncio
import concurrent.futures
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
# A dedicated pool for reverse/forward DNS. asyncio.wait_for cannot cancel a lookup already running in a thread,
# so an attacker delegating slow reverse DNS for a rented block could otherwise fill the shared default executor
# and stall every other run_in_executor / getaddrinfo (upstream connects, store I/O). Isolated here, a flood of
# stuck lookups only slows crawler verification, which fails safe (the visitor just gets the normal check).
_dns_pool = concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="fortress-dns")

def crawler_claim(ua):
    u = ua.lower()
    return next((name for name in CRAWLERS if name in u), None)


# AI training / RAG scrapers are a DISTINCT policy class from verified search engines: they self-identify with a
# User-Agent token and should be governed on their own terms (allow / rate-limit / tarpit / block), not lumped
# into generic bot blocks. UA-based: these bots mostly send honest UAs; one that lies falls under the normal bot
# defenses. Extend/override with AI_SCRAPER_UAS. Deliberately excludes the search crawlers above (verified class).
_AI_SCRAPERS_DEFAULT = (
    "gptbot", "oai-searchbot", "chatgpt-user", "claudebot", "claude-web", "anthropic-ai", "ccbot",
    "google-extended", "googleother", "bytespider", "perplexitybot", "amazonbot", "applebot-extended",
    "meta-externalagent", "meta-externalfetcher", "facebookbot", "diffbot", "cohere-ai", "cohere-training-data-crawler",
    "omgilibot", "omgili", "imagesiftbot", "timpibot", "youbot", "petalbot", "ai2bot", "mistralai-user",
)


def ai_scraper_claim(ua, extra=()):
    """The AI-scraper name a User-Agent self-identifies as, or '' -- and never one of the verified search
    crawlers (those are the allowed class). `extra` adds deployment-specific tokens."""
    u = (ua or "").lower()
    if crawler_claim(u):              # a verified-search claim is handled by that class, not here
        return ""
    toks = tuple(_AI_SCRAPERS_DEFAULT) + tuple(t.lower() for t in extra if t)
    return next((t for t in toks if t in u), "")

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
            host = (await asyncio.wait_for(loop.run_in_executor(_dns_pool, _resolve_ptr, addr), 2)).lower().rstrip(".")
            if host.endswith(CRAWLERS[name]):
                back = await asyncio.wait_for(loop.run_in_executor(_dns_pool, _resolve_fwd, host), 2)
                if any(ipaddress.ip_address(x.split("%")[0]) == a for x in back):
                    result = name
    except (OSError, ValueError, asyncio.TimeoutError):
        result = ""
    if len(_crawl_cache) > 50000:
        _crawl_cache.clear()
    _crawl_cache[key] = (now + (3600 if result else 600), result)
    return result or None
