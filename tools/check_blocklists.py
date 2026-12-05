"""Download the built-in block lists (BLOCKLIST_URLS shortcuts) and check Fortress reads a sensible number of
entries from each, so a format change by a list's publisher shows up in CI instead of silently blocking nothing.
Run: python tools/check_blocklists.py  (needs internet access)."""
import asyncio
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.setdefault("SERVER_SECRET", "check-blocklists-" + "x" * 32)
os.environ.setdefault("ALLOWED_HOSTS", "example.com")
os.environ.setdefault("FORTRESS_DATA_DIR", tempfile.mkdtemp())
from fortress import feeds  # noqa: E402

MINIMUM = {"drop_v4": 300, "drop_v6": 5, "torbulkexitlist": 300}


async def main():
    import httpx
    bad = []
    async with httpx.AsyncClient(timeout=30, follow_redirects=True, max_redirects=3) as client:
        for urls in feeds.KNOWN.values():
            for url in urls:
                need = next(v for k, v in MINIMUM.items() if k in url)
                try:
                    nets = await feeds.Feeds.fetch(client, url)
                except Exception as e:
                    bad.append("%s: %s" % (url, e))
                    continue
                print("%-55s %6d entries (minimum %d), e.g. %s" % (url, len(nets), need, [str(n) for n in nets[:2]]))
                if len(nets) < need:
                    bad.append("%s: only %d entries" % (url, len(nets)))
    for b in bad:
        print("PROBLEM " + b)
    return 1 if bad else 0

sys.exit(asyncio.run(main()))
