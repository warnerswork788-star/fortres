"""Adversarial attacks on threat-intel feed ingestion. A feed source is semi-trusted: if it is compromised or
hostile it must not be able to turn Fortress's block-list into a denial-of-service against the whole internet or
the operator's own networks. The _unsafe filter must drop catastrophic and self-harming entries from BOTH plain
and STIX feeds, while keeping ordinary bad-actor ranges."""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import feeds   # noqa: E402

DANGEROUS = [
    "0.0.0.0/0", "::/0",            # the whole internet
    "0.0.0.0/4", "128.0.0.0/1",     # prefix shorter than /8 -> too broad
    "10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12",   # RFC1918
    "127.0.0.1", "127.0.0.0/8",     # loopback
    "169.254.0.0/16",               # link-local
    "::1", "fe80::/10",             # v6 loopback / link-local
    "224.0.0.0/4",                  # multicast
]


def _kept(text):
    return {str(n) for n in feeds.parse(text)}


def test_plain_feed_cannot_block_catastrophic_or_own_ranges():
    kept = _kept("\n".join(DANGEROUS))
    assert kept == set(), "a hostile plain feed blocked dangerous ranges: %s" % kept


def test_stix_feed_cannot_block_catastrophic_or_own_ranges():
    bundle = {"objects": [{"type": "indicator", "pattern": "[ipv4-addr:value = '%s']" % d} for d in DANGEROUS
                          if ":" not in d]}
    bundle["objects"] += [{"type": "ipv6-addr", "value": d} for d in DANGEROUS if ":" in d]
    assert _kept(json.dumps(bundle)) == set()


def test_legitimate_bad_ranges_are_still_kept():
    # the point of the filter is to drop only catastrophic/own ranges, not real threat intel
    txt = "45.33.32.0/24\n185.220.101.1\n203.0.113.0/24\n"     # 203.0.113/24 is reserved(doc) -> dropped
    assert _kept(txt) == {"45.33.32.0/24", "185.220.101.1/32"}


def test_a_feed_that_is_one_huge_range_blocks_nothing():
    # the classic "block everyone" payload must be fully neutralised, not merely clamped
    assert feeds.parse("0.0.0.0/1\n") == []
    assert feeds.parse(json.dumps({"objects": [
        {"type": "indicator", "pattern": "[ipv4-addr:value = '0.0.0.0/0']"}]})) == []
