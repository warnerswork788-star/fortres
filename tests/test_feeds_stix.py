"""Threat-intel ingestion: the block-list feed parser understands STIX 2.x bundles / TAXII envelopes, extracting
IP/CIDR indicators precisely (only from indicator patterns and IP observables -- not stray IPs elsewhere), while
still parsing plain line-based feeds. Private/special ranges are dropped, malformed input is safe."""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import feeds   # noqa: E402


def _strs(nets):
    return {str(n) for n in nets}


def test_stix_bundle_indicators_and_scos():
    bundle = {
        "type": "bundle", "id": "bundle--1", "objects": [
            {"type": "identity", "id": "identity--x", "name": "ACME TI"},                 # ignored
            {"type": "indicator", "pattern_type": "stix",
             "pattern": "[ipv4-addr:value = '45.33.32.156']"},
            {"type": "indicator", "pattern_type": "stix",
             "pattern": "[ipv4-addr:value = '185.199.108.0/24']"},                          # CIDR
            {"type": "indicator", "pattern_type": "stix",
             "pattern": "[ipv6-addr:value = '2606:4700:4700::1111']"},
            {"type": "indicator", "pattern_type": "stix",
             "pattern": "[domain-name:value = 'evil.example.com']"},                       # ignored (not IP)
            {"type": "ipv4-addr", "id": "ipv4-addr--y", "value": "8.8.8.8"},            # observable (SCO)
            {"type": "indicator", "pattern_type": "stix",
             "pattern": "[ipv4-addr:value = '10.0.0.5']"},                                 # private -> dropped
        ],
    }
    got = _strs(feeds.parse(json.dumps(bundle)))
    assert got == {"45.33.32.156/32", "185.199.108.0/24", "2606:4700:4700::1111/128", "8.8.8.8/32"}, got


def test_taxii_envelope_without_bundle_type():
    # a TAXII "get objects" response is just {"objects": [...]} (no type: bundle) -- still parsed
    env = {"objects": [{"type": "indicator", "pattern": "[ipv4-addr:value = '45.33.32.157']"}]}
    assert _strs(feeds.parse(json.dumps(env))) == {"45.33.32.157/32"}


def test_stix_does_not_grab_stray_ips():
    # an IP appearing in a NON-IP field must not be ingested (precision: only indicator patterns / IP SCOs)
    env = {"objects": [
        {"type": "indicator", "pattern": "[domain-name:value = 'x.example']",
         "created_by_ref": "identity--8.8.8.8", "description": "seen near 8.8.4.4"},
    ]}
    assert feeds.parse(json.dumps(env)) == []


def test_plain_line_feed_still_works():
    txt = "45.33.32.0/24\n# a comment\n185.199.108.4 ; trailing\n2606:4700::/32\n"
    assert _strs(feeds.parse(txt)) == {"45.33.32.0/24", "185.199.108.4/32", "2606:4700::/32"}


def test_jsonl_feed_still_works():
    # spamhaus-style newline-delimited JSON objects (not a single JSON doc) -> line parser extracts the cidr
    txt = '{"cidr":"45.33.32.0/24","sblid":"x"}\n{"cidr":"185.199.108.0/24"}\n'
    assert _strs(feeds.parse(txt)) == {"45.33.32.0/24", "185.199.108.0/24"}


def test_malformed_is_safe():
    assert feeds.parse('{"objects": "not a list"}') == []       # not a STIX envelope -> line parse -> nothing
    assert feeds.parse("") == []
    assert feeds.parse("{ broken json") == []
