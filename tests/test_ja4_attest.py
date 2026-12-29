"""Signed/attested JA4 header: with JA4_ATTEST_KEY set, Fortress trusts the JA4 TLS fingerprint only when the
terminator signed it, so a client that can inject JA4_HEADER can't forge a browser-like JA4 to dodge the
JA4<->UA friction check. Without a key, the header is trusted as-is (legacy behaviour)."""
import hashlib
import hmac
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import fingerprint as fp   # noqa: E402

_KEY = "ja4-attest-key-0123456789abcdef"
_BROWSER_JA4 = "t13d1516h2_8daaf6152771_02713d6af862"       # a browser-like TLS JA4 (TLS1.3, ALPN h2)
_HEADER = "x-ja4"


def _sign(ja4, key=_KEY):
    return ja4 + "|" + hmac.new(key.encode(), ja4.encode(), hashlib.sha256).hexdigest()


def test_no_key_trusts_header_as_is(monkeypatch):
    monkeypatch.setattr(fp, "JA4_HEADER", _HEADER)
    monkeypatch.setattr(fp, "JA4_ATTEST_KEY", "")
    assert fp.attested_ja4({_HEADER: _BROWSER_JA4}) == _BROWSER_JA4


def test_valid_signature_is_trusted(monkeypatch):
    monkeypatch.setattr(fp, "JA4_HEADER", _HEADER)
    monkeypatch.setattr(fp, "JA4_ATTEST_KEY", _KEY)
    assert fp.attested_ja4({_HEADER: _sign(_BROWSER_JA4)}) == _BROWSER_JA4


def test_missing_or_forged_signature_is_ignored(monkeypatch):
    monkeypatch.setattr(fp, "JA4_HEADER", _HEADER)
    monkeypatch.setattr(fp, "JA4_ATTEST_KEY", _KEY)
    assert fp.attested_ja4({_HEADER: _BROWSER_JA4}) == ""                 # unsigned
    assert fp.attested_ja4({_HEADER: _BROWSER_JA4 + "|deadbeef"}) == ""   # wrong sig
    assert fp.attested_ja4({_HEADER: _sign(_BROWSER_JA4, "wrong-key")}) == ""


def test_forged_browser_ja4_cannot_dodge_friction(monkeypatch):
    # a headless client claims a browser UA and injects a browser-like JA4 but can't sign it -> still a mismatch
    monkeypatch.setattr(fp, "JA4_HEADER", _HEADER)
    monkeypatch.setattr(fp, "JA4_ATTEST_KEY", _KEY)
    h = {"user-agent": "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120 Safari/537.36",
         _HEADER: _BROWSER_JA4}            # browser-ish JA4 but UNSIGNED -> ignored
    # attested_ja4 returns "" -> _ja4_browser_tls("") is None -> ja4_ua_mismatch is False (no false claim),
    # but crucially the forged JA4 did NOT establish "this is a browser", so it buys the client nothing.
    assert fp.attested_ja4(h) == ""
    # a genuine signed non-browser JA4 (python/curl TLS) is still caught as a mismatch:
    curl_ja4 = "t13d3112h1_e8f1e7e78f70_6bebaf5329ac"       # TLS1.3 but ALPN not h2 -> not a browser
    h2 = {"user-agent": h["user-agent"], _HEADER: _sign(curl_ja4)}
    assert fp.ja4_ua_mismatch(h2, fp.attested_ja4(h2)) is True
