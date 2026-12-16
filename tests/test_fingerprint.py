"""JA4H request fingerprinting: the fingerprint format, cookie handling, the mainstream-browser consistency
signal, and the gateway forwarding X-Fortress-JA4H to the app while stripping any client-sent copy."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_security import F  # noqa: E402,F401

from fortress import fingerprint as FP  # noqa: E402


def _scope(method="GET", headers=None, http_version="1.1"):
    return {"method": method, "http_version": http_version,
            "headers": [(k.encode(), v.encode()) for k, v in (headers or [])]}


def test_ja4h_format_and_sections():
    fp = FP.ja4h(_scope("GET", [("User-Agent", "Mozilla/5.0"), ("Accept", "text/html"),
                                ("Accept-Language", "en-US,en"), ("Cookie", "b=2; a=1")]))
    a, b, c, d = fp.split("_")
    assert a.startswith("ge11")          # method GET, HTTP/1.1
    assert a[4] == "c" and a[5] == "n"   # cookie present, referer absent
    assert a[8:12] == "en-u"             # accept-language first 4
    assert len(b) == 12 and len(c) == 12 and len(d) == 12
    # cookie sections are order-independent in the name hash (sorted)
    fp2 = FP.ja4h(_scope("GET", [("User-Agent", "Mozilla/5.0"), ("Accept", "text/html"),
                                 ("Accept-Language", "en-US,en"), ("Cookie", "a=1; b=2")]))
    assert fp2.split("_")[2] == c        # ja4h_c identical regardless of cookie order


def test_ja4h_no_cookie_zeroes():
    fp = FP.ja4h(_scope("POST", [("User-Agent", "curl/8.0")]))
    a, b, c, d = fp.split("_")
    assert a.startswith("po11") and a[4] == "n"      # no cookie
    assert c == "000000000000" and d == "000000000000"


def test_referer_flag():
    fp = FP.ja4h(_scope("GET", [("Referer", "https://x/"), ("User-Agent", "Mozilla/5.0")]))
    assert fp.split("_")[0][5] == "r"


def test_browser_inconsistent_signal():
    # a real browser UA with no Accept / Accept-Language -> inconsistent (off-the-shelf tool wearing a UA)
    assert FP.browser_inconsistent({"user-agent": "mozilla/5.0 (windows) chrome/120.0"})
    # a browser UA that sends both -> consistent
    assert not FP.browser_inconsistent(
        {"user-agent": "mozilla/5.0 (windows) chrome/120.0", "accept": "text/html", "accept-language": "en"})
    # a non-browser client (curl) is never flagged -- it isn't claiming to be a browser
    assert not FP.browser_inconsistent({"user-agent": "curl/8.0"})


def test_observe_never_raises_on_garbage():
    assert FP.observe({"headers": [(b"x", b"\xff\xfe")]}) != ""   # still produces a fingerprint
    assert FP.observe({}) != ""                                    # empty scope: defaults, no crash
