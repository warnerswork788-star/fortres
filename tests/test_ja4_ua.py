"""JA4(TLS) <-> User-Agent consistency (fortress/fingerprint.py + gate): a browser User-Agent whose TLS
fingerprint isn't a browser's gets the harder (appeal) challenge. Friction, never a hard block."""
import os
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import fingerprint as F   # noqa: E402

CHROME_UA = "mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 chrome/120 safari/537.36"
BROWSER_JA4 = "t13d1516h2_8daaf6152771_b186095e22b6"      # TLS1.3 + ALPN h2 -> browser-like
HEADLESS_JA4 = "t13d1012h1_a1b2c3d4e5f6_0a1b2c3d4e5f"     # ALPN h1 -> not a mainstream browser
PYTHON_JA4 = "t12d0310h1_deadbeefcafe_0011223344 ".strip()


def test_ja4_browser_tls_classification():
    assert F._ja4_browser_tls(BROWSER_JA4) is True
    assert F._ja4_browser_tls(HEADLESS_JA4) is False       # ALPN not h2
    assert F._ja4_browser_tls("t10d0304h2_x_y") is False   # TLS 1.0
    assert F._ja4_browser_tls("garbage") is None           # unparseable -> no claim
    assert F._ja4_browser_tls("") is None


def test_mismatch_only_for_claimed_browser_with_nonbrowser_tls():
    chrome = {"user-agent": CHROME_UA, "accept": "text/html", "accept-language": "en"}
    curl = {"user-agent": "curl/8.0"}
    assert F.ja4_ua_mismatch(chrome, HEADLESS_JA4) is True       # browser UA + non-browser TLS -> mismatch
    assert F.ja4_ua_mismatch(chrome, BROWSER_JA4) is False       # consistent
    assert F.ja4_ua_mismatch(chrome, "garbage") is False         # unparseable JA4 -> never a mismatch
    assert F.ja4_ua_mismatch(chrome, "") is False                # absent JA4 -> never a mismatch
    assert F.ja4_ua_mismatch(curl, HEADLESS_JA4) is False        # non-browser UA isn't claimed-browser; no friction


# ---- end to end: a mismatched JA4 forces the harder appeal challenge ---------------------------------------
def _port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def _wait(p, t=12):
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", p), 0.3).close(); return True
        except OSError:
            time.sleep(0.15)
    return False


def _gateway(pg, env_extra):
    env = dict(os.environ, SERVER_SECRET=os.environ["SERVER_SECRET"], COOKIE_SECURE="false", ALLOWED_HOSTS="127.0.0.1",
               UPSTREAM_URL="http://127.0.0.1:9", GATEWAY_SECRET="g" * 32, STORE="memory", LOG_LEVEL="ERROR")
    env.update(env_extra)
    return subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1",
                             "--port", str(pg), "--no-server-header"], cwd=ROOT, env=env)


def _difficulty(pg, ja4):
    """Mint a challenge as an unauth browser-UA client with the given JA4 header; return the PoW difficulty the
    gate demands (it raises this to appeal-level on a JA4<->UA mismatch). The challenge endpoint returns JSON
    {"challenge":"ts.rnd.d.sig","difficulty":d}."""
    import json
    import urllib.request
    hdr = {"user-agent": CHROME_UA, "accept": "text/html", "accept-language": "en", "host": "127.0.0.1"}
    if ja4:
        hdr["x-ja4"] = ja4
    req = urllib.request.Request("http://127.0.0.1:%d/.fortress/challenge" % pg, headers=hdr)
    body = urllib.request.urlopen(req, timeout=10).read()   # nosec B310 - test localhost
    return json.loads(body)["difficulty"]


def test_mismatched_ja4_raises_challenge_difficulty():
    pg = _port()
    g = _gateway(pg, {"JA4_UA_CHECK": "1", "JA4_HEADER": "x-ja4", "POW_BITS": "10", "APPEAL_BITS": "6"})
    try:
        assert _wait(pg); time.sleep(0.3)
        consistent = _difficulty(pg, BROWSER_JA4)
        mismatched = _difficulty(pg, HEADLESS_JA4)
        assert consistent is not None and mismatched is not None, (consistent, mismatched)
        # a browser UA with a non-browser TLS fingerprint must face a HARDER puzzle (appeal adds APPEAL_BITS)
        assert mismatched > consistent, (consistent, mismatched)
    finally:
        g.terminate()
        try:
            g.wait(5)
        except Exception:
            g.kill()
