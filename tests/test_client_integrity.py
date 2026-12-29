"""Browser client-integrity signals: the pure scorer (no browser), the store-flag round-trip, and -- when Node +
Playwright are present -- the SHIPPED collector run in REAL headless Chromium, proving it emits an
automation-scoring blob. The browser leg skips cleanly where Node/Playwright aren't available (e.g. CI)."""
import asyncio
import json
import os
import shutil
import subprocess  # noqa: S404 - fixed-arg node helper, test-only
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import client_integrity as ci   # noqa: E402

# a realistic headless blob (webdriver + software WebGL) and a realistic human-Chrome blob
BOT_BLOB = {"wd": True, "pl": 0, "lang": 0, "hc": 2, "ua": "Mozilla/5.0 Chrome/120",
            "plat": "Linux x86_64", "ow": 800, "oh": 600, "sw": 800, "sh": 600, "ch": True,
            "gl": "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device), SwiftShader driver)", "perm": "default"}
HUMAN_BLOB = {"wd": False, "pl": 3, "lang": 2, "hc": 8, "ua": "Mozilla/5.0 Chrome/120",
              "plat": "Win32", "ow": 1280, "oh": 1040, "sw": 1920, "sh": 1080, "ch": True,
              "gl": "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11)", "perm": "default"}


def test_score_flags_automation():
    pts, reasons = ci.score(BOT_BLOB)
    assert pts >= ci.CLIENT_INTEGRITY_BOT_SCORE
    assert ci.verdict(pts) == "bot"
    assert any("webdriver" in r for r in reasons)
    assert any("WebGL" in r for r in reasons)


def test_score_passes_human_browser():
    pts, _ = ci.score(HUMAN_BLOB)
    assert ci.verdict(pts) == "ok"


def test_score_is_robust_to_junk():
    # missing/garbage fields must never raise -- a hostile blob can't crash the scorer
    for blob in ({}, {"pl": "x", "ow": None, "wd": "yes"}, {"ua": 123, "gl": None}):
        pts, _ = ci.score(blob)
        assert isinstance(pts, int)


def test_record_flags_and_is_flagged_roundtrip():
    async def go():
        ip = "203.0.113.77"
        assert await ci.is_flagged(ip) is False
        res = await ci.record(BOT_BLOB, ip)
        assert res["verdict"] == "bot"
        assert await ci.is_flagged(ip) is True
        # a human blob does not flag a fresh client
        ip2 = "203.0.113.78"
        assert (await ci.record(HUMAN_BLOB, ip2))["verdict"] == "ok"
        assert await ci.is_flagged(ip2) is False
    asyncio.new_event_loop().run_until_complete(go())


@pytest.mark.skipif(not shutil.which("node"), reason="node not available")
def test_shipped_collector_in_real_headless_chromium(tmp_path):
    # require the playwright node module
    probe = subprocess.run(["node", "-e", "require('playwright')"], capture_output=True)  # noqa: S603,S607
    if probe.returncode != 0:
        pytest.skip("node playwright not available")
    js = tmp_path / "collector.js"
    js.write_text(ci.CHALLENGE_JS)
    helper = os.path.join(ROOT, "tests", "ci_collect.js")
    out = subprocess.run(["node", helper, str(js)], capture_output=True, text=True, timeout=120)  # noqa: S603,S607
    assert out.returncode == 0, out.stderr
    blob = json.loads(out.stdout)
    # the REAL browser produced these; our scorer must classify real headless automation as a bot
    pts, reasons = ci.score(blob)
    assert ci.verdict(pts) == "bot", (blob, pts, reasons)
    assert blob.get("wd") is True        # navigator.webdriver is set under automation
