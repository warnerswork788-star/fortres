"""Risk-scored continuous friction budget: the pure composition of signals + route sensitivity into a tier. The
key property is that the SAME automated-looking signal costs little on a low-risk read but escalates to the
appeal-level tier on an auth/write/export route."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import risk   # noqa: E402


def test_clean_read_is_ok():
    assert risk.assess(has_session=True, sensitivity="read")["score"] == 0   # authenticated clean read: zero
    anon = risk.assess(has_session=False, sensitivity="read")                # anon clean read: only no-session
    assert anon["tier"] == "ok" and anon["reasons"] == ["no-session"]


def test_single_soft_signal_on_read_does_not_escalate_to_high():
    # one soft signal (a bot flag) on a plain read must NOT reach appeal-level -- reads stay cheap
    a = risk.assess(bot=True, sensitivity="read")
    assert a["tier"] != "high"


def test_same_signal_escalates_on_auth_route():
    read = risk.assess(bot=True, sensitivity="read")
    auth = risk.assess(bot=True, sensitivity="auth")
    assert auth["score"] > read["score"]
    # bot(40) + no-session default is False here; add no-session to model a real unauth request
    hot = risk.assess(bot=True, has_session=False, sensitivity="auth")
    assert hot["tier"] in ("elevated", "high")


def test_feed_hit_is_high_on_sensitive_route():
    a = risk.assess(feed_bad=True, has_session=False, sensitivity="write")
    assert a["tier"] == "high"


def test_combined_signals_reach_high():
    a = risk.assess(bot=True, ja4_mismatch=True, hosting=True, has_session=False, sensitivity="auth")
    assert a["tier"] == "high"
    assert set(a["reasons"]) >= {"client-integrity:bot", "ja4-ua-mismatch", "hosting-asn"}


def test_session_lowers_risk():
    anon = risk.assess(bot=True, ja4_mismatch=True, has_session=False, sensitivity="read")
    authed = risk.assess(bot=True, ja4_mismatch=True, has_session=True, sensitivity="read")
    assert authed["score"] < anon["score"]


def test_route_sensitivity_classification():
    assert risk.route_sensitivity("/login", "POST", auth_paths=("/login",)) == "auth"
    assert risk.route_sensitivity("/api/items", "DELETE") == "write"
    assert risk.route_sensitivity("/export/all", "GET", export_paths=("/export",)) == "export"
    assert risk.route_sensitivity("/", "GET") == "read"
    assert risk.route_sensitivity("/", "HEAD") == "read"
