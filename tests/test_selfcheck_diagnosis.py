"""Self-diagnosis for the newer subsystems (v32): settings that look ON but can't do anything are reported in
selfcheck's `config_warnings` (and logged at startup), so an operator is never silently unprotected. None of
them flips liveness -- they are diagnostics, like the other subsystem signals."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("TEST_STORE", "memory")
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

import fortress_app            # noqa: E402,F401
from fortress import admin_api as A, feeds, networks   # noqa: E402


def _quiet(monkeypatch):
    """A config with none of the inert combinations."""
    for k, v in {"CAE_STEPUP_PATHS": (), "OIDC": False, "JA4_ATTEST_KEY": "", "JA4_HEADER": "",
                 "RISK_SCORING": False, "CLIENT_INTEGRITY": False, "JA4_UA_CHECK": False, "FIPS_MODE": False,
                 "RISK_HIGH": 70}.items():
        monkeypatch.setattr(A, k, v)
    monkeypatch.delenv("JA4_UA_CHECK", raising=False)
    monkeypatch.setattr(networks, "HOSTING_ASNS", frozenset())
    monkeypatch.setattr(feeds, "URLS", [])


def test_clean_config_has_no_warnings(monkeypatch):
    _quiet(monkeypatch)
    assert A.config_warnings() == []


def test_stepup_without_oidc_is_flagged(monkeypatch):
    _quiet(monkeypatch)
    monkeypatch.setattr(A, "CAE_STEPUP_PATHS", ("/admin",))
    assert any("CAE_STEPUP_PATHS" in w for w in A.config_warnings())
    monkeypatch.setattr(A, "OIDC", True)
    assert not any("CAE_STEPUP_PATHS" in w for w in A.config_warnings())


def test_ja4_settings_without_a_header_are_flagged(monkeypatch):
    _quiet(monkeypatch)
    monkeypatch.setattr(A, "JA4_ATTEST_KEY", "k" * 32)
    monkeypatch.setenv("JA4_UA_CHECK", "true")
    w = A.config_warnings()
    assert any("JA4_ATTEST_KEY" in x for x in w) and any("JA4_UA_CHECK" in x for x in w)
    monkeypatch.setattr(A, "JA4_HEADER", "x-ja4")
    assert not any("JA4" in x for x in A.config_warnings())


def test_risk_scoring_with_no_bot_signal_is_flagged(monkeypatch):
    _quiet(monkeypatch)
    monkeypatch.setattr(A, "RISK_SCORING", True)
    assert any("RISK_SCORING" in w for w in A.config_warnings())     # max reachable score 35 < RISK_HIGH 70
    monkeypatch.setattr(A, "CLIENT_INTEGRITY", True)                  # a real bot signal -> can reach high
    assert not any("RISK_SCORING" in w for w in A.config_warnings())
    monkeypatch.setattr(A, "CLIENT_INTEGRITY", False)
    monkeypatch.setattr(A, "RISK_HIGH", 30)                           # threshold the no-signal score can reach
    assert not any("RISK_SCORING" in w for w in A.config_warnings())


def test_fips_mode_on_a_non_fips_provider_is_flagged(monkeypatch):
    _quiet(monkeypatch)
    monkeypatch.setattr(A, "FIPS_MODE", True)
    monkeypatch.setattr(A, "_fips_enforcing", lambda: False)
    assert any("FIPS_MODE" in w for w in A.config_warnings())
    monkeypatch.setattr(A, "_fips_enforcing", lambda: True)
    assert not any("FIPS_MODE" in w for w in A.config_warnings())


def test_fips_probe_reports_this_runtime_honestly():
    import hashlib
    try:
        hashlib.md5(b"")  # nosec B324 - test probe
        expected = False
    except ValueError:
        expected = True
    assert A._fips_enforcing() is expected
