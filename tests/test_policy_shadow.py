"""Per-rule shadow (audit-only) policy + the shadow_report tool. A rule marked "shadow": true logs a would-block
and ALLOWS, while non-shadow rules still enforce -- so a new restrictive rule can be measured live. The report
tool summarises the recorded would-block decisions."""
import io
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("TEST_STORE", "memory")
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

import fortress_app          # noqa: E402,F401  init
from fortress import policy as P   # noqa: E402
from tools import shadow_report    # noqa: E402

ADMIN = {"sub": "u1", "email": "a@acme.com", "groups": ["admins"], "roles": []}
OUTSIDER = {"sub": "u2", "email": "x@evil.com", "groups": ["staff"], "roles": []}


@pytest.fixture(autouse=True)
def _rules(monkeypatch):
    monkeypatch.setattr(P, "POLICY", True)
    monkeypatch.setattr(P, "POLICY_DEFAULT", "allow")
    monkeypatch.setattr(P, "RULES", [
        {"path": "/enforced", "require": {"groups": ["admins"]}},                   # hard rule
        {"path": "/canary", "require": {"groups": ["admins"]}, "shadow": True},      # audit-only rule
    ])


def test_shadow_rule_allows_but_flags():
    # outsider would be denied by both rules; the enforced one denies, the shadow one allows with a flag
    assert P.decide("/enforced/x", "GET", OUTSIDER) == (False, "rule:/enforced")
    allow, why = P.decide("/canary/x", "GET", OUTSIDER)
    assert allow is True and why == "shadow:rule:/canary"


def test_shadow_rule_still_allows_authorized_normally():
    assert P.decide("/canary/x", "GET", ADMIN) == (True, "rule:/canary")
    assert P.decide("/enforced/x", "GET", ADMIN) == (True, "rule:/enforced")


def test_anonymous_on_shadow_rule_is_allowed_with_flag():
    allow, why = P.decide("/canary", "GET", None)
    assert allow is True and why.startswith("shadow:")


# ---- the report tool over recorded would-block events ----------------------------------------------------
def test_shadow_report_summarises_would_block(capsys):
    lines = [
        json.dumps({"time": 1, "msg": "...", "event": {"type": "shadow", "method": "GET",
                    "path": "/canary/a", "rule": "/canary", "would": "403"}}),
        json.dumps({"time": 2, "msg": "...", "event": {"type": "shadow", "method": "POST",
                    "path": "/canary/b", "rule": "/canary", "would": "403"}}),
        json.dumps({"time": 3, "msg": "...", "event": {"type": "shadow", "method": "GET",
                    "path": "/x", "would": "challenge"}}),              # global shadow (no rule)
        json.dumps({"time": 4, "event": {"type": "ban", "ip": "1.2.3.4"}}),  # unrelated event -> ignored
        "not json at all",                                                   # junk -> skipped
    ]
    evs = list(shadow_report._events([io.StringIO("\n".join(lines))]))
    assert len(evs) == 3 and all(e["type"] == "shadow" for e in evs)

    # drive main() via a temp file + --total for percentage
    import tempfile
    p = os.path.join(tempfile.mkdtemp(), "log.jsonl")
    open(p, "w").write("\n".join(lines))
    shadow_report.main([p, "--total", "100"])
    out = capsys.readouterr().out
    assert "Total would-block decisions: 3" in out
    assert "/canary" in out and "2" in out and "3.00% of 100" in out
    assert "(global shadow)" in out
