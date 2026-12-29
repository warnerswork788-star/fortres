"""Offline policy test/diff CLI (tools/policy_check.py): expectation checking and allow<->deny flip detection."""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from tools import policy_check as PC   # noqa: E402

ADMINS = {"path": "/admin", "require": {"groups": ["admins"]}}
OPEN = {"path": "/", "require": {}}
LOCKED = {"path": "/admin", "require": {"groups": ["sre"]}}


def _w(tmp, name, obj):
    p = os.path.join(tmp, name)
    open(p, "w").write(json.dumps(obj))
    return p


def test_test_passes_when_expectations_hold(tmp_path, capsys):
    pol = _w(tmp_path, "p.json", {"default": "allow", "rules": [OPEN, ADMINS]})
    fx = _w(tmp_path, "f.json", [
        {"path": "/admin", "identity": {"groups": ["admins"]}, "expect": "allow"},
        {"path": "/admin", "identity": {"groups": ["staff"]}, "expect": "deny"},
        {"path": "/admin", "identity": None, "expect": "deny"},
        {"path": "/", "identity": None, "expect": "allow"},
    ])
    assert PC.main(["test", pol, fx]) == 0


def test_test_fails_on_wrong_expectation(tmp_path):
    pol = _w(tmp_path, "p.json", {"rules": [OPEN, ADMINS]})
    fx = _w(tmp_path, "f.json", [{"path": "/admin", "identity": {"groups": ["staff"]}, "expect": "allow"}])
    assert PC.main(["test", pol, fx]) == 1       # staff is denied, fixture expected allow


def test_diff_detects_flip(tmp_path, capsys):
    old = _w(tmp_path, "old.json", {"rules": [OPEN, ADMINS]})
    new = _w(tmp_path, "new.json", {"rules": [OPEN, LOCKED]})     # /admin now requires 'sre', not 'admins'
    reqs = _w(tmp_path, "r.json", [
        {"path": "/admin", "identity": {"groups": ["admins"]}},  # was allow -> now deny (LOSES)
        {"path": "/admin", "identity": {"groups": ["sre"]}},     # was deny -> now allow (GAINS)
        {"path": "/", "identity": None},                         # unchanged
    ])
    rc = PC.main(["diff", old, new, reqs])
    out = capsys.readouterr().out
    assert rc == 1 and "2 decision(s) flip" in out
    assert "LOSES access" in out and "GAINS access" in out
    assert PC.main(["diff", old, new, reqs, "--accept-flips"]) == 0   # acknowledged -> exit 0


def test_no_flip_when_identical(tmp_path):
    pol = _w(tmp_path, "p.json", {"rules": [OPEN, ADMINS]})
    reqs = _w(tmp_path, "r.json", [{"path": "/admin", "identity": {"groups": ["admins"]}}])
    assert PC.main(["diff", pol, pol, reqs]) == 0


def test_default_deny_denies_unmatched(tmp_path):
    pol = _w(tmp_path, "p.json", {"default": "deny", "rules": [ADMINS]})
    fx = _w(tmp_path, "f.json", [{"path": "/nothing-matches", "identity": None, "expect": "deny"}])
    assert PC.main(["test", pol, fx]) == 0
