"""Tamper-evident audit log: records are hash-chained, an intact file verifies, and any edit, removal,
reorder or forged append is detected."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_security import F  # noqa: E402,F401  (sets a valid env / SERVER_SECRET)

from fortress import audit as A  # noqa: E402


def _write(path, n=5):
    a = A.Audit(str(path))
    for i in range(n):
        a.record({"type": "strike", "i": i, "reason": "test"})
    return a.path          # the instance-suffixed real path


def test_chain_verifies(tmp_path):
    p = _write(tmp_path / "audit.log", 5)
    ok, count, problem = A.verify_file(p)
    assert ok and count == 5 and problem is None


def test_detects_edited_record(tmp_path):
    p = _write(tmp_path / "audit.log", 5)
    lines = open(p).read().splitlines()
    rec = json.loads(lines[2])
    rec["event"]["reason"] = "tampered"           # change the payload, leave the mac
    lines[2] = json.dumps(rec)
    open(p, "w").write("\n".join(lines) + "\n")
    ok, count, problem = A.verify_file(p)
    assert not ok and count == 2 and "mac does not verify" in problem


def test_detects_removed_line(tmp_path):
    p = _write(tmp_path / "audit.log", 5)
    lines = open(p).read().splitlines()
    del lines[2]                                   # drop a record
    open(p, "w").write("\n".join(lines) + "\n")
    ok, count, problem = A.verify_file(p)
    assert not ok and "prev-hash" in problem or "seq" in problem


def test_detects_reorder(tmp_path):
    p = _write(tmp_path / "audit.log", 5)
    lines = open(p).read().splitlines()
    lines[1], lines[2] = lines[2], lines[1]
    open(p, "w").write("\n".join(lines) + "\n")
    ok, _, problem = A.verify_file(p)
    assert not ok


def test_forged_append_without_key_fails(tmp_path):
    p = _write(tmp_path / "audit.log", 3)
    # an attacker with write access appends a plausible-looking record but can't compute a valid mac
    forged = {"seq": 3, "ts": 0, "instance": "x", "event": {"type": "clear"}, "prev": "0" * 64, "mac": "0" * 64}
    with open(p, "a") as fh:
        fh.write(json.dumps(forged) + "\n")
    ok, count, problem = A.verify_file(p)
    assert not ok and count == 3


def test_chain_verifies_across_key_rotation(tmp_path, monkeypatch):
    import hashlib
    import hmac
    p = _write(tmp_path / "audit.log", 4)          # written under the current primary audit key (_KEYS[0])
    assert A.verify_file(p)[0]
    # simulate a SERVER_SECRET rotation: a NEW primary key, the OLD one retired but still on the keyring.
    old = A._KEYS[0]
    new = hmac.new(b"a-new-server-secret-wwwwwwwwwwwwwwww", b"fortress-audit-chain-v1", hashlib.sha256).digest()
    monkeypatch.setattr(A, "_KEYS", [new, old])
    ok, count, _ = A.verify_file(p)
    assert ok and count == 4                        # old entries still verify (old key retained)
    # drop the old key entirely -> its segment can no longer be verified
    monkeypatch.setattr(A, "_KEYS", [new])
    assert not A.verify_file(p)[0]


def test_disabled_when_no_path():
    a = A.Audit("")
    assert not a.enabled
    a.record({"type": "x"})        # no-op, must not raise


def test_record_survives_bad_path(tmp_path):
    a = A.Audit(str(tmp_path / "nosuchdir" / "x" / "audit.log"))
    a.record({"type": "x"})        # directory does not exist -> disabled, no exception
    assert a.broken
