"""External transparency anchoring of the audit chain. Fortress periodically appends the signed chain HEAD to an
append-only witness; verify_anchors cross-checks the log against those witnessed heads and detects a log that was
REWRITTEN or TRUNCATED after being witnessed -- even when the rewritten chain re-verifies internally (an attacker
with the key)."""
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import audit as A   # noqa: E402


def _audit(monkeypatch, every=3):
    d = tempfile.mkdtemp()
    anchor = os.path.join(d, "anchors.jsonl")
    monkeypatch.setattr(A, "AUDIT_ANCHOR_FILE", anchor)
    monkeypatch.setattr(A, "AUDIT_ANCHOR_EVERY", every)
    au = A.Audit(os.path.join(d, "audit.log"))          # path gets .<instance> appended
    return au, anchor


def test_anchors_emitted_every_n_and_match(monkeypatch):
    au, anchor = _audit(monkeypatch, every=3)
    for i in range(9):
        au.record({"type": "ban", "n": i})
    # 9 records, one anchor every 3 -> anchors at seq 3,6,9
    lines = [json.loads(x) for x in open(anchor) if x.strip()]
    assert [a["seq"] for a in lines] == [3, 6, 9]
    assert all(A.anchor_verify(a["sig"], a["instance"], a["seq"], a["head"]) for a in lines)
    ok, msg = A.verify_anchors(au.path, anchor)
    assert ok, msg


def test_rewritten_log_is_detected(monkeypatch):
    # chain A is witnessed; then a DIFFERENT valid chain B (same key, different events) replaces the log file.
    au, anchor = _audit(monkeypatch, every=2)
    for i in range(4):
        au.record({"type": "ban", "n": i})             # witnessed heads at seq 2, 4
    # forge a fresh, internally-valid chain with different content at the same path
    os.remove(au.path)
    forged = A.Audit(au.path.rsplit(".", 1)[0])         # new instance... but anchors carry the old instance
    # make the forged log claim the SAME instance as the witnessed one, else anchors are skipped
    forged.instance = au.instance
    forged.path = au.path
    monkeypatch.setattr(A, "AUDIT_ANCHOR_FILE", "")     # don't write new anchors while forging
    for i in range(4):
        forged.record({"type": "ban", "n": 100 + i})    # different events -> different heads
    ok, msg = A.verify_anchors(au.path, anchor)
    assert not ok and "REWRITTEN" in msg, msg


def test_truncated_log_is_detected(monkeypatch):
    au, anchor = _audit(monkeypatch, every=2)
    for i in range(4):
        au.record({"type": "ban", "n": i})             # anchors at seq 2 and 4
    # truncate the log to 2 records (drop the last two) -- still a valid prefix chain, but below anchor seq 4
    recs = [x for x in open(au.path) if x.strip()]
    with open(au.path, "w") as f:
        f.writelines(recs[:2])
    ok, msg = A.verify_anchors(au.path, anchor)
    assert not ok and "TRUNCATED" in msg, msg


def test_intact_prefix_without_later_anchor_is_ok(monkeypatch):
    # a log with fewer records than a FULL anchor interval (no anchor yet) verifies fine
    au, anchor = _audit(monkeypatch, every=100)
    for i in range(5):
        au.record({"type": "ban", "n": i})
    assert not os.path.exists(anchor) or not open(anchor).read().strip()   # no anchor emitted yet
    ok, msg = A.verify_anchors(au.path, anchor if os.path.exists(anchor) else os.devnull)
    assert ok, msg
