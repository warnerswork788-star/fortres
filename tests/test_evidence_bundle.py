"""Compliance evidence bundle: build records git + doc/lockfile hashes + attestation refs and signs them; verify
recomputes everything, so a drifted doc or a forged bundle is caught."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tools import evidence_bundle as ev   # noqa: E402


def test_build_is_well_formed_and_hashes_present_docs():
    b = ev.build(root=ROOT)
    assert b["schema"] == "fortress-evidence/1"
    paths = {f["path"]: f for f in b["evidence_files"]}
    assert paths["docs/CONTROLS_MAP.md"]["present"] is True
    assert len(paths["docs/CONTROLS_MAP.md"]["sha256"]) == 64


def test_signed_bundle_verifies(monkeypatch):
    monkeypatch.setenv("EVIDENCE_SIGNING_KEY", "test-evidence-key-0123456789abcdef")
    b = ev.build(root=ROOT)
    assert b["signature"]["alg"] == "HMAC-SHA256"
    ok, problems = ev.verify(b, root=ROOT)
    assert ok, problems


def test_tamper_is_detected(monkeypatch):
    monkeypatch.setenv("EVIDENCE_SIGNING_KEY", "test-evidence-key-0123456789abcdef")
    b = ev.build(root=ROOT)
    b["evidence_files"][0]["sha256"] = "0" * 64        # pretend a doc changed after signing
    ok, problems = ev.verify(b, root=ROOT)
    assert not ok and any("hash mismatch" in p for p in problems)
    assert any("signature does not verify" in p for p in problems)


def test_unsigned_without_key(monkeypatch):
    monkeypatch.delenv("EVIDENCE_SIGNING_KEY", raising=False)
    monkeypatch.delenv("SERVER_SECRET", raising=False)
    b = ev.build(root=ROOT)
    assert b["signature"]["alg"] == "none"
    ok, problems = ev.verify(b, root=ROOT)
    assert not ok and any("UNSIGNED" in p for p in problems)


# ---- v32: a drift check that can actually fail ------------------------------------------------------------
def _tree(tmp_path):
    """A throwaway copy of every baselined doc, so the drift tests never touch the real repo."""
    import shutil
    for rel in ev._BASELINE_FILES:
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(os.path.join(ROOT, rel), dst)
    return str(tmp_path)


def test_committed_baseline_matches_the_tree():
    ok, problems = ev.check(root=ROOT)
    assert ok, problems                                  # CI runs exactly this: docs match their reviewed hashes


def test_editing_a_control_doc_fails_the_drift_check(tmp_path):
    root = _tree(tmp_path)
    ev.write_baseline(root)
    assert ev.check(root)[0] is True
    with open(os.path.join(root, "docs/CONTROLS_MAP.md"), "a", encoding="utf-8") as fh:
        fh.write("\nan unreviewed edit\n")
    ok, problems = ev.check(root)
    assert not ok and any("CONTROLS_MAP.md changed" in p for p in problems)
    ev.write_baseline(root)                             # the deliberate re-baseline accepts it
    assert ev.check(root)[0] is True


def test_missing_baseline_is_a_failure_not_a_pass(tmp_path):
    root = _tree(tmp_path)
    ok, problems = ev.check(root)
    assert not ok and "cannot read the evidence baseline" in problems[0]


def test_lockfile_is_not_in_the_drift_baseline():
    assert "requirements.lock" not in ev._BASELINE_FILES      # dependency bumps don't trip the doc-drift gate
    assert "requirements.lock" in ev._EVIDENCE_FILES          # ...but the release bundle still pins it
