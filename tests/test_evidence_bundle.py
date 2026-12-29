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
