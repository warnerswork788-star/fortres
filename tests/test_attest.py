"""Runtime compliance attestation (fortress/attest.py): a signed snapshot of enforced controls + audit-chain
integrity. The signature covers everything, so any tamper (a flipped control, a forged event summary) fails
verify; and the audit section reports whether each tamper-evident chain actually verifies."""
import json
import os
import sys

os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
os.environ.setdefault("TEST_STORE", "memory")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fortress import attest as A   # noqa: E402
from fortress import audit         # noqa: E402


def test_build_is_signed_and_verifies():
    att = A.build()
    assert att["schema"] == A.SCHEMA
    assert isinstance(att["controls"], dict) and all(isinstance(v, bool) for v in att["controls"].values())
    assert att["signature"]["signed"] is True
    assert A.verify(att) == (True, "")


def test_tampering_a_control_breaks_the_signature():
    att = A.build()
    key = next(iter(att["controls"]))
    att["controls"][key] = not att["controls"][key]
    ok, _ = A.verify(att)
    assert ok is False


def test_tampering_the_event_summary_breaks_the_signature():
    att = A.build()
    att["audit"]["events_total"] = att["audit"]["events_total"] + 999
    assert A.verify(att)[0] is False


def test_controls_reflect_config(monkeypatch):
    monkeypatch.setattr(A, "POLICY", True)
    monkeypatch.setattr(A, "OIDC", False)
    c = A.controls()
    assert c["authz_policy_ztna"] is True and c["sso_oidc"] is False
    assert c["egress_metadata_block"] is True            # always-on control


def test_unsigned_when_no_key(monkeypatch):
    monkeypatch.delenv("EVIDENCE_SIGNING_KEY", raising=False)
    monkeypatch.setattr(A, "SECRET", "")
    att = A.build()
    assert att["signature"] == {"signed": False}
    assert A.verify(att) == (False, "unsigned")


def _write_chain(path, events, corrupt=False):
    prev = "0" * 64
    lines = []
    for seq, ev in enumerate(events):          # verify_file expects seq to start at 0
        ts, inst = 1700000000 + seq, "testinst"
        m = audit.mac(prev, seq, ts, inst, ev)
        lines.append(json.dumps({"seq": seq, "ts": ts, "instance": inst, "event": ev, "prev": prev, "mac": m}))
        prev = m
    if corrupt:                                          # flip one hex char of the last record's mac
        rec = json.loads(lines[-1])
        rec["mac"] = ("0" if rec["mac"][0] != "0" else "1") + rec["mac"][1:]
        lines[-1] = json.dumps(rec)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def test_audit_status_intact_chain(tmp_path):
    p = str(tmp_path / "audit.log.inst")
    _write_chain(p, [{"type": "login"}, {"type": "shadow"}, {"type": "login"}])
    st = A.audit_status([p])
    assert st["chain_intact"] is True and st["events_total"] == 3
    assert st["events_by_type"] == {"login": 2, "shadow": 1}
    assert st["period"]["first_ts"] and st["period"]["last_ts"]


def test_audit_status_detects_a_broken_chain(tmp_path):
    p = str(tmp_path / "audit.log.inst")
    _write_chain(p, [{"type": "login"}, {"type": "login"}], corrupt=True)
    assert A.audit_status([p])["chain_intact"] is False


def test_no_audit_files_reports_disabled():
    st = A.audit_status([])
    assert st["enabled"] is False and st["chain_intact"] is None and st["events_total"] == 0
