"""tools/shadow_replay.py: replay a capture through SHADOW_MODE and report would-have verdicts, redacted, without
blocking anything or touching a real backend. Driven as a subprocess because the tool sets config env and imports
fortress_app at a specific configuration (SHADOW_MODE + a throwaway stub upstream)."""
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CAPTURE = """\
{"method":"GET","path":"/.fortress/healthz","ip":"203.0.113.7"}
{"method":"GET","path":"/public/x","ip":"203.0.113.7"}
{"method":"GET","path":"/account?token=SUPERSECRET","ip":"203.0.113.7"}
{"method":"GET","path":"/%c0%ae%c0%ae/admin","ip":"203.0.113.7"}
"""


def _run(capture, **env):
    fd, path = tempfile.mkstemp(suffix=".jsonl")
    os.write(fd, capture.encode())
    os.close(fd)
    try:
        # Minimal, isolated env: the tool configures everything it needs itself. Inheriting the pytest session's
        # environment could carry config that changes the default auth posture we are asserting on.
        e = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", "/tmp"),
             "SERVER_SECRET": "x0123456789abcdef0123456789abcdef", "GATEWAY_OPEN_PATHS": "/public", **env}
        p = subprocess.run([sys.executable, "tools/shadow_replay.py", path], cwd=ROOT, env=e,
                           capture_output=True, text=True, timeout=120)
        return p.stdout
    finally:
        os.unlink(path)


def test_shadow_replay_classifies_and_redacts():
    out = _run(CAPTURE)
    lines = [ln for ln in out.splitlines() if ln.strip() and not ln.startswith("#")]
    # an open path and the gate's own healthz would be allowed
    assert any("ALLOW" in ln and "/.fortress/healthz" in ln for ln in lines)
    assert any("ALLOW" in ln and "/public/x" in ln for ln in lines)
    # an anonymous request to a protected path would be stopped (audit-only here), not allowed
    assert any("WOULD" in ln and "/account" in ln for ln in lines)
    # a smuggling/overlong target is a protocol-integrity refusal: enforced even in shadow
    assert any("enforced" in ln and "admin" in ln for ln in lines)
    # the summary line is present and counts every request
    assert "# summary over 4 requests" in out


def test_shadow_replay_redacts_secrets_in_output():
    """The whole point is it is safe to hand an operator: a token in a replayed path must never appear in the
    report (the tool uses the same redaction as the live logs)."""
    out = _run(CAPTURE)
    assert "SUPERSECRET" not in out
    assert "token=***" in out or "/account" in out      # the value is masked, the label/path kept for triage


def test_shadow_replay_nothing_is_enforced_for_access_decisions():
    """SHADOW_MODE must turn access decisions into would-blocks, so the report shows WOULD lines, not real blocks
    (a would-block request still returns through the stub, i.e. the gate stayed open)."""
    out = _run(CAPTURE)
    assert "WOULD" in out                                 # at least one access decision was modelled, not enforced
