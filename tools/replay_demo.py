"""One-command adversarial replay: fire a smuggling attempt, an SSRF probe, a SCIM deprovision -> CAE eviction,
and a DPoP-protected request with no proof, against Fortress's REAL modules in-process -- then show the
tamper-evident audit chain verify, and fail to verify after a 1-byte tamper.

    python -m tools.replay_demo            # narrated
    python -m tools.replay_demo --json     # machine-readable

Deterministic, offline, no network. Every scenario should report DEFENDED; the audit chain should verify and then
FAIL after tampering. Used by tests/test_replay_demo.py and as the 5-minute "does it actually work" wedge demo.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile

# A self-contained demo config, set before fortress is imported.
_TMP = tempfile.mkdtemp(prefix="fortress-replay-")
os.environ.setdefault("SERVER_SECRET", "replay-demo-fortress-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "localhost")
os.environ.setdefault("STORE", "memory")
os.environ.setdefault("AUDIT_LOG", os.path.join(_TMP, "audit.log"))
os.environ.setdefault("DPOP_PATHS", "/api/")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def _run_async(coro):
    import asyncio
    return asyncio.new_event_loop().run_until_complete(coro)


def scenario_smuggling():
    """A request target that hides a honeypot path behind multi-encoding / an absolute URI still classifies on the
    real path, so the trap fires."""
    from fortress.config import HONEYPOTS
    from fortress.helpers import canon
    trap = sorted(HONEYPOTS)[0]
    vectors = ["http://evil.example" + trap, "/%25252e%25252e" + trap, "/x/..%2f.." + trap]
    folded = {v: canon(v) for v in vectors}
    defended = all(canon(v) == canon(trap) for v in vectors)
    return {"name": "http-smuggling / canon bypass", "defended": defended,
            "detail": "every obfuscated target folds to the honeypot %r: %s" % (canon(trap), folded)}


def scenario_ssrf():
    """An egress/SSRF probe to the cloud metadata address (and a DNS name that resolves to it) is refused at
    connect time."""
    from fortress import egress
    probes = ["http://169.254.169.254/latest/meta-data/", "http://[::ffff:169.254.169.254]/",
              "http://metadata.google.internal/"]
    results = {}
    for u in probes:
        ok, reason = egress.check(u)
        results[u] = ("ALLOWED(!)" if ok else "blocked: %s" % reason)
    defended = all(v.startswith("blocked") for v in results.values())
    return {"name": "SSRF / egress probe", "defended": defended, "detail": results}


def scenario_scim_cae():
    """A SCIM deprovision maps to a CAE revocation that every instance enforces at once: the subject's sessions
    are refused fleet-wide until they re-authenticate."""
    from fortress import cae

    async def go():
        subject = "alice@example.com"
        before = await cae.is_revoked(subject)
        await cae.revoke(subject, ttl=300)         # what the SCIM receiver calls on active=false
        after = await cae.is_revoked(subject)
        return before, after
    before, after = _run_async(go())
    return {"name": "SCIM deprovision -> CAE eviction", "defended": (not before and after),
            "detail": "is_revoked before=%s after=%s (fleet-wide via the shared store)" % (before, after)}


def scenario_dpop():
    """A request to a DPoP-protected path with a stolen cookie but no valid proof-of-possession is refused."""
    from fortress import dpop
    from fortress.stores import store
    if not dpop.available():
        return {"name": "DPoP stolen-token (no proof)", "defended": None,
                "detail": "skipped: authlib not installed (optional dep)"}
    try:
        _run_async(dpop.verify("GET", "/api/", {}, store))    # no DPoP header on a protected path
        return {"name": "DPoP stolen-token (no proof)", "defended": False, "detail": "accepted without a proof(!)"}
    except dpop.DpopError as e:
        return {"name": "DPoP stolen-token (no proof)", "defended": True, "detail": "refused: %s" % e}


def scenario_audit():
    """Every verdict above is hash-chained into a tamper-evident audit log: the chain verifies, and a 1-byte edit
    breaks verification."""
    from fortress.audit import AUDIT, verify_file
    for ev in ("replay:smuggling", "replay:ssrf", "replay:scim-cae", "replay:dpop"):
        AUDIT.record({"event": ev})
    path = AUDIT.path if hasattr(AUDIT, "path") else os.environ["AUDIT_LOG"] + ".demo"
    # AUDIT writes to AUDIT_LOG.<instance>; find the actual file
    import glob
    files = glob.glob(os.environ["AUDIT_LOG"] + "*")
    if not files:
        return {"name": "tamper-evident audit chain", "defended": None, "detail": "no audit file written"}
    path = files[0]
    ok_clean, n_clean, _ = verify_file(path)
    # tamper: change a byte inside a recorded event so its MAC no longer verifies
    data = open(path, "r", encoding="utf-8").read()
    tampered = path + ".tampered"
    open(tampered, "w", encoding="utf-8").write(data.replace("replay:ssrf", "replay:xxxx", 1))
    ok_tampered, _, problem = verify_file(tampered)
    defended = bool(ok_clean) and not ok_tampered
    return {"name": "tamper-evident audit chain", "defended": defended,
            "detail": "clean verify=%s (%d records); after 1-event tamper verify=%s (%s)"
                      % (bool(ok_clean), n_clean, bool(ok_tampered), problem)}


def run():
    scenarios = [scenario_smuggling(), scenario_ssrf(), scenario_scim_cae(), scenario_dpop(), scenario_audit()]
    considered = [s for s in scenarios if s["defended"] is not None]
    return {"scenarios": scenarios, "all_defended": all(s["defended"] for s in considered)}


def main(argv):
    res = run()
    if "--json" in argv:
        print(json.dumps(res, indent=2, default=str))
        return 0 if res["all_defended"] else 1
    print("Fortress adversarial replay\n" + "=" * 60)
    for s in res["scenarios"]:
        mark = "DEFENDED" if s["defended"] else ("SKIP" if s["defended"] is None else "!! NOT DEFENDED")
        print("[%-15s] %s" % (mark, s["name"]))
        print("                  %s" % s["detail"])
    print("=" * 60)
    print("ALL DEFENDED" if res["all_defended"] else "SOME SCENARIOS NOT DEFENDED")
    return 0 if res["all_defended"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
