"""The one-command adversarial-replay demo must run offline and report every scenario DEFENDED. It is a CLI that
configures itself at startup (temp audit log, memory store, DPoP path), so it is tested the way it is used: as a
fresh subprocess (running it in-process would inherit the suite's already-loaded config)."""
import json
import os
import subprocess  # noqa: S404 - fixed-arg, in-repo module
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_replay_demo_all_defended():
    env = dict(os.environ)
    for k in ("AUDIT_LOG", "DPOP_PATHS", "STORE", "ALLOWED_HOSTS", "SERVER_SECRET", "OIDC_ISSUER"):
        env.pop(k, None)                                   # let the demo set its own clean config
    out = subprocess.run([sys.executable, "-m", "tools.replay_demo", "--json"],  # noqa: S603
                         cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stdout + out.stderr
    res = json.loads(out.stdout)
    assert res["all_defended"] is True
    names = {s["name"]: s["defended"] for s in res["scenarios"]}
    assert names["http-smuggling / canon bypass"] is True
    assert names["SSRF / egress probe"] is True
    assert names["SCIM deprovision -> CAE eviction"] is True
    assert names["tamper-evident audit chain"] is True
    assert names["DPoP stolen-token (no proof)"] in (True, None)
    # v33 incident fixtures: each real finding this project fixed must stay DEFENDED
    assert names["servlet matrix-param + encoded-slash"] is True
    assert names["AI-scraper metric (gate-crash regression)"] is True
    assert names["Host header injection"] is True
    assert names["atomic single-use binding (claim)"] is True
    assert names["login/register path obfuscation"] is True
