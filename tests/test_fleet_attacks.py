"""Adversarial attacks on the fleet config surface (config_version + reload). Reload is a privileged action and
re-reads a file that an attacker who can write it (or who compromised the admin token) might abuse; the
convergence fingerprint must not leak secrets."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

import httpx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ADMIN = "fleet-attack-admin-0123456789abcdefghij"
AUTH = {"authorization": "Bearer " + ADMIN}
SEC = "t1-secret-0123456789abcdefghijklmn"


def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def _wait(port, t=12):
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close(); return True
        except OSError:
            time.sleep(0.15)
    return False


def _spawn(tf):
    pg = _free_port()
    env = dict(os.environ, SERVER_SECRET="root-secret-0123456789abcdefghijklmnop", COOKIE_SECURE="false",
               MULTI_TENANT="1", TENANTS_FILE=tf, FORTRESS_DATA_DIR=os.path.dirname(tf),
               UPSTREAM_URL="http://127.0.0.1:9", GATEWAY_SECRET="g" * 32, ADMIN_TOKEN=ADMIN,
               STORE="memory", POW_BITS="8", LOG_LEVEL="ERROR", ALLOWED_HOSTS="127.0.0.1")
    g = subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1",
                          "--port", str(pg), "--no-proxy-headers", "--no-server-header"], cwd=ROOT, env=env)
    return g, "http://127.0.0.1:%d" % pg, pg


def test_fleet_attacks():
    d = tempfile.mkdtemp()
    tf = os.path.join(d, "tenants.json")
    with open(tf, "w") as f:
        json.dump([{"id": "t1", "hostnames": ["t1.local"], "secret": SEC,
                    "upstream_url": "http://10.1.2.3:8080"}], f)
    g, base, port = _spawn(tf)
    try:
        assert _wait(port), "gateway did not start"
        with httpx.Client() as c:
            v0 = c.get(base + "/.fortress/admin/tenants", headers=AUTH).json()["config_version"]

            # 1) reload WITHOUT the admin token must not run (no token -> not dispatched as admin)
            r = c.post(base + "/.fortress/admin/reload")
            assert r.status_code != 200 or "config_version" not in r.text

            # 2) the convergence fingerprint and readout must leak no secret material
            readout = c.get(base + "/.fortress/admin/tenants", headers=AUTH).json()
            blob = json.dumps(readout)
            assert SEC not in blob and "secret" not in blob
            assert len(readout["config_version"]) == 16 and SEC not in readout["config_version"]

            # 3) a reload whose file points a tenant upstream at cloud metadata (SSRF) must be refused, table kept
            with open(tf, "w") as f:
                json.dump([{"id": "t1", "hostnames": ["t1.local"], "secret": SEC,
                            "upstream_url": "http://169.254.169.254/"}], f)
            r = c.post(base + "/.fortress/admin/reload", headers=AUTH)
            assert r.status_code == 400 and "refused" in r.json()["detail"]
            # still serving the previous good config (reload changed nothing on failure)
            assert c.get(base + "/.fortress/admin/tenants", headers=AUTH).json()["config_version"] == v0

            # 4) a valid reload of a good change advances the version
            with open(tf, "w") as f:
                json.dump([{"id": "t1", "hostnames": ["t1.local"], "secret": SEC,
                            "upstream_url": "http://10.9.9.9:80"}], f)
            r = c.post(base + "/.fortress/admin/reload", headers=AUTH)
            assert r.status_code == 200
            assert c.get(base + "/.fortress/admin/tenants", headers=AUTH).json()["config_version"] != v0
    finally:
        g.terminate()
        try:
            g.wait(5)
        except Exception:
            g.kill()
