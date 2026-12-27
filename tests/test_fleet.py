"""Fleet config: the config_version fingerprint and hot-reload of the tenants file. Two independent gateway
instances pointed at the SAME tenants file must report the SAME config_version (the convergence signal); after
the file is changed out-of-band, an admin `reload` makes a running instance pick it up WITHOUT a restart and its
config_version changes to match a freshly started instance."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

import httpx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ADMIN = "fleet-admin-token-0123456789abcdefghij"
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
    p = subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1",
                          "--port", str(pg), "--no-proxy-headers", "--no-server-header"], cwd=ROOT, env=env)
    return p, "http://127.0.0.1:%d" % pg, pg


def _tenants(base, c):
    return c.get(base + "/.fortress/admin/tenants", headers=AUTH).json()


def test_fleet_convergence_and_hot_reload():
    tf = os.path.join(tempfile.mkdtemp(), "tenants.json")
    one = [{"id": "t1", "hostnames": ["t1.local"], "secret": SEC}]
    with open(tf, "w") as f:
        json.dump(one, f)
    # two independent instances on the same file
    pa, base_a, port_a = _spawn(tf)
    pb, base_b, port_b = _spawn(tf)
    procs = [pa, pb]
    try:
        assert _wait(port_a) and _wait(port_b), "instances did not start"
        with httpx.Client() as c:
            va = _tenants(base_a, c)["config_version"]
            vb = _tenants(base_b, c)["config_version"]
            assert va == vb and va != "-", (va, vb)          # both instances converged on identical config

            # change the shared file out-of-band (as GitOps / a ConfigMap would), add a second tenant
            two = one + [{"id": "t2", "hostnames": ["t2.local"], "secret": "t2-secret-0123456789abcdefghijklmn"}]
            with open(tf, "w") as f:
                json.dump(two, f)

            # instance A has NOT reloaded yet -> still the old version; B (not reloaded) too
            assert _tenants(base_a, c)["config_version"] == va

            # push the reload to A: it picks up the file with no restart
            r = c.post(base_a + "/.fortress/admin/reload", headers=AUTH)
            assert r.status_code == 200 and r.json()["tenants"] == 2, r.text
            va2 = _tenants(base_a, c)["config_version"]
            assert va2 != va                                  # A advanced

            # a freshly started instance C reads the new file at boot and must match reloaded A -> fleet converged
            pc, base_c, port_c = _spawn(tf)
            procs.append(pc)
            assert _wait(port_c)
            assert _tenants(base_c, c)["config_version"] == va2
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(5)
            except Exception:
                p.kill()


def test_reload_refuses_bad_file_and_keeps_serving():
    tf = os.path.join(tempfile.mkdtemp(), "tenants.json")
    with open(tf, "w") as f:
        json.dump([{"id": "t1", "hostnames": ["t1.local"], "secret": SEC}], f)
    p, base, port = _spawn(tf)
    try:
        assert _wait(port)
        with httpx.Client() as c:
            v0 = _tenants(base, c)["config_version"]
            with open(tf, "w") as f:
                f.write("{ this is not valid json")
            r = c.post(base + "/.fortress/admin/reload", headers=AUTH)
            assert r.status_code == 400 and "refused" in r.json()["detail"]
            assert _tenants(base, c)["config_version"] == v0   # unchanged: a bad push can't blank the table
    finally:
        p.terminate()
        try:
            p.wait(5)
        except Exception:
            p.kill()
