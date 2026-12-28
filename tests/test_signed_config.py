"""Signed, epoch-fenced config bundles. With CONFIG_SIGNING_KEY set, the tenants file must be a signed bundle;
a bad signature is refused, and a bundle whose epoch is older than the last applied is refused (rollback/replay
guard). A real gateway exercises load + the admin control plane under signing."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

import httpx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEY = "config-signing-key-0123456789abcdefghij"
ADMIN = "signedcfg-admin-0123456789abcdefghijklmn"
AUTH = {"authorization": "Bearer " + ADMIN}
SEC = "t1-secret-0123456789abcdefghijklmn"
sys.path.insert(0, ROOT)
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")

from tools.sign_config import sign   # noqa: E402


def _bundle(epoch, tenants):
    return {"epoch": epoch, "tenants": tenants, "sig": sign(KEY, epoch, tenants)}


T1 = [{"id": "t1", "hostnames": ["t1.local"], "secret": SEC}]
T2 = T1 + [{"id": "t2", "hostnames": ["t2.local"], "secret": "t2-secret-0123456789abcdefghijklmn"}]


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


def _spawn(tf, signing=True):
    pg = _free_port()
    env = dict(os.environ, SERVER_SECRET="root-secret-0123456789abcdefghijklmnop", COOKIE_SECURE="false",
               MULTI_TENANT="1", TENANTS_FILE=tf, FORTRESS_DATA_DIR=os.path.dirname(tf),
               UPSTREAM_URL="http://127.0.0.1:9", GATEWAY_SECRET="g" * 32, ADMIN_TOKEN=ADMIN,
               STORE="memory", POW_BITS="8", LOG_LEVEL="ERROR", ALLOWED_HOSTS="127.0.0.1")
    if signing:
        env["CONFIG_SIGNING_KEY"] = KEY
    p = subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1",
                          "--port", str(pg), "--no-proxy-headers", "--no-server-header"], cwd=ROOT, env=env)
    return p, "http://127.0.0.1:%d" % pg, pg


def _starts(tf, signing=True):
    p, base, port = _spawn(tf, signing)
    try:
        return _wait(port, 6), base, p
    finally:
        pass


def test_signed_bundle_loads_and_bad_signature_refused():
    d = tempfile.mkdtemp()
    tf = os.path.join(d, "tenants.json")
    # a correctly signed bundle: the gateway starts and serves the tenant
    json.dump(_bundle(1, T1), open(tf, "w"))
    ok, base, p = _starts(tf)
    try:
        assert ok, "signed bundle did not start"
        with httpx.Client() as c:
            assert c.get(base + "/.fortress/admin/tenants", headers=AUTH).json()["tenants"][0]["id"] == "t1"
    finally:
        p.terminate(); p.wait(5)

    # tamper the signature -> the gateway must refuse to start (no silent unsigned load)
    bad = _bundle(1, T1); bad["sig"] = "0" * 64
    json.dump(bad, open(tf, "w"))
    ok2, _, p2 = _starts(tf)
    try:
        assert not ok2, "gateway started with an invalid config signature"
    finally:
        p2.terminate(); p2.wait(5)


def test_epoch_rollback_is_refused_on_reload():
    d = tempfile.mkdtemp()
    tf = os.path.join(d, "tenants.json")
    json.dump(_bundle(5, T1), open(tf, "w"))     # start at epoch 5
    p, base, port = _spawn(tf)
    try:
        assert _wait(port), "did not start"
        with httpx.Client() as c:
            # push epoch 6 (newer) -> reload accepted
            json.dump(_bundle(6, T2), open(tf, "w"))
            assert c.post(base + "/.fortress/admin/reload", headers=AUTH).status_code == 200
            assert len(c.get(base + "/.fortress/admin/tenants", headers=AUTH).json()["tenants"]) == 2

            # replay epoch 4 (older, validly signed) -> rollback refused, table unchanged
            json.dump(_bundle(4, T1), open(tf, "w"))
            r = c.post(base + "/.fortress/admin/reload", headers=AUTH)
            assert r.status_code == 400 and "rollback" in r.json()["detail"].lower()
            assert len(c.get(base + "/.fortress/admin/tenants", headers=AUTH).json()["tenants"]) == 2
    finally:
        p.terminate(); p.wait(5)


def test_unsigned_file_refused_when_signing_on():
    d = tempfile.mkdtemp()
    tf = os.path.join(d, "tenants.json")
    json.dump(T1, open(tf, "w"))                 # a plain array, no signature
    ok, _, p = _starts(tf, signing=True)
    try:
        assert not ok, "gateway accepted an unsigned tenants file while signing was required"
    finally:
        p.terminate(); p.wait(5)
