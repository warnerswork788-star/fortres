"""Shadow / audit-only mode. With SHADOW_MODE on, an access decision (here: the browser challenge an
unauthenticated visitor would get) is logged as would-block and ALLOWED through to the app; with it off the same
request is refused. Protocol-integrity decisions (a bad Host) stay enforced even in shadow."""
import os
import socket
import subprocess
import sys
import time

import httpx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAV = {"sec-fetch-mode": "navigate", "accept": "text/html", "host": "127.0.0.1"}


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


def _echo(port):
    return subprocess.Popen([sys.executable, "-c",
        "import uvicorn\n"
        "async def app(s,r,sd):\n"
        " while (await r()).get('more_body'):\n  pass\n"
        " b=b'ECHO'\n"
        " await sd({'type':'http.response.start','status':200,'headers':[(b'content-length',b'4')]})\n"
        " await sd({'type':'http.response.body','body':b})\n"
        "uvicorn.run(app,host='127.0.0.1',port=%d,log_level='critical')" % port])


def _gateway(shadow):
    pb, pg = _free_port(), _free_port()
    backend = _echo(pb)
    env = dict(os.environ, SERVER_SECRET="root-secret-0123456789abcdefghijklmnop", COOKIE_SECURE="false",
               ALLOWED_HOSTS="127.0.0.1", UPSTREAM_URL="http://127.0.0.1:%d" % pb, GATEWAY_SECRET="g" * 32,
               STORE="memory", POW_BITS="8", LOG_LEVEL="ERROR", SHADOW_MODE=("1" if shadow else "0"))
    g = subprocess.Popen([sys.executable, "-m", "uvicorn", "fortress_app:app", "--host", "127.0.0.1",
                          "--port", str(pg), "--no-server-header"], cwd=ROOT, env=env)
    assert _wait(pb) and _wait(pg), "did not start"
    time.sleep(0.3)
    return [backend, g], "http://127.0.0.1:%d" % pg


def _kill(procs):
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(5)
        except Exception:
            p.kill()


def test_shadow_allows_what_enforce_blocks():
    on_procs, on = _gateway(shadow=True)
    off_procs, off = _gateway(shadow=False)
    try:
        with httpx.Client(follow_redirects=False) as c:
            # unauthenticated navigation: normally a browser challenge (401). Enforce mode blocks it...
            r_off = c.get(off + "/app", headers=NAV)
            assert r_off.status_code == 401, r_off.status_code
            # ...shadow mode logs "would block" and lets it reach the app instead.
            r_on = c.get(on + "/app", headers=NAV)
            assert r_on.status_code == 200 and r_on.text == "ECHO", (r_on.status_code, r_on.text)
    finally:
        _kill(on_procs); _kill(off_procs)


def test_shadow_still_enforces_integrity_decisions():
    procs, base = _gateway(shadow=True)
    try:
        with httpx.Client(follow_redirects=False) as c:
            # a Host that is not allowed is a protocol-integrity refusal -> enforced EVEN in shadow (never echoed)
            r = c.get(base + "/app", headers={"sec-fetch-mode": "navigate", "host": "evil.example.com"})
            assert r.status_code != 200 and r.text != "ECHO", (r.status_code, r.text)
    finally:
        _kill(procs)
