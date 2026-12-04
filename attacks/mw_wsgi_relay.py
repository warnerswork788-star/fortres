"""Test fixture: a WSGI "app" behind FortressWSGI that relays every request it is allowed to see to the echo
upstream, so the forward-auth attacks (FA01-FA19) can check what got through. Run under gunicorn by run_attacks.py.
ECHO_PORT = echo upstream port, FORTRESS_URL = where Fortress listens."""
import http.client
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "integrations"))
from fortress_middleware import FortressWSGI  # noqa: E402

HOP = {"connection", "keep-alive", "transfer-encoding", "content-length", "upgrade"}


def relay(environ, start_response):
    c = http.client.HTTPConnection("127.0.0.1", int(os.environ["ECHO_PORT"]), timeout=30)
    body = environ["wsgi.input"].read()
    target = environ.get("RAW_URI") or environ["PATH_INFO"]
    c.putrequest(environ["REQUEST_METHOD"], target, skip_host=True, skip_accept_encoding=True)
    for k, v in environ.items():
        if k.startswith("HTTP_") and k[5:].lower().replace("_", "-") not in HOP:
            c.putheader(k[5:].replace("_", "-").lower(), v)
    if environ.get("CONTENT_TYPE"):
        c.putheader("content-type", environ["CONTENT_TYPE"])
    c.putheader("content-length", str(len(body)))
    c.endheaders(body)
    r = c.getresponse()
    data = r.read()
    c.close()
    start_response("%d %s" % (r.status, r.reason), [(k, v) for k, v in r.getheaders() if k.lower() not in HOP])
    return [data]


app = FortressWSGI(relay, os.environ["FORTRESS_URL"], trusted_proxies=["127.0.0.1/32"])
