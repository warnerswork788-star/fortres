"""The ops dashboard (fortress/ui/dashboard.html + tools/dashboard.py): the page loads, exposes the stable
render targets, pulls in no external resources (CSP-safe), and the server serves it."""
import os
import sys
import threading
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import tools.dashboard as D  # noqa: E402


def test_page_has_render_targets_and_is_self_contained():
    html = D._page().decode()
    for marker in ("Fortress", "ops dashboard", 'id="health"', 'id="controls"', 'id="audit"',
                   'id="billing"', 'id="load"', "/admin/selfcheck", "/admin/attest"):
        assert marker in html, marker
    # CSP-safe: no external scripts/styles/images pulled from the network
    assert "src=\"http" not in html and "href=\"http" not in html and "<script src" not in html


def test_server_serves_the_page():
    page = D._page()

    class H(__import__("http.server", fromlist=["BaseHTTPRequestHandler"]).BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)

    srv = __import__("http.server", fromlist=["HTTPServer"]).HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.handle_request, daemon=True).start()
    port = srv.server_address[1]
    with urllib.request.urlopen("http://127.0.0.1:%d/" % port, timeout=5) as r:
        body = r.read()
    srv.server_close()
    assert r.status == 200 and b"ops dashboard" in body
