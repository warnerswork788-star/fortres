"""Serve the Fortress ops dashboard locally.

    fortress dashboard [--host 127.0.0.1] [--port 8088]

A static, read-only UI: open it in a browser, enter your gateway URL + ADMIN_TOKEN, and it fetches health,
the signed attestation and billing live from the admin API. The token never leaves the browser tab.

For production prefer serving dashboard.html SAME-ORIGIN with the gateway (so the admin-API fetches need no CORS);
this CLI is a convenience for local/ops use.
"""
import http.server
import os
import sys


def _page():
    import fortress
    path = os.path.join(os.path.dirname(fortress.__file__), "ui", "dashboard.html")
    with open(path, "rb") as fh:
        return fh.read()


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(prog="fortress dashboard", add_help=True)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8088)
    args = ap.parse_args(argv)
    page = _page()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)

    srv = http.server.HTTPServer((args.host, args.port), Handler)
    sys.stderr.write("dashboard on http://%s:%d — enter your gateway URL + ADMIN_TOKEN\n" % (args.host, args.port))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0
