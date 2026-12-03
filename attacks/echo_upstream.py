"""A tiny stand-in for "your app" behind the gateway: it records and echoes every request it receives,
so attacks can check exactly what got through the gate and what the gate changed on the way.

Special paths:
  /leaky      responds with headers a real app might send (Server, X-Powered-By, CSP, public caching,
              and a Set-Cookie trying to overwrite the gate's session cookie)
  /slow       waits 5 seconds before answering
  /big        streams 3 MB
Everything else: JSON {method, target, headers, body_len, body_sha}.
"""
import hashlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Echo(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    hits = []                       # every request that reached "your app"
    lock = threading.Lock()

    def log_message(self, *a):      # quiet
        pass

    def _body(self):
        if self.headers.get("transfer-encoding", "").lower() == "chunked":
            out = b""
            while True:
                size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    self.rfile.readline()
                    return out
                out += self.rfile.read(size)
                self.rfile.readline()
        n = int(self.headers.get("content-length") or 0)
        return self.rfile.read(n) if n else b""

    def _handle(self):
        body = self._body()
        rec = {"method": self.command, "target": self.path, "headers": [[k.lower(), v] for k, v in self.headers.items()],
               "body_len": len(body), "body_sha": hashlib.sha256(body).hexdigest()}
        with self.lock:
            self.hits.append(rec)
        if self.path.startswith("/slow"):
            time.sleep(5)
        if self.path.startswith("/big"):
            data = b"x" * (3 * 1024 * 1024)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
            return
        data = json.dumps(rec).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if self.path.startswith("/leaky"):
            self.send_header("Server", "Apache/2.4.1 (Unix)")
            self.send_header("X-Powered-By", "PHP/5.6.0")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("Cache-Control", "public, max-age=600, s-maxage=3600")
            self.send_header("Set-Cookie", "__Host-zt_clearance=attacker; Path=/; Secure")
            self.send_header("Set-Cookie", "zt_clearance=attacker; Path=/")
            self.send_header("Set-Cookie", "app_session=fine; Path=/; HttpOnly")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = _handle


def start(port=0):
    srv = ThreadingHTTPServer(("127.0.0.1", port), Echo)
    srv.daemon_threads = True
    srv.handle_error = lambda *a: None      # clients the gateway cut off (oversized/slow) are expected
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


if __name__ == "__main__":
    s = start(8001)
    print("echo upstream on http://127.0.0.1:%d" % s.server_address[1])
    threading.Event().wait()
