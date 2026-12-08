"""A tiny stand-in for "your app" behind the gateway: it records and echoes every request it receives,
so attacks can check exactly what got through the gate and what the gate changed on the way.

HTTP paths:
  /leaky      responds with headers a real app might send (Server, X-Powered-By, CSP, public caching,
              and a Set-Cookie trying to overwrite the gate's session cookie)
  /slow       waits 5 seconds before answering
  /big        streams 3 MB
  /signin     a sign-in form: 302 when the body has password=right, else 401
  anything    JSON {method, target, headers, body_len, body_sha}
WebSocket: any path; echoes every message back, and records the handshake like an HTTP request
(method "WS"). A message "headers?" is answered with the handshake headers as JSON.
"""
import asyncio
import hashlib
import json
import random
import socket
import threading
import time

import uvicorn


class Echo:
    hits = []                       # every request that reached "your app"
    lock = threading.Lock()


def _record(scope, method, body=b""):
    target = (scope.get("raw_path") or scope["path"].encode()).decode("latin1")
    if scope.get("query_string"):
        target += "?" + scope["query_string"].decode("latin1")
    rec = {"method": method, "target": target,
           "headers": [[k.decode("latin1").lower(), v.decode("latin1")] for k, v in scope["headers"]],
           "body_len": len(body), "body_sha": hashlib.sha256(body).hexdigest(),
           "body": body[:20000].decode("utf-8", "replace")}
    with Echo.lock:
        Echo.hits.append(rec)
    return rec


async def app(scope, receive, send):
    if scope["type"] == "lifespan":
        while True:
            m = await receive()
            if m["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif m["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return
    if scope["type"] == "websocket":
        await receive()                                      # websocket.connect
        rec = _record(scope, "WS")
        proto = (scope.get("subprotocols") or [None])[0]
        await send({"type": "websocket.accept", "subprotocol": proto})
        while True:
            m = await receive()
            if m["type"] != "websocket.receive":
                return
            if m.get("text") == "headers?":
                await send({"type": "websocket.send", "text": json.dumps(rec)})
            elif m.get("text") == "push-big":
                await send({"type": "websocket.send", "bytes": b"x" * (3 * 1024 * 1024)})
            elif m.get("bytes") is not None:
                await send({"type": "websocket.send", "bytes": m["bytes"]})
            else:
                await send({"type": "websocket.send", "text": m.get("text", "")})
    body = b""
    while True:
        m = await receive()
        body += m.get("body", b"")
        if not m.get("more_body"):
            break
    rec = _record(scope, scope["method"], body)
    path = scope["path"]
    if path.startswith("/slow"):
        await asyncio.sleep(5)
    if path.startswith("/signin"):          # a sign-in page: right password -> redirect, anything else -> 401
        ok = b"password=right" in body
        await send({"type": "http.response.start", "status": 302 if ok else 401,
                    "headers": [(b"content-length", b"0")] + ([(b"location", b"/home")] if ok else [])})
        await send({"type": "http.response.body", "body": b""})
        return
    if path.startswith("/big"):
        data = b"x" * (3 * 1024 * 1024)
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"content-type", b"application/octet-stream"),
                                (b"content-length", str(len(data)).encode())]})
        await send({"type": "http.response.body", "body": b"" if scope["method"] == "HEAD" else data})
        return
    data = json.dumps(rec).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(data)).encode())]
    if path.startswith("/leaky"):
        headers += [(b"server", b"Apache/2.4.1 (Unix)"), (b"x-powered-by", b"PHP/5.6.0"),
                    (b"content-security-policy", b"default-src 'self'"),
                    (b"cache-control", b"public, max-age=600, s-maxage=3600"),
                    (b"set-cookie", b"__Host-zt_clearance=attacker; Path=/; Secure"),
                    (b"set-cookie", b"zt_clearance=attacker; Path=/"),
                    (b"set-cookie", b"app_session=fine; Path=/; HttpOnly")]
    await send({"type": "http.response.start", "status": 200, "headers": headers})
    await send({"type": "http.response.body", "body": b"" if scope["method"] == "HEAD" else data})


class _Handle:
    def __init__(self, server, port):
        self.server = server
        self.server_address = ("127.0.0.1", port)

    def shutdown(self):
        self.server.should_exit = True


_ports_given = set()


def free_port():
    """A port below the range the system takes outgoing connections' ports from (32768 and up on Linux). A port
    from that range could be taken by one of the attacks' own connections before the server binds it (seen in CI:
    "bind: address already in use"). Each port is handed out once.
    Kept in 20000-29999 so no port's digits start with a proxy-config sentinel port (3000, 8000, 8080): those are
    substituted one after another into the example configs (e.g. ':8000' then ':3000'), and a port like 30003
    would turn '127.0.0.1:30003' into a mangled '...:263983' when the ':3000' pass ran over it."""
    for _ in range(1000):
        p = random.randrange(20000, 30000)
        if p in _ports_given:
            continue
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
        except OSError:
            continue
        finally:
            s.close()
        _ports_given.add(p)
        return p
    raise RuntimeError("no free port between 20000 and 29999")


def start(port=0, uds=None, wrap=None):
    """Start in a background thread. Returns an object with .server_address (and .shutdown()).
    wrap: a function app -> app (e.g. the Fortress ASGI middleware around this app)."""
    served = wrap(app) if wrap else app
    if uds:
        config = uvicorn.Config(served, uds=uds, log_level="warning", ws="websockets-sansio", lifespan="off")
        port = 0
    else:
        port = port or free_port()
        config = uvicorn.Config(served, host="127.0.0.1", port=port, log_level="warning", ws="websockets-sansio",
                                lifespan="off")
    server = uvicorn.Server(config)
    server.install_signal_handlers = lambda: None          # not the main thread
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    return _Handle(server, port)


if __name__ == "__main__":
    h = start(8001)
    print("echo upstream on http://127.0.0.1:%d" % h.server_address[1])
    threading.Event().wait()
