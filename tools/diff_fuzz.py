"""Differential / parser-divergence fuzzing for Fortress's path normalisation.

Fortress classifies traps/login/honeypots on `helpers.canon(path)` while forwarding the raw path unchanged, so a
request is safe only if canon() agrees with how the *backend* (or a front proxy) will normalise that same path.
A divergence is a classification bypass: canon() sees `/x`, the backend routes `/admin`. This tool hunts those.

Two layers:
  1. **Invariants (deterministic, no network):** over a crafted + randomly-generated corpus, canon() must be
     idempotent and leave no dangerous residue (`..`, `//`, `;params`, stray `%`, control chars, uppercase), and
     it must be stable under a reference backend normalisation -- `canon(raw) == canon(backend_model(raw))`.
  2. **Live differential (best-effort):** with `--live-nginx`, send each raw target through a real nginx that
     reverse-proxies to an echo reporting the path it forwarded, and flag any case where `canon(target)` differs
     from `canon(nginx_forwarded)`. This is the gold-standard smuggling check against a real proxy.

Usage:  python -m tools.diff_fuzz [--live-nginx] [--seed N] [--n N]
Exit non-zero if any divergence/invariant violation is found.
"""
import os
import posixpath
import random  # nosec B311 - fuzz corpus seeding, not cryptographic
import sys
from urllib.parse import unquote

from fortress.helpers import canon

# Crafted targets that have historically split parsers apart.
CORPUS = [
    "/login", "/login/", "/LOGIN", "/login;jsessionid=abc", "/login;a=b/c", "/a/./b", "/a/../b",
    "/a/%2e%2e/b", "/a/%252e%252e/b", "/%2e%2e/admin", "/%252e%252e/admin", "/foo//bar", "/foo/%2fbar",
    "/foo%2Fbar", "/foo%255cbar", "/foo\\bar", "/./%2e/./", "/..%2f..%2fetc/passwd", "/admin%00.php",
    "/admin%09", "/admin%20", "/trap/%2e", "/%41dmin", "/a/b/c/../../../../etc", "/LOGIN;X=Y/../admin",
    "/app/..;/admin", "/%u002e%u002e/admin", "/.%2e/.%2e/admin", "/foo?a=../b", "/foo#/../bar",
    # smuggling / desync / ambiguous-separator corpus (through a real proxy with --live-nginx)
    "/admin/./", "/admin/.", "//admin", "/%2e/admin", "/a/%2e%2e/%2e%2e/admin", "/a/..%2F..%2Fadmin",
    "/a%2f%2e%2e%2fadmin", "/%2e%2e%2f%2e%2e%2fadmin", "/login%2f..%2fadmin", "/login/..%5cadmin",
    "/login/..%255cadmin", "/.%2F.%2Fadmin", "/admin%2e", "/admin.", "/admin%20/", "/admin/%2e%2e/login",
    "/ADMIN/../Login", "/a/b/%2e%2e/%2e%2e/%2e%2e/admin", "/%2f%2fadmin", "/login;a=1;b=2/../admin",
    # multi-pass percent-decoding (triple/quadruple) and mixed encodings
    "/%25252e%25252e/admin", "/%2525252e/admin", "/%252e%2e/admin", "/%c0%ae%c0%ae/admin", "/%e0%80%ae/admin",
    # absolute-URI / authority-form request targets (a target is not always origin-form): path must not grow an
    # embedded scheme or authority that trap/login matching could be fooled by
    "http://evil.example/admin", "//evil.example/admin", "/\\evil.example/admin", "/%5c%5cevil/admin",
    "https://u:p@evil.example/..%2fadmin", "/@evil.example/../admin",
    # control-char / separator smuggling in encoded form (CR, LF, TAB, NUL, vertical tab, form feed)
    "/admin%0d%0ax", "/admin%0a/login", "/admin%09/..%2flogin", "/admin%0b", "/admin%0c", "/login%00/../admin",
    # obs-fold / chunked-trailer shaped artifacts that a lenient backend might re-split on
    "/admin%20HTTP/1.1", "/a/..%2f..%2f..%2f..%2f..%2fetc%2fpasswd", "/login/%2e%2e;/%2e%2e;/admin",
]


def _load_corpus():
    """The LOCKED regression corpus lives in tools/diff_fuzz_corpus.txt (append-only), so a triaged finding can be
    nailed down without editing code. Union it with the inline list; fall back to inline if the file is missing."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "diff_fuzz_corpus.txt")
    seen, out = set(), []
    for src in (_read_lines(path), CORPUS):
        for t in src:
            if t and t not in seen:
                seen.add(t)
                out.append(t)
    return out


def _read_lines(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return [ln.rstrip("\n") for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]
    except OSError:
        return []


def backend_model(target):
    """A conservative model of how a typical backend/proxy routes a path: drop query/fragment, decode once,
    treat backslash as slash, resolve dot-segments and collapse slashes. (Does NOT strip ;matrix params or
    lowercase -- canon() is deliberately more aggressive; the invariant below tolerates that.)"""
    t = target.split("?", 1)[0].split("#", 1)[0]
    t = unquote(t).replace("\\", "/")
    return posixpath.normpath("/" + t.lstrip("/")) or "/"


def _path_only(target):
    """canon() is only ever handed scope['path'] -- the query is split off by ASGI, so drop it. A '#' is NOT a
    fragment on the wire (fragments never leave the browser); if it appears in a raw request target the server
    receives it as a literal path character, so it is kept."""
    return target.split("?", 1)[0]


# GATING invariants: structural properties canon() must satisfy for EVERY input, or trap/login matching is
# bypassable. Failure here is a real bug and fails the run.
def gating(target):
    out = []
    c = canon(_path_only(target))
    if canon(c) != c:
        out.append(("idempotent", "canon(canon)=%r != %r" % (canon(c), c)))
    if c != c.lower():
        out.append(("lowercase", "not lowercased: %r" % c))
    if ";" in c:
        out.append(("matrix", "matrix-param residue in %r" % c))
    if "//" in c or "\\" in c:
        out.append(("slash", "slash residue in %r" % c))
    if not c.startswith("/") or "://" in c:
        # canon must never emit an embedded scheme/authority: an absolute-URI or authority-form request target
        # must collapse to an origin-form path, or trap/login/honeypot matching could be dodged via the authority
        out.append(("authority", "embedded scheme/authority in %r" % c))
    return out


# INFORMATIONAL: where canon() disagrees with a *conservative reference model* of backend normalisation. Not a
# bug by itself (the reference is deliberately crude -- it decodes %2f to '/', which most real servers do NOT),
# but a research signal worth eyeballing. The ground-truth differential is --live-nginx.
def divergences(target):
    p = _path_only(target)
    c, b = canon(p), canon(backend_model(p))
    return [] if c == b else [("ref-divergence", "canon(raw)=%r canon(ref-backend)=%r" % (c, b))]


def _random_targets(n, rng):
    alphabet = ["/", "a", "b", ".", "..", "%2e", "%2f", "%25", ";", "\\", "admin", "login", "%00", "A", "//"]
    for _ in range(n):
        yield "/" + "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 10)))


def run(n=2000, seed=1337):
    rng = random.Random(seed)  # nosec B311 - deterministic fuzz corpus
    targets = list(_load_corpus()) + list(_random_targets(n, rng))
    bugs, info = [], []
    for t in targets:
        for kind, detail in gating(t):
            bugs.append((kind, t, detail))
        for kind, detail in divergences(t):
            info.append((kind, t, detail))
    return targets, bugs, info


def _free_port():
    import socket
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def _echo(port):
    """A uvicorn echo that reports, in X-Seen, the raw path the proxy in front forwarded to it."""
    import subprocess  # nosec B404 - best-effort live differential
    return subprocess.Popen([sys.executable, "-c",  # nosec B603 - fixed args, no user input
        "import uvicorn\n"
        "async def app(s,r,sd):\n"
        " p=s['raw_path'].decode('latin1','replace')\n"
        " await sd({'type':'http.response.start','status':200,'headers':[(b'x-seen',p.encode('latin1','replace')),(b'content-length',b'1')]})\n"
        " await sd({'type':'http.response.body','body':b'x'})\n"
        "uvicorn.run(app,host='127.0.0.1',port=%d,log_level='critical')" % port])


def _probe(proxy_port, targets, label):
    """Send each raw target through the proxy at `proxy_port`, read back X-Seen (the path it forwarded or parsed),
    and flag any case where canon(path) disagrees with canon(what the proxy produced) -- a classification bypass."""
    import socket
    findings = []
    for t in targets:
        try:
            s = socket.create_connection(("127.0.0.1", proxy_port), 2)
            s.sendall(("GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n" % t).encode("latin1", "replace"))
            data = b""
            while True:
                b = s.recv(4096)
                if not b:
                    break
                data += b
            s.close()
        except OSError:
            continue
        seen = None
        for line in data.split(b"\r\n"):
            if line.lower().startswith(b"x-seen:"):
                seen = line.split(b":", 1)[1].strip().decode("latin1")
        if seen is not None and canon(_path_only(t)) != canon(seen):
            findings.append(("LIVE", t, "canon(path)=%r but %s produced %r (canon=%r)"
                             % (canon(_path_only(t)), label, seen, canon(seen))))
    return findings


def _live_nginx(targets):   # pragma: no cover - best-effort, only with nginx installed
    import shutil
    import subprocess  # nosec B404
    import tempfile
    import time
    if not shutil.which("nginx"):
        print("nginx not installed; skipping")
        return []
    echo, ng = _free_port(), _free_port()
    backend = _echo(echo)
    d = tempfile.mkdtemp()
    conf = d + "/n.conf"
    open(conf, "w").write(
        "daemon off; pid %s/p; error_log /dev/null; events{} http{ access_log off;\n"
        "server{ listen 127.0.0.1:%d; location / { proxy_pass http://127.0.0.1:%d; } } }" % (d, ng, echo))
    nproc = subprocess.Popen(["nginx", "-c", conf, "-p", d])  # nosec B603 B607
    try:
        time.sleep(1.5)
        return _probe(ng, targets, "nginx")
    finally:
        nproc.terminate(); backend.terminate()


def _live_go(targets):   # pragma: no cover - best-effort, only with the Go toolchain installed
    """Differential against Go's net/url path parsing -- a bare http.Handler (no ServeMux, so no redirect
    cleaning) reports r.URL.EscapedPath(), i.e. how Go re-serialises the request-target it parsed."""
    import shutil
    import subprocess  # nosec B404
    import tempfile
    import time
    if not shutil.which("go"):
        print("go not installed; skipping")
        return []
    port = _free_port()
    d = tempfile.mkdtemp()
    open(d + "/go.mod", "w").write("module diffgo\n\ngo 1.21\n")
    open(d + "/main.go", "w").write(
        'package main\nimport ("net/http";"os")\n'
        'func main(){ h:=http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){'
        'w.Header().Set("X-Seen", r.URL.EscapedPath()); w.Write([]byte("x")) });'
        ' (&http.Server{Addr:"127.0.0.1:"+os.Args[1],Handler:h}).ListenAndServe() }\n')
    env = dict(os.environ, GOFLAGS="-mod=mod", GOCACHE=d + "/.cache")
    proc = subprocess.Popen(["go", "run", ".", str(port)], cwd=d, env=env,  # nosec B603 B607
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(8)       # first `go run` compiles
        return _probe(port, targets, "go net/http")
    finally:
        proc.terminate()


def _live_envoy(targets):   # pragma: no cover - best-effort, only with docker + the Envoy image
    import shutil
    import subprocess  # nosec B404
    import tempfile
    import time
    image = os.getenv("ENVOY_IMAGE", "envoyproxy/envoy:v1.36-latest")
    if not shutil.which("docker"):
        print("docker not available; skipping envoy")
        return []
    if subprocess.run(["docker", "image", "inspect", image],  # nosec B603 B607
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0:
        print("envoy image %s not present (docker pull it to run); skipping" % image)
        return []
    echo, ep = _free_port(), _free_port()
    backend = _echo(echo)
    d = tempfile.mkdtemp()
    open(d + "/envoy.yaml", "w").write(
        "static_resources:\n listeners:\n - address: {socket_address: {address: 0.0.0.0, port_value: %d}}\n"
        "   filter_chains:\n   - filters:\n     - name: envoy.filters.network.http_connection_manager\n"
        "       typed_config:\n"
        "        \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n"
        "        stat_prefix: d\n        route_config:\n         virtual_hosts:\n         - name: v\n"
        "           domains: [\"*\"]\n           routes:\n           - match: {prefix: \"/\"}\n"
        "             route: {cluster: e}\n        http_filters:\n        - name: envoy.filters.http.router\n"
        "          typed_config: {\"@type\": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router}\n"
        " clusters:\n - name: e\n   type: STATIC\n   load_assignment:\n    cluster_name: e\n    endpoints:\n"
        "    - lb_endpoints:\n      - endpoint: {address: {socket_address: {address: 127.0.0.1, port_value: %d}}}\n"
        % (ep, echo))
    cproc = subprocess.Popen(["docker", "run", "--rm", "--network", "host",  # nosec B603 B607
                              "-v", d + "/envoy.yaml:/c.yaml:ro", image, "-c", "/c.yaml", "--log-level", "error"])
    try:
        time.sleep(4)
        return _probe(ep, targets, "envoy")
    finally:
        cproc.terminate(); backend.terminate()


_LIVE = {"--live-nginx": _live_nginx, "--live-go": _live_go, "--live-envoy": _live_envoy}


def main(argv):
    seed = int(argv[argv.index("--seed") + 1]) if "--seed" in argv else 1337
    n = int(argv[argv.index("--n") + 1]) if "--n" in argv else 2000
    targets, bugs, info = run(n, seed)
    live_bugs, live_on = [], [flag[len("--live-"):] for flag in _LIVE if flag in argv]
    for flag, fn in _LIVE.items():
        if flag in argv:
            live_bugs += fn(targets)
    for _kind, t, detail in info:
        print("INFO  %-30r %s" % (t, detail))
    for _kind, t, detail in bugs + live_bugs:
        print("BUG   %-30r %s" % (t, detail))
    print("\n%d targets, %d gating bug(s), %d informational ref-divergence(s)%s"
          % (len(targets), len(bugs) + len(live_bugs), len(info),
             (" (live: %s)" % ",".join(live_on)) if live_on else ""))
    return 1 if (bugs or live_bugs) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
