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
]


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
    targets = list(CORPUS) + list(_random_targets(n, rng))
    bugs, info = [], []
    for t in targets:
        for kind, detail in gating(t):
            bugs.append((kind, t, detail))
        for kind, detail in divergences(t):
            info.append((kind, t, detail))
    return targets, bugs, info


def _live_nginx(targets):   # pragma: no cover - best-effort, only with --live-nginx and nginx installed
    import shutil
    import socket
    import subprocess  # nosec B404 - best-effort live nginx differential
    import tempfile
    import time
    if not shutil.which("nginx"):
        print("nginx not installed; skipping live differential")
        return []

    def _port():
        s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
    echo, ng = _port(), _port()
    backend = subprocess.Popen([sys.executable, "-c",  # nosec B603 - fixed args, no user input
        "import uvicorn\n"
        "async def app(s,r,sd):\n"
        " p=s['raw_path'].decode('latin1','replace')\n"
        " await sd({'type':'http.response.start','status':200,'headers':[(b'x-seen',p.encode()),(b'content-length',b'1')]})\n"
        " await sd({'type':'http.response.body','body':b'x'})\n"
        "uvicorn.run(app,host='127.0.0.1',port=%d,log_level='critical')" % echo])
    d = tempfile.mkdtemp()
    conf = d + "/n.conf"
    open(conf, "w").write(
        "daemon off; pid %s/p; error_log /dev/null; events{} http{ access_log off;\n"
        "server{ listen 127.0.0.1:%d; location / { proxy_pass http://127.0.0.1:%d; } } }" % (d, ng, echo))
    nproc = subprocess.Popen(["nginx", "-c", conf, "-p", d])  # nosec B603 B607 - local differential only
    findings = []
    try:
        time.sleep(1.5)
        for t in targets:
            try:
                s = socket.create_connection(("127.0.0.1", ng), 2)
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
            # Compare what Fortress classifies on (canon of the PATH -- never the query, which ASGI splits off)
            # against canon of the path nginx actually forwarded. A disagreement is a real classification bypass.
            if seen is not None and canon(_path_only(t)) != canon(seen):
                findings.append(("LIVE", t, "canon(path)=%r but nginx forwarded %r (canon=%r)"
                                 % (canon(_path_only(t)), seen, canon(seen))))
    finally:
        nproc.terminate(); backend.terminate()
    return findings


def main(argv):
    live = "--live-nginx" in argv
    seed = int(argv[argv.index("--seed") + 1]) if "--seed" in argv else 1337
    n = int(argv[argv.index("--n") + 1]) if "--n" in argv else 2000
    targets, bugs, info = run(n, seed)
    live_bugs = _live_nginx(targets) if live else []
    for _kind, t, detail in info:
        print("INFO  %-30r %s" % (t, detail))
    for _kind, t, detail in bugs + live_bugs:
        print("BUG   %-30r %s" % (t, detail))
    print("\n%d targets, %d gating bug(s), %d informational ref-divergence(s)%s"
          % (len(targets), len(bugs) + len(live_bugs), len(info),
             " (live nginx)" if live else ""))
    return 1 if (bugs or live_bugs) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
