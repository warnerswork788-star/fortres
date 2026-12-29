"""Differential / parser-divergence fuzzing of canon() (tools/diff_fuzz.py). Guards that Fortress's path
normalisation stays structurally sound over a large crafted+random corpus, and pins the backslash-folding fix
that the differential harness discovered."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress.helpers import canon        # noqa: E402
from tools import diff_fuzz                # noqa: E402


def test_no_gating_bugs_over_large_corpus():
    # idempotent, lowercased, no ';'/'//'/'\' residue -- for 5000+ crafted & random targets.
    _targets, bugs, _info = diff_fuzz.run(n=5000, seed=20240607)
    assert bugs == [], bugs[:10]


def test_backslash_fold_closes_the_bypass():
    # the divergence the harness found: '\' must fold to '/' so a backend that routes /admin can't be reached
    # under a path canon() classified as one opaque segment.
    assert canon("/a\\..\\admin") == "/admin"
    assert canon("/login\\x=y") == "/login/x=y"      # the 'login' segment is now visible to login matching
    assert canon("/%5c..%5cadmin") == "/admin"       # encoded backslash too (decoded then folded)


def test_canon_is_idempotent_and_clean_on_corpus():
    for t in diff_fuzz.CORPUS:
        c = canon(diff_fuzz._path_only(t))
        assert canon(c) == c and c == c.lower()
        assert ";" not in c and "//" not in c and "\\" not in c


def test_main_runs_and_exits_zero():
    assert diff_fuzz.main(["--n", "500"]) == 0     # no gating bugs -> exit 0


def test_live_nginx_proxy_chain_no_divergence():
    # Proxy-chain differential: send the corpus through a REAL nginx -> echo and assert canon() agrees with the
    # path nginx forwards (no parser disagreement a smuggler could exploit). Skips where nginx isn't installed.
    import shutil
    if not shutil.which("nginx"):
        import pytest
        pytest.skip("nginx not installed")
    findings = diff_fuzz._live_nginx(list(diff_fuzz.CORPUS))
    assert findings == [], findings


def test_live_go_proxy_chain_no_divergence():
    # Differential against Go's net/url path parsing. Skips where the Go toolchain isn't installed.
    import shutil
    if not shutil.which("go"):
        import pytest
        pytest.skip("go toolchain not installed")
    assert diff_fuzz._live_go(list(diff_fuzz.CORPUS)) == []


def test_live_envoy_proxy_chain_no_divergence():
    # Differential through a real Envoy (docker image). Skips unless docker + the pinned image are present.
    import shutil
    import subprocess
    if not shutil.which("docker"):
        import pytest
        pytest.skip("docker not available")
    img = os.environ.get("ENVOY_IMAGE", "envoyproxy/envoy:v1.36-latest")
    if subprocess.run(["docker", "image", "inspect", img], stdout=subprocess.DEVNULL,
                      stderr=subprocess.DEVNULL).returncode != 0:
        import pytest
        pytest.skip("envoy image not present")
    assert diff_fuzz._live_envoy(list(diff_fuzz.CORPUS)) == []


def test_canon_decodes_to_fixed_point():
    # triple/quadruple percent-encoded traversal must fold like a backend that decodes N times would see it
    from fortress.helpers import canon
    assert canon("/%25252e%25252e/admin") == "/admin"
    assert canon("/%2525252e/admin") == "/admin"
    assert canon(canon("/%25252e%25252e/admin")) == canon("/%25252e%25252e/admin")   # idempotent


def test_canon_strips_absolute_uri_authority():
    # an absolute-URI / authority-form request target must classify on the PATH, like nginx/Go route it
    from fortress.helpers import canon
    assert canon("http://evil.example/admin") == "/admin"
    assert canon("https://u:p@evil.example/..%2fadmin") == "/admin"
    assert canon("ftp://host/a/../b") == "/b"
    # a normal path containing '://' later is NOT treated as absolute-form (scheme must be the leading token)
    assert canon("/foo://bar") == "/foo:/bar"
