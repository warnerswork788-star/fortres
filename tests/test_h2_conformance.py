"""Front-door HTTP/2 & HTTP/3 conformance lint (tools/h2_conformance.py). Fortress terminates HTTP/1.1; the H2/H3
frame-level mitigations live in the front door (nginx/Envoy/Istio). The lint checks a terminator config has them;
these tests pin its verdicts and guard that the repo's own example configs stay hardened."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tools.h2_conformance import lint, detect, FAIL, WARN, main   # noqa: E402

NGINX_OK = """
server { listen 443 ssl; http2 on;
  http2_max_concurrent_streams 128; keepalive_requests 1000; large_client_header_buffers 4 16k;
  client_header_timeout 10s; client_body_timeout 10s; }
"""
ENVOY_OK = """
http_connection_manager:
  stream_idle_timeout: 60s
  common_http_protocol_options: {max_requests_per_connection: 1000}
  http2_protocol_options: {max_concurrent_streams: 100, max_headers_count: 100}
  overload_manager: {}
"""


def _levels(findings):
    return {c: lvl for lvl, c, _ in findings}


def test_detect():
    assert detect(NGINX_OK) == "nginx"
    assert detect(ENVOY_OK) == "envoy"
    assert detect("kind: EnvoyFilter\nmeshConfig: {}") == "istio"


def test_nginx_good_has_no_failures():
    kind, f = lint(NGINX_OK, "nginx")
    assert kind == "nginx"
    assert not [c for lvl, c, _ in f if lvl == FAIL], f


def test_nginx_missing_concurrency_fails():
    bad = NGINX_OK.replace("http2_max_concurrent_streams 128;", "")
    f = lint(bad, "nginx")[1]
    assert _levels(f)["http2_max_concurrent_streams <= 128"] == FAIL


def test_nginx_concurrency_too_high_fails():
    bad = NGINX_OK.replace("http2_max_concurrent_streams 128;", "http2_max_concurrent_streams 100000;")
    assert _levels(lint(bad, "nginx")[1])["http2_max_concurrent_streams <= 128"] == FAIL


def test_nginx_without_http2_is_warn_not_fail():
    f = lint("server { listen 80; }", "nginx")[1]
    assert not [c for lvl, c, _ in f if lvl == FAIL]
    assert any(lvl == WARN for lvl, c, _ in f)


def test_commented_directive_does_not_count():
    # the whole point of stripping comments: a setting named only in a comment must NOT pass the lint
    commented = "server { listen 443 ssl; http2 on;\n# http2_max_concurrent_streams 128 (TODO)\n" \
                "client_header_timeout 10s; client_body_timeout 10s; }"
    assert _levels(lint(commented, "nginx")[1])["http2_max_concurrent_streams <= 128"] == FAIL


def test_envoy_good_and_missing():
    assert not [c for lvl, c, _ in lint(ENVOY_OK, "envoy")[1] if lvl == FAIL]
    bad = ENVOY_OK.replace("max_requests_per_connection: 1000", "")
    assert _levels(lint(bad, "envoy")[1])["max_requests_per_connection set"] == FAIL


def test_istio_requires_envoy_knob():
    good = "kind: EnvoyFilter\nmax_concurrent_streams: 100\nconcurrency: 2\n"
    assert not [c for lvl, c, _ in lint(good, "istio")[1] if lvl == FAIL]
    bad = "kind: EnvoyFilter\nmetadata: {name: x}\n"
    assert any(lvl == FAIL for lvl, c, _ in lint(bad, "istio")[1])


def test_repo_examples_are_hardened():
    # regression guard: the shipped example configs must keep passing the required checks
    for rel in ("examples/nginx.conf", "examples/envoy.yaml"):
        text = open(os.path.join(ROOT, rel), encoding="utf-8").read()
        f = lint(text)[1]
        assert not [c for lvl, c, _ in f if lvl == FAIL], (rel, f)


def test_main_exit_codes(tmp_path, capsys):
    good = tmp_path / "n.conf"
    good.write_text(NGINX_OK)
    assert main([str(good)]) == 0
    bad = tmp_path / "b.conf"
    bad.write_text("server { listen 443 ssl; http2 on; }")   # no timeouts, no concurrency
    assert main([str(bad)]) == 1
