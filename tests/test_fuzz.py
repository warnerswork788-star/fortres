"""Property-based fuzzing of every parser that touches attacker-controlled input.

Each property says what must hold for ANY input: never crash, and only ever return safe values.
Run:  pytest -q tests/test_fuzz.py          (HYPOTHESIS_PROFILE=deep for a much longer run)
"""
import asyncio
import ipaddress
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_security  # noqa: E402  (sets the test environment and imports the app)

F = test_security.F

from hypothesis import HealthCheck, given, settings, strategies as st  # noqa: E402

settings.register_profile("default", max_examples=400, deadline=None,
                          suppress_health_check=[HealthCheck.too_slow])
settings.register_profile("deep", max_examples=20000, deadline=None,
                          suppress_health_check=[HealthCheck.too_slow])
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "default"))

latin1 = st.text(alphabet=st.characters(max_codepoint=0xFF), max_size=300)
anytext = st.text(max_size=300)
ip_like = st.one_of(st.ip_addresses().map(str), latin1,
                    st.ip_addresses(v=6).map(lambda a: "%s%%%s" % (a, "eth0")))


def _valid_identity(v):
    if v == "unknown":
        return True
    try:
        ipaddress.ip_network(v, strict=True)
        return True
    except ValueError:
        return False


@given(st.lists(ip_like, max_size=8), st.sampled_from(["127.0.0.1", "8.8.8.8", ""]))
def test_client_ip_never_crashes_and_is_normalised(hops, peer):
    headers = [(b"x-forwarded-for", ", ".join(hops).encode("latin1", "replace"))]
    scope = {"client": (peer, 1) if peer else None, "headers": headers}
    assert _valid_identity(F.client_ip(scope))


@given(st.lists(st.tuples(st.binary(min_size=1, max_size=20), st.binary(max_size=100)), max_size=30))
def test_parse_headers_never_crashes(headers):
    h, dup = F.parse_headers({"headers": [(k.lower(), v) for k, v in headers]})
    assert isinstance(h, dict) and isinstance(dup, set)


@given(latin1)
def test_hostname_never_crashes(v):
    assert isinstance(F.hostname(v), str)


@given(anytext)
def test_canon_always_absolute(path):
    out = F.canon(path)
    assert out.startswith("/") and "/../" not in out + "/"


@given(latin1, latin1, st.one_of(st.none(), latin1))
def test_forged_sessions_never_verify(token, ua, csrf):
    assert F.check_session(token, ua, "1.2.3.4", csrf) is False


@given(st.dictionaries(st.sampled_from(["sec-fetch-site", "sec-fetch-dest", "origin", "referer", "host", "accept"]),
                       latin1))
def test_forced_request_never_crashes(h):
    assert F.forced_request(h) in (True, False)


@given(latin1, st.sampled_from(["zt_clearance", "__Host-zt_clearance"]))
def test_cookie_value_never_crashes(header, name):
    v = F.cookie_value(header, name)
    assert v is None or isinstance(v, str)


@given(st.one_of(anytext, st.integers(), st.none(), st.lists(st.integers())))
def test_clean_text_output_is_always_safe(v):
    out = F.clean_text(v)
    if out is not None:
        assert 1 <= len(out) <= 200 and not F.TEXT_CTRL.search(out) and not F.BIDI.search(out)


@given(st.lists(anytext, min_size=1, max_size=5), st.lists(anytext, min_size=1, max_size=5))
def test_mac_is_injective(a, b):
    if a != b:
        assert F._h(*a) != F._h(*b)


class _Req:
    def __init__(self, body):
        self._b = body

    async def body(self):
        return self._b


@given(st.binary(max_size=2000))
def test_read_json_only_raises_value_errors(body):
    try:
        out = asyncio.run(F.read_json(_Req(body)))
        assert isinstance(out, dict)
    except (ValueError, RecursionError):
        pass


@given(latin1)
def test_suspicious_never_crashes(t):
    assert F.suspicious(t) in (True, False)


@given(ip_like)
def test_normalize_ip_never_crashes(v):
    out = F.normalize_ip(v)
    assert out is None or _valid_identity(out)


@given(st.lists(ip_like, max_size=6), st.lists(ip_like, max_size=3), st.sampled_from(["127.0.0.1", "8.8.8.8"]))
def test_client_ip_with_cloudflare_headers(hops, cf, peer):
    hops = hops + ["104.16.0.5"]
    headers = [(b"x-forwarded-for", ", ".join(hops).encode("latin1", "replace"))]
    headers += [(b"cf-connecting-ip", v.encode("latin1", "replace")) for v in cf]
    out = F.client_ip({"client": (peer, 1), "headers": headers})
    assert _valid_identity(out)
    if peer == "8.8.8.8":
        assert out == "8.8.8.8"          # an untrusted peer can never choose its identity
