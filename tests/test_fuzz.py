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


# ---------------------------------------------------------------- v28 additions
from fortress import breach as _B        # noqa: E402
from fortress import totp as _T          # noqa: E402
from fortress import fingerprint as _FP  # noqa: E402
from fortress import login as _L         # noqa: E402


@given(anytext)
def test_canon_output_is_safe(path):
    # canon() is deliberately a BOUNDED decoder (it unquotes exactly twice: a proxy decodes once, the app once),
    # NOT a fixpoint -- so a literal %25 survives and canon is intentionally not idempotent (see
    # test_gate.py: canon("/a%252525") == "/a%25"). The security invariants are that the classification path is
    # always absolute and can never carry a literal traversal escape, whatever the input.
    c = F.canon(path)
    assert c.startswith("/") and "/../" not in c + "/" and not c.endswith("/..")


@given(st.lists(anytext, min_size=1, max_size=4))
def test_keyring_verify_matches_sign_and_rejects_forgeries(parts):
    good = F._h(*parts)
    assert F._h_valid(good, *parts)                       # a signature we made always verifies
    assert not F._h_valid(good + "0", *parts)             # any altered signature never does
    assert not F._h_valid("", *parts)


@given(latin1, latin1)
def test_mfa_token_round_trip(sid, other):
    tok = F.issue_mfa(sid, 3600)
    assert F.mfa_ok(tok, sid)
    if other != sid:
        assert not F.mfa_ok(tok, other)                   # bound to exactly one session


@given(st.one_of(st.none(), anytext, st.integers()))
def test_mfa_ok_never_crashes_on_garbage(tok):
    assert F.mfa_ok(tok, "sid") in (True, False)


@given(st.one_of(st.none(), anytext, st.integers(), st.booleans()))
def test_totp_match_never_crashes(code):
    # _match tolerates any input type and only ever returns None or a (index, timestep) tuple
    out = _T._match(code, 1_700_000_000.0)
    assert out is None or (isinstance(out, tuple) and len(out) == 2)


@given(st.binary(max_size=500), st.sampled_from(["application/json", "application/x-www-form-urlencoded",
                                                 "multipart/form-data", "text/plain", ""]))
def test_breach_passwords_in_never_crashes(body, ctype):
    out = _B.passwords_in(body, ctype)
    assert isinstance(out, list) and all(isinstance(x, str) for x in out)


@given(anytext)
def test_breach_weak_reason_never_crashes(pw):
    r = _B.weak_reason(pw)
    assert r is None or isinstance(r, str)


@given(st.binary(max_size=500), st.sampled_from(["application/json", "application/x-www-form-urlencoded",
                                                 "multipart/form-data", ""]))
def test_login_parse_pairs_only_raises_malformed(body, ctype):
    try:
        pairs = _L._parse_pairs(body, ctype)
        assert isinstance(pairs, list)
    except _L.MalformedLogin:
        pass


@given(st.lists(st.tuples(st.binary(min_size=1, max_size=20), st.binary(max_size=80)), max_size=20),
       st.one_of(st.sampled_from(["GET", "POST", "PUT"]), anytext))
def test_ja4h_always_well_formed_and_header_safe(headers, method):
    scope = {"method": method, "http_version": "1.1", "headers": headers}
    fp = _FP.ja4h(scope)
    assert fp.count("_") == 3 and all(part for part in fp.split("_"))
    # The fingerprint is set as an HTTP header value, so it must never carry control bytes from any input
    # (Accept-Language / method are attacker-controlled): no CR, LF, NUL or other C0/C1/DEL characters.
    assert not any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in fp), repr(fp)
