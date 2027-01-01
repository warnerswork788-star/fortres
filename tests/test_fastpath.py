"""Optional Rust CIDR-match accelerator (fortress/fastpath.py + accel/). The pure-Python fallback is always
present and is the source of truth; when the extension is built, it must agree byte-for-byte. These tests pin
the fallback's correctness and, when the extension is importable, assert exact equivalence over random inputs."""
import ipaddress
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import fastpath as FP   # noqa: E402

NETS = [ipaddress.ip_network(c) for c in
        ("10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12", "203.0.113.0/24", "2001:db8::/32", "::ffff:0:0/96")]


def _ref_overlap(a, nets):
    return any(a.overlaps(n) for n in nets if n.version == a.version)


def _ref_contain(a, nets):
    return any(a.subnet_of(n) for n in nets if n.version == a.version)


def test_fallback_matches_ipaddress_semantics():
    for s in ("10.1.2.3", "192.168.5.5", "8.8.8.8", "203.0.113.9", "2001:db8::1", "2001:dead::1"):
        a = ipaddress.ip_network(s)
        assert FP.overlaps_any(a, NETS) == _ref_overlap(a, NETS)
        assert FP.subnet_of_any(a, NETS) == _ref_contain(a, NETS)
    # an address GROUP (a /64 ban) overlaps a block but isn't subnet-of a /32 unless fully covered
    g = ipaddress.ip_network("2001:db8:0:1::/64")
    assert FP.overlaps_any(g, NETS) is True and FP.subnet_of_any(g, NETS) is True
    big = ipaddress.ip_network("2001::/16")
    assert FP.subnet_of_any(big, NETS) is False


def test_version_isolation():
    v4 = ipaddress.ip_network("10.0.0.1")
    assert FP.overlaps_any(v4, [ipaddress.ip_network("::/0")]) is False   # v6 net never matches a v4 query


def _rand_net(rng):
    if rng.random() < 0.5:
        bits = rng.randint(8, 32)
        return ipaddress.ip_network((rng.getrandbits(32), bits), strict=False)
    bits = rng.randint(16, 128)
    return ipaddress.ip_network((rng.getrandbits(128), bits), strict=False)


def test_rust_equivalence_when_built():
    import importlib
    if importlib.util.find_spec("fortress_accel") is None:
        import pytest
        pytest.skip("fortress_accel extension not built (optional accelerator)")
    assert FP.available()
    rng = random.Random(1234)
    pool = [_rand_net(rng) for _ in range(40)]
    for _ in range(3000):
        a = _rand_net(rng)
        nets = rng.sample(pool, rng.randint(0, 10))
        assert FP.overlaps_any(a, nets) == _ref_overlap(a, nets), (a, nets)
        assert FP.subnet_of_any(a, nets) == _ref_contain(a, nets), (a, nets)


def test_prepared_matches_linear_and_ipaddress():
    """The O(log n) prepared form must give byte-identical answers to the linear scan and to ipaddress, for both
    predicates, over random net sets -- whichever backend (Rust Prepared or the pure-Python bisect fallback) is
    active. This is the equivalence the acl block/allow fast path relies on."""
    rng = random.Random(99)
    for _ in range(4000):
        nets = [_rand_net(rng) for _ in range(rng.randint(0, 14))]
        a = _rand_net(rng)
        prep = FP.Prepared(nets)
        assert prep.overlaps(a) == _ref_overlap(a, nets) == FP.overlaps_any(a, nets), (a, nets)
        assert prep.contains(a) == _ref_contain(a, nets) == FP.subnet_of_any(a, nets), (a, nets)


def test_prepared_edges():
    """Empty set, a /0 covering everything, exact-match, and version isolation."""
    import ipaddress
    assert FP.Prepared([]).overlaps(ipaddress.ip_network("1.2.3.4")) is False
    allv4 = FP.Prepared([ipaddress.ip_network("0.0.0.0/0")])
    assert allv4.overlaps(ipaddress.ip_network("8.8.8.8")) is True
    assert allv4.contains(ipaddress.ip_network("10.0.0.0/8")) is True
    assert allv4.overlaps(ipaddress.ip_network("::1")) is False        # v4 /0 never matches a v6 query
    exact = FP.Prepared([ipaddress.ip_network("203.0.113.0/24")])
    assert exact.overlaps(ipaddress.ip_network("203.0.113.9")) is True
    assert exact.contains(ipaddress.ip_network("203.0.113.0/25")) is True
    assert exact.contains(ipaddress.ip_network("203.0.0.0/16")) is False   # query larger than the only entry
