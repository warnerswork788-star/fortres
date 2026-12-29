"""Optional Rust fast-path, with a pure-Python fallback that is always present.

The hot per-request CIDR-membership scan in acl.match() -- "is this address in any block/allow network?" -- is
offloaded to a small Rust extension (accel/, built with maturin/cargo) WHEN it is installed. When it is not
(the default install, and CI), the identical predicate is computed with the stdlib `ipaddress` module. Results
are byte-for-byte the same either way; the extension only makes the scan faster under flood. selfcheck reports
`fastpath`.

This module owns the equivalence guarantee: both paths implement exactly
    overlaps_any(a, nets)  == any(a.overlaps(n) for n in nets if n.version == a.version)
    subnet_of_any(a, nets) == any(a.subnet_of(n) for n in nets if n.version == a.version)
"""
try:
    import fortress_accel as _accel
except ImportError:         # pragma: no cover - the extension is optional and absent by default
    _accel = None


def available():
    return _accel is not None


def _range(net):
    """Inclusive [start, end] integer range of a network's addresses (IPv4 lives in the low 32 bits, matching
    the u128 the Rust side uses)."""
    return int(net.network_address), int(net.broadcast_address)


def overlaps_any(a, nets):
    """True if network `a` overlaps any same-version network in `nets`. Blocks use this (a ban touching a /64)."""
    same = [n for n in nets if n.version == a.version]
    if _accel is not None:
        qs, qe = _range(a)
        return _accel.any_overlap(qs, qe, [_range(n) for n in same])
    return any(a.overlaps(n) for n in same)


def subnet_of_any(a, nets):
    """True if network `a` is fully contained in some same-version network in `nets`. Allows use this (an address
    group is allowed only if an entry covers ALL of it)."""
    same = [n for n in nets if n.version == a.version]
    if _accel is not None:
        qs, qe = _range(a)
        return _accel.any_contains(qs, qe, [_range(n) for n in same])
    return any(a.subnet_of(n) for n in same)
