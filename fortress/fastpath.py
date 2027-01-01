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
import bisect
import logging

try:
    import fortress_accel as _accel
except ImportError:         # pragma: no cover - the extension is optional and absent by default
    _accel = None

log = logging.getLogger("fortress")
_broken = False             # set if the extension fails at runtime: we fall back to pure Python for good


def available():
    return _accel is not None and not _broken


def status():
    """selfcheck signal: 'rust' (accelerated), 'python' (extension not installed -- the default), or 'degraded'
    (installed but it failed at runtime, so the gate fell back to the pure-Python path automatically)."""
    if available():
        return "rust"
    return "degraded" if _accel is not None else "python"


def _disable(e):
    """Self-heal: a runtime error in the native extension must never fail a request. Log once, then use the
    pure-Python predicate (identical results, see the equivalence guarantee above) for the rest of the process."""
    global _broken
    if not _broken:
        _broken = True
        log.warning("fastpath: Rust accelerator failed (%s); falling back to pure Python", e)


def _range(net):
    """Inclusive [start, end] integer range of a network's addresses (IPv4 lives in the low 32 bits, matching
    the u128 the Rust side uses)."""
    return int(net.network_address), int(net.broadcast_address)


def overlaps_any(a, nets):
    """True if network `a` overlaps any same-version network in `nets`. Blocks use this (a ban touching a /64)."""
    same = [n for n in nets if n.version == a.version]
    if _accel is not None and not _broken:
        try:
            qs, qe = _range(a)
            return _accel.any_overlap(qs, qe, [_range(n) for n in same])
        except Exception as e:  # noqa: BLE001 - native failure -> pure-Python fallback, never a failed request
            _disable(e)
    return any(a.overlaps(n) for n in same)


def subnet_of_any(a, nets):
    """True if network `a` is fully contained in some same-version network in `nets`. Allows use this (an address
    group is allowed only if an entry covers ALL of it)."""
    same = [n for n in nets if n.version == a.version]
    if _accel is not None and not _broken:
        try:
            qs, qe = _range(a)
            return _accel.any_contains(qs, qe, [_range(n) for n in same])
        except Exception as e:  # noqa: BLE001
            _disable(e)
    return any(a.subnet_of(n) for n in same)


# --- O(log n) prepared form -----------------------------------------------------------------------------------
# The functions above are O(n) per call: fine for the small static/admin lists, but a deployment with a large
# ALLOW_IPS/BLOCK_IPS (or many admin bans) pays that scan on every request. Prepare() pre-reduces a net list ONCE
# (when it changes) to intervals sorted by start with a prefix-maximum of end, so membership becomes one binary
# search. Built per version; the two predicates both reduce to "among intervals with start <= bound, is max end
# >= need". The Rust Prepared holds the arrays on its side (a query marshals three ints); the pure-Python form
# (always built) uses bisect and is the fallback and the parity oracle. Results are identical to overlaps_any /
# subnet_of_any for the same net set -- the equivalence is fuzzed in tests/test_fastpath.py.
def _py_build(ranges):
    """ranges: iterable of (version, start, end) -> {version: (starts_sorted, prefix_max_end)}."""
    out = {}
    for v in (4, 6):
        rs = sorted((s, e) for ver, s, e in ranges if ver == v)
        starts, maxend, m = [], [], None
        for s, e in rs:
            m = e if m is None or e > m else m
            starts.append(s)
            maxend.append(m)
        out[v] = (starts, maxend)
    return out


def _py_hit(table, version, bound, need):
    starts, maxend = table[version]
    i = bisect.bisect_right(starts, bound)      # count of starts <= bound
    return i > 0 and maxend[i - 1] >= need


class Prepared:
    """A net list pre-reduced for O(log n) membership. Build once when the list changes, query per request via
    overlaps(addr_or_net) / contains(addr_or_net). Uses the Rust accelerator when available, else pure Python;
    either way identical to the linear overlaps_any / subnet_of_any."""

    def __init__(self, nets):
        ranges = [(n.version, _range(n)[0], _range(n)[1]) for n in nets]
        self._py = _py_build(ranges)
        self._rust = None
        if _accel is not None and not _broken:
            try:
                self._rust = _accel.Prepared(ranges)
            except Exception as e:  # noqa: BLE001 - fall back to the Python table
                _disable(e)

    def overlaps(self, a):
        """True if `a` (address or group) overlaps any prepared network -- blocks use this."""
        qs, qe = _range(a)
        if self._rust is not None:
            try:
                return self._rust.overlaps(a.version, qs, qe)
            except Exception as e:  # noqa: BLE001
                _disable(e)
        return _py_hit(self._py, a.version, qe, qs)

    def contains(self, a):
        """True if `a` is fully contained in some prepared network -- allows use this."""
        qs, qe = _range(a)
        if self._rust is not None:
            try:
                return self._rust.contains(a.version, qs, qe)
            except Exception as e:  # noqa: BLE001
                _disable(e)
        return _py_hit(self._py, a.version, qs, qe)
