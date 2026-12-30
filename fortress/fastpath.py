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
