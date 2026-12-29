//! Optional Fortress accelerator: integer-range CIDR membership.
//!
//! Each network is pre-reduced (in Python, once) to an inclusive [start, end] range of its address as a u128
//! (IPv4 mapped into the low 32 bits of a u128, same as the Python side). These mirror ipaddress semantics:
//!   overlaps(a, n)  <=>  a.start <= n.end && n.start <= a.end
//!   a subnet_of n   <=>  n.start <= a.start && a.end <= n.end
//! The pure-Python fallback computes the identical predicate with the stdlib `ipaddress` module, so results are
//! identical whether or not this extension is built -- it only makes the per-request scan faster.
use pyo3::prelude::*;

/// True if the query range [qs, qe] overlaps ANY of `ranges`.
#[pyfunction]
fn any_overlap(qs: u128, qe: u128, ranges: Vec<(u128, u128)>) -> bool {
    ranges.iter().any(|&(s, e)| qs <= e && s <= qe)
}

/// True if the query range [qs, qe] is fully CONTAINED in ANY of `ranges` (query subnet-of a range).
#[pyfunction]
fn any_contains(qs: u128, qe: u128, ranges: Vec<(u128, u128)>) -> bool {
    ranges.iter().any(|&(s, e)| s <= qs && qe <= e)
}

#[pymodule]
fn fortress_accel(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(any_overlap, m)?)?;
    m.add_function(wrap_pyfunction!(any_contains, m)?)?;
    m.add("__doc__", "Optional Fortress CIDR-membership accelerator (pure-Python fallback exists).")?;
    Ok(())
}
