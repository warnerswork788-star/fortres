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

/// Build the O(log n) query structure for ONE version: intervals sorted by start, with a prefix-maximum of end.
/// With it, both predicates reduce to one binary search + one compare:
///   overlaps [qs,qe]  <=>  among intervals with start <= qe, the max end >= qs
///   contains [qs,qe]  <=>  among intervals with start <= qs, the max end >= qe
/// (prefix_max_end is monotonic, so the rightmost interval with start <= bound carries the max end of the whole
/// prefix.) This is exactly what the pure-Python fallback computes with bisect, so results are identical.
fn build(mut r: Vec<(u128, u128)>) -> (Vec<u128>, Vec<u128>) {
    r.sort_unstable();
    let (mut starts, mut maxend) = (Vec::with_capacity(r.len()), Vec::with_capacity(r.len()));
    let mut m: u128 = 0;
    for (i, (s, e)) in r.into_iter().enumerate() {
        m = if i == 0 || e > m { e } else { m };
        starts.push(s);
        maxend.push(m);
    }
    (starts, maxend)
}

fn hit(starts: &[u128], maxend: &[u128], bound: u128, need: u128) -> bool {
    let i = starts.partition_point(|&x| x <= bound);   // count of starts <= bound
    i > 0 && maxend[i - 1] >= need
}

/// A prepared set of networks for O(log n) membership. Built ONCE (when the block/allow list changes) and queried
/// many times per request. `ranges` are (version, start, end) with IPv4 in the low 32 bits of a u128, as Python
/// pre-reduces them. The arrays live here on the Rust side, so a query marshals only three integers.
#[pyclass]
struct Prepared {
    s4: Vec<u128>,
    m4: Vec<u128>,
    s6: Vec<u128>,
    m6: Vec<u128>,
}

#[pymethods]
impl Prepared {
    #[new]
    fn new(ranges: Vec<(u8, u128, u128)>) -> Self {
        let r4 = ranges.iter().filter(|r| r.0 == 4).map(|r| (r.1, r.2)).collect();
        let r6 = ranges.iter().filter(|r| r.0 == 6).map(|r| (r.1, r.2)).collect();
        let (s4, m4) = build(r4);
        let (s6, m6) = build(r6);
        Prepared { s4, m4, s6, m6 }
    }

    /// True if network [qs,qe] of `version` overlaps any prepared network of that version.
    fn overlaps(&self, version: u8, qs: u128, qe: u128) -> bool {
        if version == 4 { hit(&self.s4, &self.m4, qe, qs) } else { hit(&self.s6, &self.m6, qe, qs) }
    }

    /// True if network [qs,qe] of `version` is fully contained in some prepared network of that version.
    fn contains(&self, version: u8, qs: u128, qe: u128) -> bool {
        if version == 4 { hit(&self.s4, &self.m4, qs, qe) } else { hit(&self.s6, &self.m6, qs, qe) }
    }
}

#[pymodule]
fn fortress_accel(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(any_overlap, m)?)?;
    m.add_function(wrap_pyfunction!(any_contains, m)?)?;
    m.add_class::<Prepared>()?;
    m.add("__doc__", "Optional Fortress CIDR-membership accelerator (pure-Python fallback exists).")?;
    Ok(())
}
