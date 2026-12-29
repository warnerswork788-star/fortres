# fortress_accel — optional Rust fast-path

An **optional** accelerator for Fortress's hot per-request CIDR-membership scan (`acl.match`). It is **not
required**: `fortress/fastpath.py` falls back to a pure-Python implementation with identical results when this
extension isn't installed (the default, and CI). Building it only makes the block/allow scan faster under flood.

## Build & install (into your Fortress venv)
```
pip install maturin        # build tool (or: requirements-accel.txt)
cd accel && maturin develop --release     # builds + installs `fortress_accel` into the active venv
```
Then `selfcheck` reports `"fastpath": "rust"` (otherwise `"python"`). Equivalence between the two paths is
guaranteed by `tests/test_fastpath.py`, which checks the Rust output against the stdlib `ipaddress` result over
thousands of random IPs/CIDRs whenever the extension is present.

## Why it's out of the core
It adds a compiled dependency and a Rust toolchain to the build. Keeping it optional means the default install,
the Docker image, and CI stay pure-Python and unaffected; operators who want the speedup opt in explicitly.
