"""Internal workload CA for SPIFFE-style mTLS identities.

    fortress ca init   [--cn NAME] [--out-cert ca.crt] [--out-key ca.key]
    fortress ca issue  <spiffe://trust-domain/path> --ca-cert ca.crt --ca-key ca.key [--ttl 3600]
                       [--out-cert leaf.crt] [--out-key leaf.key]
    fortress ca verify <leaf.crt> --ca-cert ca.crt

Issues short-lived EC leaf certs whose SAN carries a SPIFFE URI. Private keys are written 0600. Exit 4 = a
verify that failed; 2 = usage error.
"""
import os
import sys


def _opt(argv, name, default=None):
    return argv[argv.index(name) + 1] if name in argv and argv.index(name) + 1 < len(argv) else default


def _positional(argv):
    out = []
    skip = False
    for a in argv:
        if skip:
            skip = False
            continue
        if a.startswith("--"):
            skip = True          # assume every --flag takes a value
            continue
        out.append(a)
    return out


def _write(path, data, secret=False):
    if secret:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    else:
        with open(path, "wb") as fh:
            fh.write(data)
    sys.stderr.write("wrote %s\n" % path)


def main(argv):
    if not argv or argv[0] not in ("init", "issue", "verify"):
        sys.stderr.write(__doc__)
        return 2
    from fortress import workload_ca as CA
    cmd, rest = argv[0], argv[1:]

    if cmd == "init":
        cert, key = CA.self_signed_ca(common_name=_opt(rest, "--cn", "Fortress Workload CA"))
        _write(_opt(rest, "--out-cert", "ca.crt"), cert)
        _write(_opt(rest, "--out-key", "ca.key"), key, secret=True)
        return 0

    if cmd == "issue":
        pos = _positional(rest)
        ca_cert, ca_key = _opt(rest, "--ca-cert"), _opt(rest, "--ca-key")
        if not pos or not ca_cert or not ca_key:
            sys.stderr.write("usage: fortress ca issue <spiffe://...> --ca-cert ca.crt --ca-key ca.key [--ttl N]\n")
            return 2
        try:
            cert, key = CA.issue(pos[0], open(ca_cert, "rb").read(), open(ca_key, "rb").read(),
                                 ttl_seconds=int(_opt(rest, "--ttl", "3600")))
        except (CA.CAError, OSError, ValueError) as e:
            sys.stderr.write("error: %s\n" % e)
            return 2
        out_cert, out_key = _opt(rest, "--out-cert"), _opt(rest, "--out-key")
        if out_cert or out_key:
            _write(out_cert or "leaf.crt", cert)
            _write(out_key or "leaf.key", key, secret=True)
        else:
            sys.stdout.buffer.write(cert + key)
        return 0

    # verify
    pos = _positional(rest)
    ca_cert = _opt(rest, "--ca-cert")
    if not pos or not ca_cert:
        sys.stderr.write("usage: fortress ca verify <leaf.crt> --ca-cert ca.crt\n")
        return 2
    try:
        ok, why = CA.verify(open(pos[0], "rb").read(), open(ca_cert, "rb").read())
    except OSError as e:
        sys.stderr.write("error: %s\n" % e)
        return 2
    sid = CA.spiffe_id_of(open(pos[0], "rb").read())
    sys.stdout.write(("OK %s" % (sid or "")) if ok else ("FAIL: " + why))
    sys.stdout.write("\n")
    return 0 if ok else 4
