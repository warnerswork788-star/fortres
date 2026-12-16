"""Verify a Fortress tamper-evident audit log.

Usage:  SERVER_SECRET=... python -m tools.verify_audit <file> [<file> ...]

Recomputes each file's keyed hash chain (the key is derived from SERVER_SECRET, which must match the server
that wrote the file). Exits non-zero if any file's chain is broken -- a line edited, removed, reordered or
appended without the key -- and prints where the break is. Safe to run in CI or a cron integrity check.
"""
import sys

from fortress.audit import verify_file


def main(argv):
    if not argv:
        print(__doc__.strip())
        return 2
    bad = 0
    for path in argv:
        ok, count, problem = verify_file(path)
        if ok:
            print("OK    %s  (%d records, chain intact)" % (path, count))
        else:
            bad += 1
            print("BROKEN %s  after %d good records: %s" % (path, count, problem))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
