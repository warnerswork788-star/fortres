"""Cross-check a Fortress audit log against its external transparency anchors.

Usage:  SERVER_SECRET=... python -m tools.verify_anchor <audit-log> <anchor-file>

The audit log is a local hash chain (verify it with tools.verify_audit). The anchor file is an append-only
witness -- ideally on WORM / object-lock storage in a DIFFERENT trust domain -- to which Fortress periodically
publishes the signed chain HEAD. This tool confirms the log still matches every witnessed head, so a log that was
REWRITTEN or TRUNCATED after being witnessed is detected even if the rewritten chain re-verifies internally
(an attacker who holds the key can forge a consistent chain, but cannot change heads already on the witness).
Exits non-zero on any mismatch. Safe for CI / cron integrity checks.
"""
import sys

from fortress.audit import verify_anchors


def main(argv):
    if len(argv) != 2:
        print(__doc__.strip())
        return 2
    ok, msg = verify_anchors(argv[0], argv[1])
    print(("OK    " if ok else "TAMPER ") + msg)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
