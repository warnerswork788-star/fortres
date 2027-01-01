"""Build or verify a runtime compliance attestation -- a signed snapshot of the controls this deployment
enforces and the integrity of its audit chain.

    fortress attest build  [--out FILE] [--audit PATH ...]   # print (or write) a signed attestation
    fortress attest verify FILE                              # recompute the signature (exit 4 on mismatch)

Run with the deployment's SERVER_SECRET (or EVIDENCE_SIGNING_KEY) so the signature is real and verifiable. With
--audit you can point at specific chain files; by default it discovers them from AUDIT_LOG. Stdlib only."""
import json
import sys


def main(argv):
    if not argv or argv[0] not in ("build", "verify"):
        sys.stderr.write("usage: fortress attest build [--out FILE] [--audit PATH ...] | verify FILE\n")
        return 2
    from fortress import attest

    if argv[0] == "build":
        out, paths, rest, i = None, [], argv[1:], 0
        while i < len(rest):
            if rest[i] == "--out" and i + 1 < len(rest):
                out, i = rest[i + 1], i + 2
            elif rest[i] == "--audit" and i + 1 < len(rest):
                paths.append(rest[i + 1])
                i += 2
            else:
                sys.stderr.write("unknown argument: %s\n" % rest[i])
                return 2
        att = attest.build(audit_paths=paths or None)
        doc = json.dumps(att, indent=2, sort_keys=True)
        if out:
            with open(out, "w", encoding="utf-8") as fh:
                fh.write(doc + "\n")
            sys.stderr.write("wrote %s (signed=%s)\n" % (out, att["signature"].get("signed")))
        else:
            sys.stdout.write(doc + "\n")
        return 0

    if len(argv) < 2:
        sys.stderr.write("usage: fortress attest verify FILE\n")
        return 2
    try:
        with open(argv[1], encoding="utf-8") as fh:
            att = json.load(fh)
    except (OSError, ValueError) as e:
        sys.stderr.write("cannot read attestation: %s\n" % e)
        return 2
    ok, why = attest.verify(att)
    sys.stdout.write(("OK" if ok else "FAIL: " + why) + "\n")
    return 0 if ok else 4
