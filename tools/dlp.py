"""Scan a file (or stdin) for sensitive data (DLP).

    fortress dlp <file|-> [--json]      # report sensitive data classes found
    fortress dlp <file|-> --redact      # write the masked content to stdout instead

Finds credit-card numbers (Luhn-checked), US SSNs, AWS keys, JWTs, PEM private keys, bearer tokens and emails.
Exit 1 when anything sensitive is found (for a pre-commit / CI / export gate), 0 when clean, 2 on a usage error.
"""
import json
import sys


def main(argv):
    flags = {a for a in argv if a.startswith("--")}
    args = [a for a in argv if not a.startswith("--")]
    if not args:
        sys.stderr.write("usage: fortress dlp <file|-> [--json] [--redact]\n")
        return 2
    src = args[0]
    try:
        text = sys.stdin.read() if src == "-" else open(src, encoding="utf-8", errors="replace").read()
    except OSError as e:
        sys.stderr.write("cannot read %s: %s\n" % (src, e))
        return 2

    from fortress import dlp
    if "--redact" in flags:
        sys.stdout.write(dlp.redact(text))
        return 0
    found = dlp.findings(text)
    if "--json" in flags:
        sys.stdout.write(json.dumps(found, indent=2) + "\n")
    elif not found:
        sys.stdout.write("no sensitive data found\n")
    else:
        for f in found:
            sys.stdout.write("%-13s x%d  e.g. %s\n" % (f["type"], f["count"], f["sample"]))
    return 1 if found else 0
