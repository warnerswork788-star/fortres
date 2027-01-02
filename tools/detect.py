"""Scan Fortress audit log(s) for security incidents (XDR-lite).

    fortress detect <audit.log> [more.log ...] [--json]

Reads the tamper-evident audit records, extracts each security event (plus its timestamp), and reports correlated
incidents -- credential-stuffing, policy/authz probing, block storms, agent abuse -- via fortress.detect.analyze.
Exit code is 1 when incidents are found (so a cron / CI step can alert on it), 0 when clean, 2 on a usage error.
"""
import json
import sys


def main(argv):
    files = [a for a in argv if not a.startswith("-")]
    as_json = "--json" in argv
    if not files:
        sys.stderr.write("usage: fortress detect <audit.log> [more.log ...] [--json]\n")
        return 2
    from fortress import detect

    events = []
    for path in files:
        try:
            with open(path, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    ev = rec.get("event")
                    if isinstance(ev, dict):
                        events.append(dict(ev, ts=rec.get("ts")))
        except OSError as e:
            sys.stderr.write("cannot read %s: %s\n" % (path, e))
            return 2

    incidents = detect.analyze(events)
    if as_json:
        sys.stdout.write(json.dumps(incidents, indent=2) + "\n")
    else:
        if not incidents:
            sys.stdout.write("no incidents in %d events\n" % len(events))
        for inc in incidents:
            sys.stdout.write("[%s] %s: %s=%s  %d events within %ds (threshold %d)\n" % (
                inc["severity"].upper(), inc["rule"], inc["key_field"], inc["key"],
                inc["count"], inc["window"], inc["threshold"]))
    return 1 if incidents else 0
