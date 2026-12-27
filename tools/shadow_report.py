#!/usr/bin/env python3
"""Replay/report for shadow (audit-only) decisions.

Fortress does not store raw requests, so this is not a literal traffic-replay engine; instead it analyses the
"would-block" decisions Fortress already records when a rule (or the whole gate) runs in shadow/audit-only mode.
Point it at the JSON application log (LOG_FORMAT=json) or the tamper-evident audit log (AUDIT_LOG) -- in both,
shadow events appear as an object under the "event" key with type="shadow". It answers: "if I enforced this,
how much traffic would it have blocked, and which rules/paths/methods?"

Usage:
    python -m tools.shadow_report <logfile> [<logfile> ...] [--total N] [--top K]
    cat audit.log | python -m tools.shadow_report -            # read stdin

--total N   the number of requests observed over the same window (e.g. from your request metric), so the report
            can show would-block as a PERCENTAGE of traffic. Without it, absolute counts are shown.
--top K     show the K noisiest paths per rule (default 5).
"""
import argparse
import collections
import json
import sys


def _events(streams):
    """Yield each shadow 'event' dict found across the given line streams (robust to non-JSON / other logs)."""
    for stream in streams:
        for line in stream:
            line = line.strip()
            if not line or line[0] != "{":
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            ev = obj.get("event")
            if isinstance(ev, dict) and ev.get("type") == "shadow":
                yield ev


def main(argv=None):
    ap = argparse.ArgumentParser(description="Report what Fortress's shadow (audit-only) rules would have blocked.")
    ap.add_argument("files", nargs="+", help="JSON log / audit-log files, or - for stdin")
    ap.add_argument("--total", type=int, default=0, help="requests observed in the window (for a percentage)")
    ap.add_argument("--top", type=int, default=5, help="noisiest paths to show per rule")
    args = ap.parse_args(argv)

    streams = []
    for f in args.files:
        streams.append(sys.stdin if f == "-" else open(f, encoding="utf-8", errors="replace"))

    by_rule = collections.defaultdict(lambda: {"n": 0, "methods": collections.Counter(), "paths": collections.Counter()})
    total_wb = 0
    for ev in _events(streams):
        rule = ev.get("rule") or "(global shadow)"
        r = by_rule[rule]
        r["n"] += 1
        total_wb += 1
        r["methods"][str(ev.get("method", "?"))] += 1
        r["paths"][str(ev.get("path", "?"))] += 1

    def pct(n):
        return "" if not args.total else " (%.2f%% of %d requests)" % (100.0 * n / args.total, args.total)

    print("Shadow / audit-only report")
    print("=" * 60)
    if not total_wb:
        print("No shadow 'would-block' events found. (Is a rule or SHADOW_MODE in audit-only mode, and is this "
              "the right JSON log / audit log?)")
        return 0
    print("Total would-block decisions: %d%s\n" % (total_wb, pct(total_wb)))
    for rule, r in sorted(by_rule.items(), key=lambda kv: -kv[1]["n"]):
        print("Rule %s" % rule)
        print("  would block: %d%s" % (r["n"], pct(r["n"])))
        print("  methods: %s" % ", ".join("%s=%d" % (m, c) for m, c in r["methods"].most_common()))
        print("  top paths:")
        for path, c in r["paths"].most_common(args.top):
            print("    %6d  %s" % (c, path))
        print()
    print("Note: these are decisions a rule WOULD have made in enforce mode. Review them before flipping the "
          "rule's \"shadow\" off (or SHADOW_MODE). Fortress stores no raw requests; this reports recorded "
          "decisions, not a packet replay.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
