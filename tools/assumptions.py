"""Validate / render the threat-model assumptions ledger (docs/assumptions.json).

The ledger separates what Fortress ENFORCES itself from what it RELIES ON its deployment (TLS terminator,
operator, IdP) to provide -- essential honesty for forward-auth deployments. It is machine-checkable: every
'enforced' assumption must point to module + test files that actually exist, so a claim can't outlive the defense
it describes.

    python -m tools.assumptions check            # validate the ledger (used in CI)
    python -m tools.assumptions render [--out docs/ASSUMPTIONS.md]

Exit 0 ok; 2 usage; 4 validation failed.
"""
from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEDGER = os.path.join(ROOT, "docs", "assumptions.json")
_LABELS = {"enforced": "Enforced by Fortress", "required_terminator": "Required of the TLS terminator / ingress",
           "required_operator": "Required of the operator", "required_idp": "Required of the IdP"}


def load():
    with open(LEDGER, encoding="utf-8") as fh:
        return json.load(fh)


def check(data=None):
    """Return (ok, problems). Validates structure, boundary values, unique ids, and that every 'enforced'
    assumption's evidence files exist on disk."""
    data = data or load()
    problems, seen = [], set()
    boundaries = set(data.get("boundaries", []))
    for a in data.get("assumptions", []):
        aid = a.get("id", "?")
        if aid in seen:
            problems.append("duplicate id %r" % aid)
        seen.add(aid)
        if not a.get("claim"):
            problems.append("%s: missing claim" % aid)
        if a.get("boundary") not in boundaries:
            problems.append("%s: unknown boundary %r" % (aid, a.get("boundary")))
        if a.get("boundary") == "enforced":
            ev = a.get("evidence") or []
            if not ev:
                problems.append("%s: 'enforced' but no evidence" % aid)
            for p in ev:
                if not os.path.exists(os.path.join(ROOT, p)):
                    problems.append("%s: evidence path does not exist: %s" % (aid, p))
    return (not problems), problems


def render(data=None):
    data = data or load()
    out = ["# Threat-model assumptions ledger", "",
           "What Fortress **enforces itself** vs what it **relies on the deployment** to provide. Generated from",
           "`docs/assumptions.json` and validated in CI (`python -m tools.assumptions check`) -- every *enforced*",
           "claim points to the module + test that back it, so this table cannot drift from the code.", ""]
    for b in data.get("boundaries", []):
        rows = [a for a in data["assumptions"] if a.get("boundary") == b]
        if not rows:
            continue
        out.append("## %s" % _LABELS.get(b, b))
        out.append("")
        if b == "enforced":
            out.append("| # | property | evidence |")
            out.append("|---|----------|----------|")
            for a in rows:
                out.append("| `%s` | %s | %s |" % (a["id"], a["claim"], ", ".join("`%s`" % e for e in a["evidence"])))
        else:
            out.append("| # | assumption |")
            out.append("|---|------------|")
            for a in rows:
                out.append("| `%s` | %s |" % (a["id"], a["claim"]))
        out.append("")
    return "\n".join(out)


def main(argv):
    if not argv or argv[0] not in ("check", "render"):
        print(__doc__)
        return 2
    if argv[0] == "check":
        ok, problems = check()
        if ok:
            print("assumptions ledger OK (%d assumptions; all enforced evidence present)"
                  % len(load()["assumptions"]))
            return 0
        for p in problems:
            print("FAIL:", p)
        return 4
    md = render()
    if "--out" in argv:
        open(argv[argv.index("--out") + 1], "w", encoding="utf-8").write(md + "\n")
        print("wrote", argv[argv.index("--out") + 1])
    else:
        print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
