"""Offline policy testing & diffing -- safe change velocity for the authorization policy.

Signed, epoch-fenced bundles stop a *tampered* policy; this stops a *wrong* one. Before you roll a new policy
file out, run it against request fixtures (or anonymised access logs) and see exactly what changes:

  python -m tools.policy_check test <policy.json> <fixtures.json>
      Evaluate each fixture against the policy. If a fixture carries "expect": "allow"|"deny", assert it.
      Exits non-zero if any expectation fails -- wire it into CI for the policy file.

  python -m tools.policy_check diff <old-policy.json> <new-policy.json> <requests.json>
      Evaluate every request under BOTH policies and print only the decisions that FLIP (allow<->deny),
      so a reviewer sees precisely which routes/identities a change gains or loses before rollout.
      Exits non-zero if anything flips (so a surprising change blocks CI until acknowledged with --accept-flips).

A policy file is the same JSON the gateway loads (POLICY_FILE): a list of rules, or {"rules": [...]}, each
{"path","methods"?,"require"?,"shadow"?}. A request/fixture is {"path","method"?, "identity"?, "expect"?} where
identity is null (anonymous) or {"sub","email","groups","roles"} -- exactly the shape policy.identity_of returns.
"""
import json
import sys

from fortress.policy import decide_with


def _rules(path):
    doc = json.load(open(path, encoding="utf-8"))
    rules = doc["rules"] if isinstance(doc, dict) and "rules" in doc else doc
    default = doc.get("default", "allow") if isinstance(doc, dict) else "allow"
    if not isinstance(rules, list):
        raise SystemExit("%s: expected a list of rules or {\"rules\": [...]}" % path)
    return rules, default


def _requests(path):
    reqs = json.load(open(path, encoding="utf-8"))
    reqs = reqs.get("requests", reqs) if isinstance(reqs, dict) else reqs
    if not isinstance(reqs, list):
        raise SystemExit("%s: expected a list of requests" % path)
    return reqs


def _label(ident):
    if not ident:
        return "anon"
    return ident.get("sub") or ident.get("email") or "+".join(ident.get("groups", []) or ident.get("roles", [])) or "id"


def cmd_test(policy_path, fixtures_path):
    rules, default = _rules(policy_path)
    reqs = _requests(fixtures_path)
    fails, checked = [], 0
    for r in reqs:
        allow, reason = decide_with(rules, r.get("default", default), r["path"], r.get("method", "GET"),
                                    r.get("identity"))
        verdict = "allow" if allow else "deny"
        exp = r.get("expect")
        if exp is not None:
            checked += 1
            if exp != verdict:
                fails.append((r, verdict, reason, exp))
        print("  %-5s %-28s %-10s %s" % (verdict, r["path"], _label(r.get("identity")),
                                         ("[%s]" % reason) + ((" EXPECTED %s" % exp) if exp and exp != verdict else "")))
    print("\n%d request(s), %d with expectations, %d failed" % (len(reqs), checked, len(fails)))
    return 1 if fails else 0


def cmd_diff(old_path, new_path, requests_path, accept=False):
    old_rules, old_def = _rules(old_path)
    new_rules, new_def = _rules(new_path)
    reqs = _requests(requests_path)
    flips = []
    for r in reqs:
        a_old = decide_with(old_rules, r.get("default", old_def), r["path"], r.get("method", "GET"), r.get("identity"))[0]
        a_new = decide_with(new_rules, r.get("default", new_def), r["path"], r.get("method", "GET"), r.get("identity"))[0]
        if a_old != a_new:
            flips.append((r, "allow" if a_old else "deny", "allow" if a_new else "deny"))
    for r, was, now in flips:
        arrow = "GAINS access" if now == "allow" else "LOSES access"
        print("  %s -> %s  %-26s %-10s %s %s"
              % (was, now, r["path"], r.get("method", "GET"), _label(r.get("identity")), arrow))
    print("\n%d request(s), %d decision(s) flip" % (len(reqs), len(flips)))
    if flips and not accept:
        print("flips present; re-run with --accept-flips once reviewed to exit 0.")
    return 0 if (not flips or accept) else 1


def main(argv):
    if len(argv) >= 3 and argv[0] == "test":
        return cmd_test(argv[1], argv[2])
    if len(argv) >= 4 and argv[0] == "diff":
        return cmd_diff(argv[1], argv[2], argv[3], accept="--accept-flips" in argv)
    print(__doc__.strip())
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
