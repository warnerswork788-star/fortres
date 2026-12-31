"""Mutation testing of Fortress's security checks: plant one small bug at a time in the functions that decide who
gets in, run the tests, and report every bug the tests did NOT catch ("survivors"). Each survivor is a check no
test would notice breaking. The bugs:

    compare   flip a comparison: < and <=, == and !=, in and not in, is and is not (off-by-one, inverted checks)
    boolop    swap and/or (a condition too loose or too strict)
    not       drop a `not` (inverted logic)
    allow     turn a refusal (return 4xx/5xx) into "let it through" (a forgotten check)
    number    add one to a whole number (a limit, a size, a time, a status code)
    delete    remove a statement that only does something (a call, an await, a store write, ctx["x"] = ...)

Which code: TARGETS (the functions that make security decisions), or with --all every function in SECURITY_MODULES,
so the choice of functions isn't a judgment call.

    python tools/mutate.py                       # default targets, unit tests, 4 workers
    python tools/mutate.py --list                # only list the mutants
    python tools/mutate.py --all                 # every function in the security modules
    python tools/mutate.py --files fortress/login.py   # only one file's mutants
    python tools/mutate.py --cmd "python attacks/run_attacks.py memory" --only 12,40   # re-check survivors
"""
import argparse
import ast
import concurrent.futures as cf
import os
import shutil
import signal
# A developer tool: it runs the test command on copies of this repo.
import subprocess  # nosec B404
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGETS = {
    "fortress/middleware.py": ["gate", "forward_auth"],
    "fortress/helpers.py": ["client_ip", "client_addr", "check_session", "forced_request", "strike", "_trusted",
                            "hostname", "canon", "suspicious", "sliding_incr", "hit"],
    "fortress/gateway.py": ["_is_open", "foreign_ws_origin", "forward_headers", "proxy"],
    "fortress/acl.py": ["match", "_too_broad", "as_network"],
    "fortress/login.py": ["is_login", "account_name", "allowed", "judge"],
    "fortress/feeds.py": ["_urls", "_unsafe", "parse", "overlaps", "__contains__", "refresh", "_schedule", "blocked"],
    "fortress/networks.py": ["network_of", "of", "owner_verdict"],
    "fortress/apikeys.py": ["client_name", "path_allowed", "_parse"],
    "fortress/routes.py": ["_hosting_bits", "challenge", "verify"],
    "fortress/admin_api.py": ["admin", "_in_nets"],
}
# --all: every function in these. Left out: stores.py (storage backends; the mutation run uses the in-memory one),
# observability.py (logs, metrics, alerts) and config.py (settings are read once, at import, outside functions).
SECURITY_MODULES = ["fortress/middleware.py", "fortress/helpers.py", "fortress/gateway.py", "fortress/acl.py",
                    "fortress/login.py", "fortress/feeds.py", "fortress/networks.py", "fortress/apikeys.py",
                    "fortress/routes.py", "fortress/admin_api.py", "fortress/crawlers.py", "fortress/protocol.py",
                    "fortress/policy.py",
                    "fortress/dpop.py",
                    "fortress/egress.py",
                    "fortress/breach.py",]
# Calls whose removal or numbers no security test should depend on: logging and monitoring.
QUIET = {"log", "logging", "METRICS", "security_event", "ALERTS", "gauge", "print", "record_verdict", "store_down",
         "upstream_down", "_diag"}
# Reviewed planted bugs that change nothing a test could observe (see the file for each reason).
ACCEPTED_FILE = os.path.join(ROOT, "tools", "mutation-accepted.txt")


def accepted():
    out = set()
    if os.path.exists(ACCEPTED_FILE):
        for line in open(ACCEPTED_FILE, encoding="utf-8"):
            if line.strip() and not line.startswith("#"):
                path, fn, kind, col, rest = (x.strip() for x in line.split(" | ", 4))
                out.add((path, fn, kind, int(col), rest.rsplit(" | ", 1)[0].strip()))
    return out


SWAP = {ast.Lt: ast.LtE, ast.LtE: ast.Lt, ast.Gt: ast.GtE, ast.GtE: ast.Gt, ast.Eq: ast.NotEq, ast.NotEq: ast.Eq,
        ast.In: ast.NotIn, ast.NotIn: ast.In, ast.Is: ast.IsNot, ast.IsNot: ast.Is}


def _refusal(node):
    """`return 403, "..."`-style refusals (a status 4xx/5xx first)."""
    if not isinstance(node, ast.Return):
        return False
    v = node.value
    return (isinstance(v, ast.Tuple) and v.elts and isinstance(v.elts[0], ast.Constant)
            and isinstance(v.elts[0].value, int) and 400 <= v.elts[0].value <= 599)


def _quiet_call(node):
    f = node.func
    while isinstance(f, ast.Attribute):
        f = f.value
    return isinstance(f, ast.Name) and f.id in QUIET


skipped = [0]          # mutants left out because they are in ACCEPTED_FILE


def mutants(path, funcs):
    """funcs: names to mutate, or None for every function in the file."""
    src = open(os.path.join(ROOT, path)).read()
    tree = ast.parse(src)
    lines, ok = src.splitlines(), accepted()
    out = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or (funcs is not None and fn.name not in funcs):
            continue
        quiet = {id(n) for c in ast.walk(fn) if isinstance(c, ast.Call) and _quiet_call(c) for n in ast.walk(c)}
        nested = {id(n) for d in ast.walk(fn) if d is not fn and isinstance(d, (ast.FunctionDef, ast.AsyncFunctionDef))
                  and (funcs is None or d.name in funcs) for n in ast.walk(d)}   # mutated as their own function
        first = fn.body[0] if fn.body and isinstance(fn.body[0], ast.Expr) and isinstance(
            getattr(fn.body[0], "value", None), ast.Constant) else None       # the docstring
        for node in ast.walk(fn):
            if id(node) in nested or id(node) in quiet or node is first:
                continue
            if isinstance(node, ast.Expr) and id(getattr(node.value, "value", node.value)) in quiet:
                continue                        # a statement that only logs: removing it changes no decision
            kinds = []
            if isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in SWAP:
                kinds.append("compare")
            if isinstance(node, ast.BoolOp):
                kinds.append("boolop")
            if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
                kinds.append("not")
            if _refusal(node):
                kinds.append("allow")
            if isinstance(node, ast.Constant) and type(node.value) is int:
                kinds.append("number")
            if (isinstance(node, ast.Expr) and isinstance(node.value, (ast.Call, ast.Await))) or isinstance(
                    node, ast.AugAssign) or (isinstance(node, ast.Assign) and all(
                    isinstance(t, (ast.Attribute, ast.Subscript)) for t in node.targets)):
                kinds.append("delete")
            for k in kinds:
                key = (path, fn.name, k, node.col_offset, lines[node.lineno - 1].strip())
                if key in ok:
                    skipped[0] += 1
                    continue
                out.append((path, fn.name, node.lineno, node.col_offset, k))
    return src, out


def apply(src, lineno, col, kind):
    tree = ast.parse(src)

    class T(ast.NodeTransformer):
        def generic_visit(self, node):
            super().generic_visit(node)
            if getattr(node, "lineno", None) == lineno and getattr(node, "col_offset", None) == col:
                if kind == "compare" and isinstance(node, ast.Compare):
                    node.ops = [SWAP[type(node.ops[0])]()]
                elif kind == "boolop" and isinstance(node, ast.BoolOp):
                    node.op = ast.Or() if isinstance(node.op, ast.And) else ast.And()
                elif kind == "not" and isinstance(node, ast.UnaryOp):
                    return node.operand
                elif kind == "allow" and isinstance(node, ast.Return):
                    node.value = ast.Constant(None)
                elif kind == "number" and isinstance(node, ast.Constant) and type(node.value) is int:
                    return ast.copy_location(ast.Constant(node.value + 1), node)
                elif kind == "delete" and isinstance(node, ast.stmt):
                    return ast.copy_location(ast.Pass(), node)
            return node
    return ast.unparse(ast.fix_missing_locations(T().visit(tree)))


def run_one(job):
    idx, (path, fn, lineno, col, kind), src, cmd, timeout = job
    work = tempfile.mkdtemp(prefix="mut%d_" % idx)
    try:
        # The whole project (tests read workflows, compose files, docs...), minus git data and caches.
        shutil.copytree(ROOT, work, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns(".git", "__pycache__", "corpus", "*.egg-info", "node_modules"))
        if kind != "none":                      # "none": the baseline, an unbroken copy
            open(os.path.join(work, path), "w").write(apply(src, lineno, col, kind))
        # Its own process group: on a hang, kill everything it started, not just the shell (a left-over test
        # run would keep a CPU busy and slow, or change, the results of the mutants after it).
        p = subprocess.Popen(cmd, shell=True, cwd=work, stdout=subprocess.DEVNULL,  # nosec B602
                             stderr=subprocess.DEVNULL, start_new_session=True,
                             env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        try:
            caught = p.wait(timeout=timeout) != 0
        except subprocess.TimeoutExpired:
            caught = True                       # a hang is noticed too
        finally:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
        return idx, caught
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cmd", default="python -m pytest -x -q -p no:cacheprovider tests")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--only", default="")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--files", default="", help="only these files, e.g. fortress/login.py,fortress/feeds.py")
    ap.add_argument("--all", action="store_true", help="every function in SECURITY_MODULES, not just TARGETS")
    ap.add_argument("--kinds", default="", help="only these kinds, e.g. number,delete")
    a = ap.parse_args()
    jobs, srcs = [], {}
    files = {x for x in a.files.split(",") if x}
    kinds = {x for x in a.kinds.split(",") if x}
    for path, funcs in ({p: None for p in SECURITY_MODULES} if a.all else TARGETS).items():
        if files and path not in files:
            continue
        src, ms = mutants(path, funcs)
        ms = [m for m in ms if not kinds or m[4] in kinds]
        srcs[path] = src
        jobs += ms
    only = {int(x) for x in a.only.split(",") if x}
    todo = [(i, m) for i, m in enumerate(jobs) if not only or i in only]
    if a.list:
        for i, m in todo:
            print(i, *m)
        return
    # The copy must pass the tests before any bug is planted. Otherwise every mutant "fails" for an unrelated reason
    # (a file the tests need wasn't copied, a broken test) and the run reports everything as caught.
    if todo:
        _, ok = run_one((-1, (todo[0][1][0], "-", 0, 0, "none"), srcs[todo[0][1][0]], a.cmd, a.timeout))
        if ok:
            sys.exit("The tests fail on an unbroken copy of the project: fix that first (no mutant was run).")
    survivors = []
    with cf.ThreadPoolExecutor(a.workers) as ex:
        futs = [ex.submit(run_one, (i, m, srcs[m[0]], a.cmd, a.timeout)) for i, m in todo]
        for f in cf.as_completed(futs):
            i, caught = f.result()
            m = jobs[i]
            if not caught:
                survivors.append(i)
            print("%-8s #%d %s:%d %s() %s" % ("caught" if caught else "SURVIVED", i, m[0], m[2], m[1], m[4]), flush=True)
    print("\n%d mutants, %d caught, %d survived: %s" % (len(todo), len(todo) - len(survivors), len(survivors),
                                                       ",".join(map(str, sorted(survivors)))))
    print("(%d more were reviewed and accepted as changing nothing: %s)" % (skipped[0],
                                                                           os.path.relpath(ACCEPTED_FILE, ROOT)))
    sys.exit(1 if survivors else 0)


if __name__ == "__main__":
    main()
