"""Mutation testing of Fortress's security checks: plant one small bug at a time (flip a comparison, swap and/or,
drop a `not`, turn a refusal into "allowed") in the functions that decide who gets in, run the tests, and report
every bug the tests did NOT catch ("survivors"). Each survivor is a check no test would notice breaking.

    python tools/mutate.py                       # default targets, unit tests, 4 workers
    python tools/mutate.py --list                # only list the mutants
    python tools/mutate.py --files fortress/login.py   # only one file's mutants
    python tools/mutate.py --cmd "python attacks/run_attacks.py memory" --only 12,40   # re-check survivors
"""
import argparse
import ast
import concurrent.futures as cf
import os
import shutil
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
}
SWAP = {ast.Lt: ast.LtE, ast.LtE: ast.Lt, ast.Gt: ast.GtE, ast.GtE: ast.Gt, ast.Eq: ast.NotEq, ast.NotEq: ast.Eq,
        ast.In: ast.NotIn, ast.NotIn: ast.In, ast.Is: ast.IsNot, ast.IsNot: ast.Is}


def _refusal(node):
    """`return 403, "..."`-style refusals (a status 4xx/5xx first)."""
    if not isinstance(node, ast.Return):
        return False
    v = node.value
    return (isinstance(v, ast.Tuple) and v.elts and isinstance(v.elts[0], ast.Constant)
            and isinstance(v.elts[0].value, int) and 400 <= v.elts[0].value <= 599)


def mutants(path, funcs):
    src = open(os.path.join(ROOT, path)).read()
    tree = ast.parse(src)
    out = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or fn.name not in funcs:
            continue
        for node in ast.walk(fn):
            kinds = []
            if isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in SWAP:
                kinds.append("compare")
            if isinstance(node, ast.BoolOp):
                kinds.append("boolop")
            if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
                kinds.append("not")
            if _refusal(node):
                kinds.append("allow")
            for k in kinds:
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
            return node
    return ast.unparse(ast.fix_missing_locations(T().visit(tree)))


def run_one(job):
    idx, (path, fn, lineno, col, kind), src, cmd, timeout = job
    work = tempfile.mkdtemp(prefix="mut%d_" % idx)
    try:
        for d in ("fortress", "tests", "attacks", "integrations", "examples", "fuzz"):
            shutil.copytree(os.path.join(ROOT, d), os.path.join(work, d), ignore=shutil.ignore_patterns("__pycache__", "corpus"))
        for f in ("fortress_app.py", "requirements.txt", "requirements.lock", "Dockerfile"):
            shutil.copy(os.path.join(ROOT, f), work)
        os.makedirs(os.path.join(work, ".github", "workflows"))
        open(os.path.join(work, path), "w").write(apply(src, lineno, col, kind))
        try:
            p = subprocess.run(cmd, shell=True, cwd=work, capture_output=True, timeout=timeout,  # nosec B602
                               env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
            caught = p.returncode != 0
        except subprocess.TimeoutExpired:
            caught = True                       # a hang is noticed too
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
    a = ap.parse_args()
    jobs, srcs = [], {}
    files = {x for x in a.files.split(",") if x}
    for path, funcs in TARGETS.items():
        if files and path not in files:
            continue
        src, ms = mutants(path, funcs)
        srcs[path] = src
        jobs += ms
    only = {int(x) for x in a.only.split(",") if x}
    todo = [(i, m) for i, m in enumerate(jobs) if not only or i in only]
    if a.list:
        for i, m in todo:
            print(i, *m)
        return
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
    sys.exit(1 if survivors else 0)


if __name__ == "__main__":
    main()
