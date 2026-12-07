"""Have AI models review Fortress's code for security holes, one module at a time, and save what they report.

    pip install --require-hashes -r requirements-ai.lock
    export OPENROUTER_API_KEY=...                 # https://openrouter.ai/keys
    python tools/ai_review.py                      # every module, free models only
    python tools/ai_review.py fortress/gateway.py --model ~deepseek/deepseek-flash-latest

Each module is sent with a short description of how Fortress is deployed, so the model judges it as it really runs.
The models are asked only for problems an attacker could actually use, each with the request or steps that would do
it. Their answers are suggestions, not proof: AI reviews often report things that are not real. Check each one
against the code and the tests (a finding is real only when a test or an attack shows it).

Writes <out>/findings.json, <out>/findings.md and each model's raw answer to <out>/raw/. Free models allow a limited
number of requests a day; a module that could not be reviewed is listed as such and the run goes on."""
import argparse
import glob
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import openrouter_ask as OA  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The strongest free models first; openrouter/free last picks any free model that is up.
FREE_CHAIN = ["nvidia/nemotron-3-ultra-550b-a55b:free", "nvidia/nemotron-3.5-super-vl:free",
              "google/gemma-4-31b-it:free", "openrouter/free"]

CONTEXT = """You are reviewing one module of Fortress, an open-source security gateway that sits in front of websites.
How it runs:
- Gateway mode: Fortress is the reverse proxy in front of the protected app (UPSTREAM_URL). Plug-in mode: nginx,
  Traefik, Caddy, Envoy or HAProxy ask Fortress at /security/auth whether to let each request through.
- Visitors without a session must solve a proof-of-work browser check to get a signed session cookie. Rate limits,
  strikes and bans apply per address, per session, per API key and per network (/24 or /48), stored in memory,
  SQLite or Redis. Only addresses in TRUSTED_PROXIES may set X-Forwarded-For.
- Apps and scripts may use API keys (X-Fortress-Key), stored as hashes. Admins use a bearer ADMIN_TOKEN, optionally
  only from ADMIN_NETWORKS.
- Secrets (SERVER_SECRET, GATEWAY_SECRET, ADMIN_TOKEN) are set by the operator; the attacker does not know them.
The attacker controls everything a visitor sends: method, path, query, headers, body, timing, the number of
connections and addresses (they can rent many addresses and whole networks), but not the operator's settings.

Report only problems an attacker could really use against this module as written: getting past the check or a
limit, avoiding a ban, reaching the app without passing Fortress, reading or forging sessions or keys, crashing or
exhausting the service with little effort, or injecting into logs, headers or the store. Do not report style,
missing comments, theoretical issues with no way to trigger them, or "consider adding" suggestions. If you find
nothing real, say so: an empty list is a good answer.

Answer with only a JSON array (no prose before or after), one object per problem:
[{"title": "...", "severity": "high|medium|low", "lines": "e.g. 120-134", "attack": "the exact requests or steps",
  "why": "why the code allows it", "fix": "the smallest change that stops it"}]"""


def modules(paths):
    if paths:
        return paths
    found = sorted(glob.glob(os.path.join(ROOT, "fortress", "*.py"))) + [os.path.join(ROOT, "fortress_app.py")]
    return [os.path.relpath(p, ROOT) for p in found if not p.endswith("__init__.py")]


def parse(answer):
    """The JSON array in a model's answer (models often wrap it in prose or a code fence); None if there is none."""
    text = re.sub(r"<think>.*?</think>", "", answer, flags=re.S)
    decoder, items = json.JSONDecoder(), None
    for m in re.finditer(r"\[", text):           # the first list of objects; an empty list only if there is none
        try:
            got, _ = decoder.raw_decode(text, m.start())
        except ValueError:
            continue
        if isinstance(got, list) and any(isinstance(x, dict) for x in got):
            items = got
            break
        if got == [] and items is None:
            items = got
    if items is None:
        return None
    keep = []
    for it in items:
        if isinstance(it, dict) and it.get("title"):
            sev = str(it.get("severity", "low")).lower()
            keep.append({k: str(it.get(k, "")) for k in ("title", "lines", "attack", "why", "fix")}
                        | {"severity": sev if sev in ("high", "medium", "low") else "low"})
    return keep


def review(path, models, ask=OA.ask, attempts=3, wait_s=60, key=None):
    """One module: (findings or None, the model that answered, raw answer or error)."""
    question = OA.build_input("Review the module above as described. Answer with only the JSON array.", [path])
    last = ""
    for n in range(attempts):
        try:
            answer, used = ask(question, models, key, instructions=CONTEXT, timeout_s=300)
        except RuntimeError as e:
            last = str(e)
            if getattr(e, "status", None) in (429, 502, 503):
                if n + 1 < attempts:
                    time.sleep(wait_s)          # free models: a per-minute limit clears within a minute
                continue
            return None, None, last
        found = parse(answer)
        if found is not None:
            return found, used, answer
        last = "no JSON list in the answer"
    return None, None, last


def write_report(out, results):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "findings.json"), "w") as f:
        json.dump(results, f, indent=2)
    order = {"high": 0, "medium": 1, "low": 2}
    lines = ["# AI review of Fortress", "",
             "Suggestions from AI models, not verified results: check each against the code and the tests.", ""]
    for r in results:
        lines.append("## %s" % r["module"])
        if r["findings"] is None:
            lines += ["", "Not reviewed: %s" % r["error"], ""]
            continue
        lines += ["", "Reviewed by %s: %d finding(s)." % (r["model"], len(r["findings"])), ""]
        for x in sorted(r["findings"], key=lambda x: order[x["severity"]]):
            lines += ["### [%s] %s (lines %s)" % (x["severity"], x["title"], x["lines"] or "?"), "",
                      "- **Attack:** " + x["attack"], "- **Why:** " + x["why"], "- **Fix:** " + x["fix"], ""]
    with open(os.path.join(out, "findings.md"), "w") as f:
        f.write("\n".join(lines))


def main(argv=None):
    ap = argparse.ArgumentParser(description="AI security review of Fortress's modules through OpenRouter.")
    ap.add_argument("paths", nargs="*", help="modules to review (default: every module)")
    ap.add_argument("--model", action="append", metavar="SLUG",
                    help="model slug, repeatable as fallbacks (default: the strongest free models)")
    ap.add_argument("--out", default="ai-review", help="report directory (default: %(default)s)")
    ap.add_argument("--pause", type=float, default=4, help="seconds between modules (default: %(default)s)")
    args = ap.parse_args(argv)
    key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if not key:
        OA.fail("OPENROUTER_API_KEY is not set. Create a key at %s and export it." % OA.KEYS_PAGE, 2)
    models = args.model or FREE_CHAIN
    os.makedirs(os.path.join(args.out, "raw"), exist_ok=True)
    results = []
    for i, path in enumerate(modules(args.paths)):
        if i:
            time.sleep(args.pause)
        found, used, raw = review(path, models, key=key)
        name = path.replace("/", "_")
        with open(os.path.join(args.out, "raw", name + ".txt"), "w") as f:
            f.write(raw or "")
        results.append({"module": path, "model": used, "findings": found,
                        "error": None if found is not None else raw})
        print("%-28s %s" % (path, "%d finding(s) from %s" % (len(found), used) if found is not None
                                  else "not reviewed: " + (raw or "").splitlines()[0][:100]), flush=True)
        write_report(args.out, results)           # after every module, so an interrupted run keeps its results
    print("Report: %s" % os.path.join(args.out, "findings.md"))


if __name__ == "__main__":
    main()
