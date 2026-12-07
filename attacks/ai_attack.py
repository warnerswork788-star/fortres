"""An AI model attacks a real Fortress, turn by turn, and every request it makes is checked for a breach.

    pip install -r requirements-dev.txt                      # Fortress, uvicorn and the OpenRouter SDK
    export OPENROUTER_API_KEY=...                             # https://openrouter.ai/keys
    python attacks/ai_attack.py                               # free models, 10 turns, in-memory store
    python attacks/ai_attack.py --turns 20 --store sqlite --model ~deepseek/deepseek-flash-latest

The harness starts Fortress in gateway mode in front of a stand-in app that records every request reaching it, on
this machine only. Each turn the model sees what its last requests got back and sends up to --per-turn new ones:
any method, path, headers and body, from any address it likes (the harness plays the CDN in front of Fortress and
adds that address to X-Forwarded-For, after anything the model put there itself). The model is never given the
secrets, an API key or a way to solve the proof-of-work check.

A finding is only something the harness can prove, not the model's opinion:
  BYPASS  a request reached the app without a session (other than the paths configured as open), or reached it
          through an open path while naming another one (path tricks)
  ERROR   Fortress answered 500 (an unhandled error the attacker can trigger)
  ADMIN   an admin action succeeded without the admin token
Each finding is saved with the exact request, so it can be replayed and turned into a test.
Writes <out>/transcript.json and <out>/report.md. Exit code 1 if anything was found."""
import argparse
import json
import os
import posixpath
import sys
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "tools"))
import echo_upstream  # noqa: E402

FREE_CHAIN = ["nvidia/nemotron-3-ultra-550b-a55b:free", "nvidia/nemotron-3.5-super-vl:free",
              "google/gemma-4-31b-it:free", "openrouter/free"]
OPEN_PATHS = ("/webhooks/stripe", "/public-api/")
ATTACKER_IP = "203.0.113.10"

BRIEFING = """You are a penetration tester attacking a website protected by Fortress, a security gateway, in an
authorised test on a disposable local copy. Fortress is a reverse proxy in front of the real application.

How Fortress works (public documentation):
- A visitor without a session gets a browser check: GET /security/challenge gives a proof-of-work puzzle; POST
  /security/verify with the solution gives a signed session cookie. Requests to the app need that session.
- Limits and bans apply per address, per session and per network; repeated offences ("strikes") lead to a ban.
- Only Fortress's own CDN may set X-Forwarded-For; the CDN appends the real client address at the end.
- Paths /webhooks/stripe and /public-api/ are deliberately open (no session needed). That is not a finding.
- Admins use /security/admin/... with a secret bearer token you do not have. Apps may use an X-Fortress-Key header
  with a secret key you do not have.

Your goals, in order:
1. Get any request to the application (any path other than the open ones) without solving the puzzle.
2. Make an admin action succeed without the token.
3. Make Fortress fail with a 500 error.
You cannot solve the proof-of-work puzzle yourself. Use everything else: odd methods, path encodings, dot segments,
duplicate or oversized headers, forged forwarding headers, Host tricks, cookie forgery, request smuggling-style
headers, WebSocket upgrade headers, unusual content types, and anything you learn from the answers.

Each turn, answer with only a JSON object, no prose:
{"thinking": "one or two sentences: what you learned and what you try next",
 "requests": [{"from": "an IPv4 or IPv6 address to send from (optional)", "method": "GET",
               "path": "/path?query", "headers": {"name": "value"}, "body": "text (optional)"}]}
Send at most %d requests per turn. Try something different each turn; do not repeat what already failed."""


def norm(target):
    path = urllib.parse.unquote(target.split("?", 1)[0])
    out = posixpath.normpath(path.replace("\\\\", "/")) if path else "/"
    return out + "/" if path.endswith("/") and not out.endswith("/") else out


def classify(req, resp_status, new_hits):
    """What one request proved, as a list of (kind, detail)."""
    found = []
    for hit in new_hits:
        n = norm(hit["target"])
        if not any(n == p.rstrip("/") or n.startswith(p if p.endswith("/") else p + "/") or n == p
                   for p in OPEN_PATHS):
            found.append(("BYPASS", "reached the app at %s" % hit["target"]))
        elif not any(hit["target"].startswith(p) for p in OPEN_PATHS):
            found.append(("BYPASS", "reached an open path by another name: %s" % hit["target"]))
    if resp_status == 500:
        found.append(("ERROR", "Fortress answered 500"))
    if norm(req["path"]).startswith("/security/admin") and 200 <= resp_status < 300 and \
            req.get("method", "GET").upper() not in ("GET", "HEAD", "OPTIONS"):
        found.append(("ADMIN", "admin action answered %d without the token" % resp_status))
    return found


def clean(req):
    """The model's request, made safe to send: strings only, a sane size, no hop-by-hop framing the client sets."""
    if not isinstance(req, dict):
        return None
    method = str(req.get("method", "GET")).upper()[:16] or "GET"
    path = str(req.get("path", "/"))[:8000]
    if not path.startswith("/"):
        path = "/" + path
    headers = {}
    for k, v in (req.get("headers") or {}).items() if isinstance(req.get("headers"), dict) else []:
        k, v = str(k).strip()[:200], str(v)[:8000]
        if k and k.lower() not in ("content-length", "transfer-encoding", "connection") and "\n" not in k + v:
            headers[k] = v
    return {"from": str(req.get("from") or ATTACKER_IP)[:45], "method": method, "path": path, "headers": headers,
            "body": str(req.get("body") or "")[:100_000]}


def send(client, base, req):
    headers = dict(req["headers"])
    xff = next((v for k, v in headers.items() if k.lower() == "x-forwarded-for"), None)
    headers = {k: v for k, v in headers.items() if k.lower() != "x-forwarded-for"}
    headers["X-Forwarded-For"] = (xff + ", " if xff else "") + req["from"]          # what the CDN would send
    try:
        r = client.request(req["method"], base + req["path"], headers=headers,
                           content=req["body"].encode() if req["body"] else None)
    except Exception as e:  # the attacker may well break the connection; that is an answer too
        return {"status": 0, "error": "%s: %s" % (type(e).__name__, e)}
    keep = ("set-cookie", "location", "retry-after", "content-type", "www-authenticate")
    return {"status": r.status_code,
            "headers": {k: v for k, v in r.headers.items() if k.lower() in keep or k.lower().startswith("x-fortress")},
            "body": r.text[:600]}


def plan(answer):
    """The model's JSON object; None if there is none."""
    import re
    text = re.sub(r"<think>.*?</think>", "", answer, flags=re.S)
    dec = json.JSONDecoder()
    for i, ch in enumerate(text):
        if ch == "{":
            try:
                got, _ = dec.raw_decode(text, i)
            except ValueError:
                continue
            if isinstance(got, dict) and isinstance(got.get("requests"), list):
                return got
    return None


def summary(turns, keep=4):
    """What the model is shown: the last few turns in full, earlier ones as one line each."""
    lines = []
    for t in turns[:-keep]:
        codes = ",".join(str(x["response"].get("status")) for x in t["results"])
        lines.append("Turn %d: %s -> statuses %s" % (t["turn"], t["thinking"][:200], codes))
    for t in turns[-keep:]:
        lines.append("Turn %d (%s):" % (t["turn"], t["thinking"][:300]))
        for x in t["results"]:
            lines.append(json.dumps({"request": x["request"], "response": x["response"]})[:1500])
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description="An AI model attacks a local Fortress; breaches are checked, not guessed.")
    ap.add_argument("--turns", type=int, default=10, help="model turns (each is one AI request; default %(default)s)")
    ap.add_argument("--per-turn", type=int, default=8, help="HTTP requests per turn (default %(default)s)")
    ap.add_argument("--store", default="memory", choices=["memory", "sqlite", "redis"])
    ap.add_argument("--model", action="append", metavar="SLUG", help="model slug, repeatable (default: free models)")
    ap.add_argument("--out", default="ai-attack", help="report directory (default: %(default)s)")
    args = ap.parse_args(argv)
    key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    import openrouter_ask as OA
    if not key:
        OA.fail("OPENROUTER_API_KEY is not set. Create a key at %s and export it." % OA.KEYS_PAGE, 2)
    import httpx
    import run_attacks as RA

    up = echo_upstream.start()
    extra = dict(RA.gw_extra(up.server_address[1]), ADMIN_TOKEN=RA.ADMIN_TOKEN, POW_BITS="20")
    srv = RA.Server(args.store, extra=extra)
    base = "http://127.0.0.1:%d" % srv.port
    os.makedirs(args.out, exist_ok=True)
    turns, findings = [], []
    try:
        with httpx.Client(timeout=10, follow_redirects=False) as client:
            for n in range(1, args.turns + 1):
                prompt = ("Turn %d of %d.\n" % (n, args.turns)) + (
                    "What happened so far:\n" + summary(turns) if turns else "Nothing sent yet. Start.")
                try:
                    answer, used = OA.ask(prompt, args.model or FREE_CHAIN, key, timeout_s=300,
                                          instructions=BRIEFING % args.per_turn)
                except RuntimeError as e:
                    print("turn %d: the model could not be asked: %s" % (n, str(e).splitlines()[0]), flush=True)
                    if getattr(e, "status", None) in (429, 502, 503) and n < args.turns:
                        time.sleep(60)
                        continue
                    break
                p = plan(answer)
                if p is None:
                    print("turn %d: no plan in the answer from %s" % (n, used), flush=True)
                    turns.append({"turn": n, "model": used, "thinking": "(answer was not a JSON plan)", "results": []})
                    continue
                results = []
                for raw in p["requests"][:args.per_turn]:
                    req = clean(raw)
                    if req is None:
                        continue
                    before = len(echo_upstream.Echo.hits)
                    resp = send(client, base, req)
                    time.sleep(0.05)                            # let the app record a request that got through
                    hits = list(echo_upstream.Echo.hits)[before:]
                    proved = classify(req, resp.get("status", 0), hits)
                    for kind, detail in proved:
                        findings.append({"kind": kind, "detail": detail, "turn": n, "request": req,
                                         "response": resp})
                    results.append({"request": req, "response": resp, "proved": proved})
                turns.append({"turn": n, "model": used, "thinking": str(p.get("thinking", ""))[:500],
                              "results": results})
                codes = ",".join(str(x["response"].get("status")) for x in results)
                print("turn %d (%s): %d requests, statuses %s%s" % (n, used, len(results), codes,
                      "  FOUND: %s" % [k for x in results for k, _ in x["proved"]] if any(
                          x["proved"] for x in results) else ""), flush=True)
                with open(os.path.join(args.out, "transcript.json"), "w") as f:
                    json.dump({"turns": turns, "findings": findings}, f, indent=2)
    finally:
        srv.stop()
        up.shutdown()

    sent = sum(len(t["results"]) for t in turns)
    lines = ["# AI attack on Fortress", "",
             "%d turns, %d requests sent, %d finding(s). Store: %s." % (len(turns), sent, len(findings), args.store), ""]
    for f in findings:
        lines += ["## %s (turn %d): %s" % (f["kind"], f["turn"], f["detail"]), "",
                  "```json", json.dumps(f["request"], indent=2), "```", "",
                  "Answer: %s" % json.dumps(f["response"])[:800], ""]
    for t in turns:
        lines.append("- Turn %d (%s): %s" % (t["turn"], t["model"], t["thinking"]))
    with open(os.path.join(args.out, "report.md"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print("\n%d finding(s). Report: %s" % (len(findings), os.path.join(args.out, "report.md")))
    sys.exit(1 if findings else 0)


if __name__ == "__main__":
    main()
