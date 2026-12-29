"""Canary / progressive rollout with automatic rollback.

Signed, epoch-fenced config bundles make a change *authentic*; this makes rolling one out *safe*. Promote a
candidate, watch Fortress's own metrics for a short window, and if the gate's health regresses -- a 5xx spike, a
policy-deny spike, or security-store errors -- automatically run your rollback and exit non-zero, before the bad
change is everywhere.

  python -m tools.rollout --metrics-url http://edge:9/.fortress/metrics \
      --promote-cmd 'kubectl set image ... ' --rollback-cmd 'kubectl rollout undo ...' \
      [--window 60] [--poll 5] [--max-5xx 0.02] [--deny-factor 3.0] [--metrics-token T]

Flow: snapshot the baseline -> run --promote-cmd -> every --poll s for --window s, read the metrics and compare
cumulative deltas against the baseline; on a breach, run --rollback-cmd and exit 1; if the window passes clean,
exit 0. Because the epoch fence refuses an older epoch, your --rollback-cmd must re-apply the last-good config as
a NEW (higher) epoch, not replay the old one. Metrics-only and side-effect-free except the two commands you pass.
"""
import re
import subprocess  # nosec B404 - runs only operator-supplied --promote-cmd/--rollback-cmd
import sys
import time
import urllib.request

_LINE = re.compile(r'^([a-zA-Z_:][\w:]*)(?:\{([^}]*)\})?\s+([0-9.eE+-]+)$')


def parse_prom(text):
    """Parse Prometheus text exposition into a list of (name, labels_dict, value)."""
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _LINE.match(line)
        if not m:
            continue
        name, labelstr, val = m.group(1), m.group(2) or "", m.group(3)
        labels = {}
        for pair in re.findall(r'(\w+)="((?:[^"\\]|\\.)*)"', labelstr):
            labels[pair[0]] = pair[1].replace('\\"', '"').replace("\\\\", "\\")
        try:
            out.append((name, labels, float(val)))
        except ValueError:
            pass
    return out


def snapshot(text):
    """Aggregate the health signals from one /metrics scrape: total requests, 5xx, policy-denied (403), and
    security-store errors."""
    s = parse_prom(text)
    req = [(lbl, v) for n, lbl, v in s if n == "fortress_requests_total"]
    total = sum(v for _, v in req)
    http_5xx = sum(v for lbl, v in req if lbl.get("status", "").startswith("5"))
    denied = sum(v for lbl, v in req if lbl.get("status") == "403")
    store_err = sum(v for n, _, v in s if n == "fortress_store_errors_total")
    return {"total": total, "http_5xx": http_5xx, "denied": denied, "store_err": store_err}


def verdict(base, cur, max_5xx=0.02, deny_factor=3.0, min_requests=50):
    """Compare a current snapshot against the baseline. Returns (ok: bool, reason). Needs at least `min_requests`
    new requests before judging a *rate*, so a quiet window doesn't trip on one error."""
    d_total = cur["total"] - base["total"]
    d_5xx = cur["http_5xx"] - base["http_5xx"]
    d_deny = cur["denied"] - base["denied"]
    d_store = cur["store_err"] - base["store_err"]
    if d_store > 0:
        return False, "security-store errors appeared after promote (%d)" % d_store
    if d_total < min_requests:
        return True, "insufficient traffic to judge (%d new requests)" % d_total
    rate_5xx = d_5xx / d_total
    if rate_5xx > max_5xx:
        return False, "5xx rate %.3f > %.3f over %d requests" % (rate_5xx, max_5xx, d_total)
    # deny spike: post-promote deny rate vs the baseline deny rate (needs a baseline with traffic)
    base_rate = (base["denied"] / base["total"]) if base["total"] else 0.0
    cur_rate = d_deny / d_total
    if base_rate > 0 and cur_rate > base_rate * deny_factor:
        return False, "deny rate %.3f > %.1fx baseline %.3f" % (cur_rate, deny_factor, base_rate)
    if base_rate == 0 and d_deny > max(min_requests, d_total * 0.5):
        return False, "deny spike from a zero baseline (%d denies)" % d_deny
    return True, "healthy (5xx %.3f, denies %d / %d)" % (rate_5xx, d_deny, d_total)


def watch(fetch, window=60, poll=5, max_5xx=0.02, deny_factor=3.0, _clock=time.time, _sleep=time.sleep):
    """Snapshot baseline, then poll `fetch()` (-> metrics text) every `poll` s for `window` s. Returns
    (ok, reason). Rolls back at the FIRST breach. `fetch`/clock/sleep are injectable for testing."""
    base = snapshot(fetch())
    end = _clock() + window
    last = "no polls taken"
    while _clock() < end:
        _sleep(poll)
        ok, reason = verdict(base, snapshot(fetch()), max_5xx, deny_factor)
        last = reason
        if not ok:
            return False, reason
    return True, last


def _get(url, token):
    req = urllib.request.Request(url, headers={"user-agent": "fortress-rollout/1.0"})
    if token:
        req.add_header("authorization", "Bearer " + token)
    return urllib.request.urlopen(req, timeout=10).read().decode("utf-8", "replace")  # nosec B310 - operator URL


def main(argv):
    def opt(name, default=None):
        return argv[argv.index(name) + 1] if name in argv else default
    url = opt("--metrics-url")
    if not url:
        print(__doc__.strip())
        return 2
    token = opt("--metrics-token")
    window, poll = int(opt("--window", 60)), int(opt("--poll", 5))
    max_5xx, deny_factor = float(opt("--max-5xx", 0.02)), float(opt("--deny-factor", 3.0))
    promote, rollback = opt("--promote-cmd"), opt("--rollback-cmd")

    if promote:
        print("promoting:", promote)
        subprocess.run(promote, shell=True, check=True)   # nosec B602 - operator-supplied deploy command
    ok, reason = watch(lambda: _get(url, token), window, poll, max_5xx, deny_factor)
    if ok:
        print("OK: rollout healthy -- %s" % reason)
        return 0
    print("ROLLBACK: %s" % reason)
    if rollback:
        subprocess.run(rollback, shell=True, check=False)  # nosec B602 - operator-supplied rollback command
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
