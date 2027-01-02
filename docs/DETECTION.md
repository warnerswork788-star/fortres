# Detection (XDR‑lite)

Fortress emits a structured, redacted security event for everything notable — and writes them to the
tamper‑evident audit chain. The detection engine (`fortress/detect.py`) **correlates** those events into
**incidents**: it counts matching events grouped by a key (IP / subject / agent) within a sliding time window and
fires when a threshold is crossed.

It's a **pure** function of a list of events, so it's fully testable and runs **offline** over an audit log — no
hooks in the request path, no auto‑ban wired in (that's a deliberate, documented boundary; see *Scope*).

## Built‑in rules

| Rule | Fires when | Key | Default |
|---|---|---|---|
| `credential-stuffing` | many auth/login events | ip | 10 in 300s (high) |
| `policy-probe` | many `policy`/`authz` **deny** decisions | ip | 20 in 300s (medium) |
| `block-storm` | many block/suspicious/shadow events | ip | 30 in 300s (medium) |
| `agent-abuse` | many agent **budget** hits | agent | 5 in 3600s (low) |

Rules are data (`DEFAULT_RULES`) — match `type` ∈ a set, optional field equals (`decision: deny`), a grouping
`key`, a `threshold`, a `window`, and a `severity`. Pass your own list to `analyze(events, rules=...)`.

## Run it

```bash
fortress detect /var/log/fortress/audit.log.*        # over the audit chain files
fortress detect audit.log --json                     # machine-readable incidents
```

Exit code: **1** if any incident is found (so a cron/CI step can alert), **0** when clean. Example:

```
[HIGH] credential-stuffing: ip=203.0.113.9  47 events within 300s (threshold 10)
[MEDIUM] policy-probe: ip=198.51.100.4  22 events within 300s (threshold 20)
```

Run it on a schedule against the rotating audit log, or pipe the `--json` output into your alerting.

## Scope (honest)

- This is **detection**, offline and pure. **Automated response** (auto‑ban a flagged IP, quarantine an agent) is
  the natural next increment — it needs the async store and careful placement off the sync event path, so it's
  intentionally **not** wired here rather than landed unverified.
- Windows/thresholds are heuristics — tune them to your traffic. The engine reports the peak count in any window,
  so a slow drip under the window won't false‑positive.
- Input is whatever your events carry; the rules key on `ip` / `subject` / `agent` fields when present.
