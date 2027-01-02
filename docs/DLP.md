# Data-loss prevention (DLP) scanner

The egress counterpart to the gate's ingress controls: **find and mask sensitive data in text** — a response
body, an export, a log, a file. Where `redact.py` scrubs secrets from what Fortress *logs*, `fortress/dlp.py`
classifies sensitive **data classes** anywhere:

| Class | Detection |
|---|---|
| `credit_card` | 13–19 digit runs that pass the **Luhn** checksum (so random digit strings aren't flagged) |
| `ssn` | US `###-##-####` |
| `aws_key` | `AKIA…` / `ASIA…` access-key IDs |
| `jwt` | `eyJ….….…` JSON Web Tokens |
| `private_key` | PEM `-----BEGIN … PRIVATE KEY-----` blocks |
| `bearer_token` | `Authorization: Bearer …` |
| `email` | addresses |

## Use it

```bash
fortress dlp response.json              # report classes found (exit 1 if any, for a pre-commit / export gate)
fortress dlp export.csv --json          # machine-readable findings
fortress dlp report.txt --redact        # write the masked content to stdout
cat payload | fortress dlp - --redact    # stdin
```

Findings never echo the full secret — the sample is masked (`AKIA…`). `redact()` replaces each hit with a
`[REDACTED:<class>]` marker. `dlp.scan_json(obj)` walks a JSON object and merges findings by class.

```
credit_card   x1  e.g. 4111…
ssn           x1  e.g. 123-…
email         x2  e.g. a@b.…
```

## Scope (honest)

- **Offline/pure today.** Wiring it into the live proxy response path (buffer a bounded text/JSON body, then flag
  or mask before returning) is the natural next increment — it's intentionally **not** hooked into the streaming
  response here rather than landed unverified (buffering responses affects latency/streaming and needs care).
- Detectors are pattern + checksum heuristics: good for the common high-value classes, not a guarantee. Tune and
  extend the detector list for your data. Use it in CI/export gates and alongside the app's own controls.
