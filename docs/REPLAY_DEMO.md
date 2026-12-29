# Adversarial replay demo

```
python -m tools.replay_demo          # narrated
python -m tools.replay_demo --json   # machine-readable
```

A deterministic, offline, one-command replay of four attacks against Fortress's **real modules**, plus the
tamper-evident audit proof — the 5-minute "does it actually work" demo.

| scenario | what it fires | what you see |
|----------|---------------|--------------|
| **HTTP smuggling / canon bypass** | a honeypot path hidden behind triple percent-encoding and an absolute-URI target | `canon()` folds every variant to the real trap path |
| **SSRF / egress probe** | the cloud-metadata IP, an IPv4-mapped form, and `metadata.google.internal` | all refused by the egress guard |
| **SCIM deprovision → CAE** | the revoke a SCIM `active:false` triggers | `is_revoked` flips true — fleet-wide eviction via the shared store |
| **DPoP stolen token** | a request to a DPoP-protected path with no proof | refused (skipped only if the optional `authlib` isn't installed) |
| **tamper-evident audit** | records all of the above, then flips one byte | chain **verifies clean**, then **fails** after the tamper |

Every scenario reports `DEFENDED`; the run exits non-zero if any isn't. `tests/test_replay_demo.py` runs it in CI,
so the demo can't silently rot. It needs no network and no external services (uses `STORE=memory` and a temp
audit log), so it's safe to run anywhere as a smoke test of the core defenses + the evidence chain.
