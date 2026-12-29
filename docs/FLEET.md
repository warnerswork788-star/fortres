# Fleet configuration (many gateways, one config)

When you run **many Fortress instances** (replicas behind a load balancer, or gateways in several regions), you
need two things: push config to all of them, and confirm they all actually converged. Fortress provides the
**gateway-side primitives** for that and leans on your existing distribution tooling — it is **not** a central
config server with a UI (that is a separate product; see the honest note below).

## Convergence fingerprint: `config_version`

Every instance exposes a short `config_version` — a stable hash of its **entire** tenant table (ids, hostnames,
upstreams, policy, and a digest of the secrets). It appears in both the control-plane readout and `selfcheck`:

```bash
curl -H "authorization: Bearer $ADMIN_TOKEN" https://gw-1/.fortress/admin/tenants | jq .config_version
curl -H "authorization: Bearer $ADMIN_TOKEN" https://gw-2/.fortress/admin/tenants | jq .config_version
```

**If every instance reports the same `config_version`, the fleet has converged on identical config.** A thin
script (or your monitoring) polls each instance and alerts on any mismatch — no central server required.

## Pushing config: distribute out-of-band, then reload

Keep `TENANTS_FILE` in version control and distribute it with the tooling you already run:

- **Kubernetes:** a `ConfigMap` mounted at `TENANTS_FILE` (GitOps via Argo/Flux).
- **VMs / bare metal:** a shared volume, or your config-management tool (Ansible, etc.).

Then tell each instance to pick up the new file **without a restart**:

```bash
curl -X POST -H "authorization: Bearer $ADMIN_TOKEN" https://gw-N/.fortress/admin/reload
# -> {"ok": true, "done": "reloaded tenants", "config_version": "…", "tenants": N}
```

`reload` re-reads and re-validates `TENANTS_FILE` and swaps the live table in atomically. A **bad or missing file
is refused and changes nothing** (`400 reload refused (config unchanged)`), so a broken push can never blank a
running fleet. Hostnames removed from the file stop resolving; new ones start. Roll the reload across instances
and watch `config_version` converge.

> The per-instance control-plane `tenant` / `tenant-remove` endpoints still work for ad-hoc changes; they persist
> to that instance's `TENANTS_FILE`. For a fleet, prefer the file-as-source-of-truth + `reload` flow so every
> instance derives from the same artifact.

## Signed, epoch-fenced bundles (tamper + rollback protection)

Set **`CONFIG_SIGNING_KEY`** (a 32+ char secret, sourced like the others) and the tenants file must be a **signed
bundle** instead of a plain array:

```json
{"epoch": 7, "tenants": [ … ], "sig": "…"}
```

On load and on every `reload`, Fortress verifies the HMAC signature and refuses any bundle whose **epoch is older
than the last one it applied** — so a stale or compromised control-plane node can't replay an old bundle to roll
policy back to a pre-revocation state. Produce bundles with **`CONFIG_SIGNING_KEY=… python -m tools.sign_config
tenants.json --epoch N`**, bumping `--epoch` on every change. The admin control-plane (`tenant`/`reload`) keeps
working under signing: `save` re-signs at the next epoch. `selfcheck` reports `config_signing` and the applied
`config_epoch`. Without the key, a plain tenants array still works (unchanged default).

**Honest limit:** this is HMAC signing + a **per-instance** monotonic epoch fence (persisted next to the tenants
file). It stops signature tampering and stale-bundle rollback. A fleet-wide consensus store (Raft) for a single
global epoch is a larger, separate system (`docs/ROADMAP.md`) — not built; per-instance fencing already defeats
the core replay.

## Honest scope

This is the **gateway side** of fleet management: a convergence signal and a no-restart reload that plug into
GitOps / ConfigMaps / shared volumes. A **central control-plane server** (a web UI, config versioning/rollback
store, push orchestration, a fleet health dashboard) is a separate product and is intentionally **not** built
into the gateway — the deliberate "integrate, don't reinvent" choice. The pieces here are what make that
external tooling (or plain GitOps) able to drive a Fortress fleet safely.

## Canary rollout with auto-rollback (`tools/rollout.py`)

Signed, epoch-fenced bundles make a change *authentic*; this makes rolling it out *safe*. Promote a candidate,
watch Fortress's own metrics for a short window, and auto-roll-back if the gate's health regresses:

```
python -m tools.rollout --metrics-url http://edge:9/.fortress/metrics \
    --promote-cmd 'kubectl set image deploy/fortress fortress=...:NEW' \
    --rollback-cmd 'kubectl rollout undo deploy/fortress' \
    [--window 60] [--poll 5] [--max-5xx 0.02] [--deny-factor 3.0] [--metrics-token T]
```

It snapshots a baseline, runs `--promote-cmd`, then polls `/metrics` every `--poll` s for `--window` s and
compares cumulative deltas to the baseline. It **rolls back** (runs `--rollback-cmd`, exits non-zero) on the
first breach: **5xx rate** over the window `> --max-5xx`, a **policy-deny spike** (`> --deny-factor ×` the
baseline deny rate), or any **security-store errors** appearing after the promote. A quiet window (too few new
requests) is never judged, so low traffic can't trip it.

**Important:** the epoch fence refuses an *older* epoch, so your `--rollback-cmd` must re-apply the last-good
config as a **new, higher** epoch (e.g. redeploy the previous image, or re-sign the known-good bundle at
epoch+1) — not replay the old bundle. **Honest scope:** metrics-driven and side-effect-free except the two
commands you supply; it reads the counters Fortress already exposes (`fortress_requests_total`,
`fortress_store_errors_total`). It is not itself an orchestrator — it drives yours (kubectl, a deploy script,
the admin API) through the promote/rollback hooks.
