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

## Honest scope

This is the **gateway side** of fleet management: a convergence signal and a no-restart reload that plug into
GitOps / ConfigMaps / shared volumes. A **central control-plane server** (a web UI, config versioning/rollback
store, push orchestration, a fleet health dashboard) is a separate product and is intentionally **not** built
into the gateway — the deliberate "integrate, don't reinvent" choice. The pieces here are what make that
external tooling (or plain GitOps) able to drive a Fortress fleet safely.
