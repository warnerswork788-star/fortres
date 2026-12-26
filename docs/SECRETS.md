# Secret sourcing (KMS / Vault / file)

By default Fortress reads its secrets (`SERVER_SECRET`, `SERVER_SECRET_OLD`, `GATEWAY_SECRET`, `ADMIN_TOKEN`)
from **environment variables** — unchanged. For deployments that must keep secrets out of the environment, set
`SECRETS_PROVIDER` and the crown-jewel secrets are fetched from a secret store instead.

A name not present in the chosen backend **falls back to the environment**, so non-secret config can stay in env
while secrets come from the vault. Resolution happens once at startup; a backend that is configured but
unreachable or empty makes the process **fail to start** rather than silently run with no keys.

## `file` — the universal path (no SDK)

```bash
export SECRETS_PROVIDER=file
export SECRETS_FILE=/run/secrets/fortress.json     # {"SERVER_SECRET": "...", "ADMIN_TOKEN": "..."}
```

A JSON object of `name -> value`. This one provider covers almost every managed store, because they all render
to a file:

- **HashiCorp Vault Agent** sidecar → templated JSON file.
- **Secrets Store CSI driver** for **AWS Secrets Manager**, **GCP Secret Manager**, or **Azure Key Vault** →
  mounted secret file.
- Plain **Kubernetes Secret** mounted as a file.

Because the heavy cloud KMS integration is delegated to the platform's own CSI driver / agent, Fortress needs no
cloud SDK and stays lean — and you get rotation, IAM, and audit from the KMS itself.

## `vault` — direct HashiCorp Vault (KV v2, no SDK)

```bash
export SECRETS_PROVIDER=vault
export VAULT_ADDR=https://vault.internal:8200
export VAULT_TOKEN=<token>                           # or a file-rendered token; keep it off the env where you can
export VAULT_PATH=secret/data/fortress               # KV v2 (…/data/…); KV v1 also works
```

Fetched over Vault's HTTP API with `httpx` (already a dependency). KV v2's `data.data` nesting and KV v1's flat
shape are both handled.

## Notes

- `selfcheck` reports `secrets_provider: env|file|vault`.
- The `env` default is unchanged, so existing deployments need no action.
- **Limits (honest):** direct cloud-KMS SDK providers (AWS/GCP/Azure native calls) are intentionally **not**
  built in — use the `file` provider with the platform's CSI driver / secrets agent, which is the recommended,
  auditable pattern and keeps Fortress dependency-light. TLS to Vault uses your system trust store.
