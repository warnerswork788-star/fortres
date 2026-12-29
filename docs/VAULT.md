# Vault Transit signing (optional)

A **KMS-style alternative to the PKCS#11/HSM signer** (`docs/HSM.md`): instead of a local token, the HMAC-SHA256
is computed by **HashiCorp Vault's transit engine**, so the signing key never leaves Vault. `fortress/vault_transit.py`
sends the bytes over Vault's HTTP API and gets back a versioned MAC (`vault:vN:...`); verification goes back to Vault.

**Optional / off by default.** Uses `httpx` (already a core dep) — no extra package. **Not** on the per-request
hot path (a Vault round-trip per request is far too slow); it is for low-frequency, high-value signing:
release artifacts, signed config bundles, audit anchors.

## Configure
| env | meaning |
|-----|---------|
| `VAULT_ADDR` | Vault base URL, e.g. `https://vault.example:8200` |
| `VAULT_TOKEN` | a token with `transit/hmac/<key>` + `transit/verify/<key>` — a secret, sourced like the others |
| `VAULT_TRANSIT_MOUNT` | transit mount path (default `transit`) |
| `VAULT_TRANSIT_KEY` | key name (default `fortress-sign`) |
| `VAULT_TIMEOUT` | per-call timeout seconds (default 5) |

`selfcheck` reports `vault_transit: vault` when Vault is reachable and the key signs, else `off`. Calls use
`trust_env=False` and refuse redirects, so no proxy/CA env can redirect a signing request off the configured address.

## Try it (dev Vault)
```
vault server -dev -dev-root-token-id=root &
export VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=root
vault secrets enable transit && vault write -f transit/keys/fortress-sign
export VAULT_TRANSIT_KEY=fortress-sign
python -m tools.vault_sign sign   release.tar.gz
python -m tools.vault_sign verify release.tar.gz <vault:v1:...>
```

**Honest scope:** this is a Vault-verified code path (a real `vault server -dev` is used in the test suite). The
production Vault cluster, its unseal/HA, token lifecycle and audit are the operator's to run; Fortress only speaks
the transit HTTP API to whatever Vault you point it at. Choose this OR the HSM signer per your key-custody policy.
