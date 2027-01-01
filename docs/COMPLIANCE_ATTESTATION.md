# Runtime compliance attestation

Two different questions an auditor asks:

| Question | Artifact |
|---|---|
| *Is the **code** trustworthy and reproducible?* | the **evidence bundle** (`fortress evidence`, build-time: control-doc hashes, SBOM, SLSA provenance) |
| *Was the **running deployment** actually enforcing its controls?* | the **compliance attestation** (`fortress attest`, runtime) |

This page covers the second. The attestation is a signed snapshot of what a live Fortress process enforces.

## What it contains

```jsonc
{
  "schema": "fortress-compliance-attestation/1",
  "generated_at": 1767312000,
  "controls": {                      // which security controls this process has enabled
    "sso_oidc": true, "mfa_totp": true, "mfa_webauthn": false,
    "authz_policy_ztna": true, "authz_pdp_api": true, "agent_governance": true,
    "audit_hash_chain": true, "egress_allowlist": true, "egress_metadata_block": true,
    "mtls_to_backend": true, "log_redaction": true, "siem_export": true,
    "tracing": false, "multi_tenant_isolation": true, "shadow_mode": false
  },
  "audit": {                         // tamper-evident audit chain(s)
    "enabled": true, "chain_intact": true, "events_total": 48213,
    "events_by_type": {"login": 12, "policy": 4, "shadow": 2, ...},
    "period": {"first_ts": 1767200000, "last_ts": 1767311990},
    "files": [{"path": "audit.log.ab12", "chain_intact": true, "records": 48213, "problem": null}]
  },
  "signature": {"signed": true, "alg": "HMAC-SHA256", "mac": "…"}
}
```

The signature (HMAC-SHA256 with `EVIDENCE_SIGNING_KEY`, else `SERVER_SECRET`) covers **every field except the
signature block**, so a flipped control flag or a forged event summary is caught by verification.

## Produce and verify it

```bash
# On the running host (or a shell with the same SERVER_SECRET):
fortress attest build --out attestation.json        # optionally --audit /path/to/audit.log.* ...

# Anyone with the signing key can verify it offline:
fortress attest verify attestation.json             # prints OK, or FAIL: <reason>; exit 4 on mismatch
```

Or pull it live over the admin API (returns the same signed document):

```bash
curl -H "Authorization: Bearer $ADMIN_TOKEN" https://gateway/.fortress/admin/attest
```

## Notes

- `chain_intact` is `true` only if **every** audit file verifies; a break pinpoints the first bad record.
- `shadow_mode: true` means access decisions are logged but **not** enforced — it is reported so it can never be
  mistaken for an active control.
- The attestation reflects one process's configuration. Across a fleet, pull from each instance (they should
  match); the audit chain is per-process by design.
