# Workload identity / internal PKI (SPIFFE-style)

Zero-trust for **workloads**, not just users: a small internal CA that issues **short-lived** mTLS leaf certs
whose SAN carries a SPIFFE identity URI (`spiffe://trust-domain/path`). Services present these to each other;
short TTLs mean a leaked cert expires fast and rotation is automatic. Built on the `cryptography` library already
in the tree (EC/P-256).

```bash
fortress ca init  --out-cert ca.crt --out-key ca.key              # bootstrap a CA (keep ca.key offline/HSM)
fortress ca issue "spiffe://acme/ns/prod/sa/api" \
                  --ca-cert ca.crt --ca-key ca.key --ttl 3600 \
                  --out-cert leaf.crt --out-key leaf.key           # short-lived leaf for a workload
fortress ca verify leaf.crt --ca-cert ca.crt                       # -> "OK spiffe://…"  (exit 4 if invalid)
```

As a library (`fortress/workload_ca.py`): `self_signed_ca()`, `issue(spiffe_id, ca_cert, ca_key, ttl_seconds)`,
`verify(cert, ca_cert[, now])`, `spiffe_id_of(cert)`. Leaf TTL is clamped to ≤ 90 days; identity lives in the SAN
(empty subject), EKU is client+server auth, keys are written `0600`.

## Scope (honest)

This is the **issuance + verification core**, fully unit-tested (issue→verify→identity, cross-CA rejection,
expiry/not-yet-valid, non-SPIFFE and bad-CA rejection, TTL bound). A **delivery transport** — an issuance API that
authenticates a workload and hands it an SVID, plus automatic rotation before expiry — is the next increment;
today you mint/rotate via the CLI or the library from your own provisioning. Pair with `UPSTREAM_CLIENT_CERT`
(mTLS-to-backend) to use the issued certs end to end.
