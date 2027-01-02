# Python SDK

`sdk/python/fortress_client.py` — a **dependency-free** client for the Fortress platform APIs, plus verifiers for
the signed artifacts Fortress emits. Standard library only, so it adds no transitive dependencies.

```bash
pip install fortress-sdk          # from sdk/python, or vendor the single module
```

## Ask the PDP for a decision

```python
from fortress_client import FortressClient
fc = FortressClient("https://gateway.example.com", authz_token="…", meter_token="…")

d = fc.authorize("/reports/q3", "GET", {"groups": ["analyst"]})
if not d.allow:
    raise PermissionError(d.reason)        # d is Decision(allow, reason, shadow)
```

## Report usage

```python
fc.meter(tenant="acme", metric="tokens", quantity=1500)   # -> {"ok": True, "daily_total": …}
```

## Verify what Fortress sends you

Both verifiers reproduce the server's HMAC **exactly** (`fortress/webhooks.py`, `fortress/attest.py`), so a
genuine artifact passes and any tamper fails — they're the receiver's half of the signing.

```python
from fortress_client import verify_webhook, verify_attestation

# In your webhook receiver — reject anything that doesn't verify:
if not verify_webhook(request.body, request.headers.get("X-Fortress-Signature"), WEBHOOK_SIGNING_KEY):
    return 401

# Verify a compliance attestation offline:
assert verify_attestation(json.load(open("attestation.json")), EVIDENCE_SIGNING_KEY)
```

## Notes

- `edge=True` (default) uses the `/.fortress` path prefix; pass `edge=False` for the non-edge `/security` prefix.
- Errors raise `FortressError` (network, non-2xx, or bad response).
- The SDK is a **client**: it never holds the server signing key for *minting* (passports/attestations are
  server-side); it only *verifies* with a key you already trust, and calls the token-gated HTTP endpoints.
- Other languages: the wire format is plain JSON + a `Bearer` token and an `X-Fortress-Signature: sha256=<hex>`
  HMAC, so a client in any language is a few lines — this module is the reference.
