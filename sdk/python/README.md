# fortress-sdk (Python)

A dependency-free client for the [Fortress](https://github.com/warnerswork788-star/fortres) platform APIs, plus
verifiers for the signed artifacts Fortress emits. Standard library only.

```bash
pip install fortress-sdk        # or vendor sdk/python/fortress_client.py directly
```

```python
from fortress_client import FortressClient, verify_webhook, verify_attestation

fc = FortressClient("https://gateway.example.com", authz_token="...", meter_token="...")

# Ask the PDP for a decision
d = fc.authorize("/reports/q3", "GET", {"groups": ["analyst"]})
if not d.allow:
    raise PermissionError(d.reason)

# Report usage for billing
fc.meter(tenant="acme", metric="tokens", quantity=1500)

# Verify a decision webhook you received (reject if False)
verify_webhook(request_body_bytes, headers["X-Fortress-Signature"], WEBHOOK_SIGNING_KEY)

# Verify a compliance attestation offline
verify_attestation(attestation_dict, EVIDENCE_SIGNING_KEY)
```

See `docs/SDK.md` in the main repo for details.
