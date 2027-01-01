# Decision webhooks

A gateway that only blocks or allows is a closed box. Decision webhooks make Fortress **programmable**: it pushes
a compact, already-redacted JSON event for notable gate decisions to an HTTP endpoint you control, so any
external system — alerting, a SOAR/automation runbook, an anti-fraud service, a custom dashboard — can react in
real time and build on Fortress without touching its code.

Off unless `WEBHOOK_URL` is set.

## Guarantees

- **Off the request path.** Events go on a bounded in-memory queue and a background worker delivers them.
  Delivery is strictly best-effort — it can never block, slow, or error a request; if the queue overflows, events
  are shed (counted in `webhooks.dropped`).
- **Authenticated.** Every POST carries `X-Fortress-Signature: sha256=<hmac>` computed over the exact request
  body with `WEBHOOK_SIGNING_KEY` (else `SERVER_SECRET`). Verify it before trusting an event.
- **SSRF-safe.** The destination is screened by the egress guard once at startup, so it can never be pointed at a
  cloud-metadata / link-local address.
- **No secrets leak.** The event payload is the same structure that is logged/audited, already run through the
  redactor.

## Configure

| Variable | Meaning |
|---|---|
| `WEBHOOK_URL` | Destination endpoint. Enables the feature. |
| `WEBHOOK_EVENTS` | Comma-separated event types to send (e.g. `block,policy,authz,shadow`). Empty = all. |
| `WEBHOOK_SIGNING_KEY` | Signing key for the HMAC. Defaults to `SERVER_SECRET`. |

```bash
export WEBHOOK_URL="https://hooks.internal.example.com/fortress"
export WEBHOOK_EVENTS="block,policy,authz,agent,shadow"
export WEBHOOK_SIGNING_KEY="$(openssl rand -hex 24)"
```

## Payload

```json
{
  "type": "block",
  "ts": 1767312000,
  "message": "blocked 203.0.113.9 suspicious-pattern /admin",
  "event": {"type": "block", "ip": "203.0.113.9", "path": "/admin", "reason": "suspicious-pattern"}
}
```

`type` is the event kind (the same kinds the audit log and SIEM export use). `event` carries the structured,
redacted fields.

## Verify a delivery (receiver side)

```python
import hmac, hashlib
def verify(body: bytes, header: str, key: bytes) -> bool:
    want = "sha256=" + hmac.new(key, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, header or "")
```

Reject any request whose signature does not verify — that is what makes the webhook trustworthy.

## Notes

- Events fan out from the same `security_event` path as logs, the audit chain and the SIEM export, so webhooks,
  SIEM and the audit log always agree on what happened.
- For a pull-based integration, see the SIEM export (`docs/`) and the admin API; webhooks are the push-based,
  build-on-it hook.
