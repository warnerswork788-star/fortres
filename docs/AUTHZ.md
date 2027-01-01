# Authorization API (Policy Decision Point)

A gateway decides access for the requests that pass **through** it. A **PDP** answers the same question for any
service that asks — *may this subject take this action on this resource?* — so your services stop each
re-implementing allow/deny and instead ask Fortress.

Crucially, the PDP reuses the **same engine and the same rules** (`fortress/policy.py`, your `POLICY_FILE`) that
the gate enforces, so a decision the PDP returns and a decision the gate makes can never drift apart.

## Endpoint

```
POST /.fortress/authz          (edge mode)     |     POST /security/authz   (non-edge)
Authorization: Bearer <AUTHZ_TOKEN>
Content-Type: application/json

{"resource": "/reports/q3", "action": "GET",
 "subject": {"sub": "u1", "email": "a@acme.com", "groups": ["analyst"], "roles": []}}
```

Response:

```json
{"allow": true, "reason": "rule:/reports", "shadow": false}
```

- `resource` → the policy path (matched exactly as the gate matches request paths, canonicalized).
- `action` → the method (`GET`, `POST`, `*` …).
- `subject` → an identity in the same shape the gate authorizes on. **Absent or empty `subject` = anonymous.**
- `reason` is `rule:<path>`, `default`, or `shadow:rule:<path>`; `shadow` is `true` when a shadow
  (audit-only) rule matched — the PDP returns allow but flags that the rule *would* deny once enforced.

Every decision is written to the security log / audit trail (`type: authz`).

## Enable

Set **both**:

| Variable | Meaning |
|---|---|
| `AUTHZ_TOKEN` | Bearer token callers must present. Enables the endpoint. |
| `POLICY_FILE` | The Zero-Trust rules to decide against (same file the gate uses). |

With no policy loaded the endpoint answers `503`. A missing/incorrect token is **not** treated as a PDP call —
the request falls through to the normal gate, exactly like the admin and metrics endpoints.

```bash
export AUTHZ_TOKEN="$(openssl rand -hex 24)"
export POLICY_FILE=/etc/fortress/policy.json
```

## Security notes

- The token check is constant-time, mirroring the admin/metrics endpoints.
- The PDP reveals policy *decisions*, not secrets, but treat `AUTHZ_TOKEN` as sensitive and restrict the endpoint
  to your internal network. It is least-privilege: a service that asks authorization questions does **not** hold
  the far more powerful admin token.
- In multi-tenant mode the decision runs in the caller's bound tenant context, so tenant-scoped rules apply.

## Not yet

Agent-aware decisions (keying a rule on an agent passport id from `fortress/agents.py`) and a gRPC transport are
natural follow-ons; today the PDP speaks JSON over HTTP and authorizes on identity attributes.
