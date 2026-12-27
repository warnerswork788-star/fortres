# Service mesh integration (Istio)

Fortress plugs into a service mesh as the **authorization decision point** — the mesh handles transport, Fortress
handles "is this request allowed?". This is the "integrate, don't reinvent" approach: Istio already does mTLS and
workload identity extremely well, so Fortress does not reimplement any of that; it registers as an Istio **external
authorization provider** (`envoyExtAuthzHttp`) and sidecars consult it.

## Division of labour

| Concern | Who |
|---|---|
| Encryption in transit, mutual TLS between workloads | **Istio** (mesh mTLS) |
| Workload identity (SPIFFE), cert rotation | **Istio** |
| Routing, retries, traffic shifting | **Istio** |
| *Is this request verified / authorized?* (bot/abuse checks, sessions, MFA, **policy engine**) | **Fortress** (ext_authz) |

Register the provider once in istiod's `meshConfig` (the chart's post-install `NOTES` prints the exact snippet):

```yaml
extensionProviders:
  - name: fortress
    envoyExtAuthzHttp:
      service: fortress.<ns>.svc.cluster.local
      port: 8000
      # … (NOTES prints headers to forward/return)
```

## North-south (ingress) — already supported

`controller: istio` renders a `VirtualService` (check pages to Fortress, everything else to the app) and an
`AuthorizationPolicy` (`action: CUSTOM`, `provider: fortress`) on the **ingress gateway** pods, so every request
entering the mesh for your host is judged by Fortress. Exercised on a real kind + Istio cluster in CI.

## East-west (service-to-service) — opt-in

To authorize **mesh-internal** calls to a service too, list the workload under `ingress.istio.workloads`:

```yaml
ingress:
  controller: istio
  istio:
    workloads:
      - {name: orders, namespace: apps, selector: {app: orders}}
      - {name: billing, namespace: apps, selector: {app: billing}}
```

Each entry emits an `AuthorizationPolicy` (`action: CUSTOM` → the `fortress` provider) on that workload's
sidecars with a catch-all rule, so **every inbound call to the workload is sent to Fortress for a decision** —
not just traffic from the ingress gateway. Combined with the policy engine (`docs/POLICY.md`), the caller's
forwarded identity can drive per-route authorization between services. Empty by default (north-south only).

## Honest scope

- The **east-west chart objects are validated by rendering** (`attacks/check_chart.py`) — the YAML is correct and
  selects the right workloads. **Full ext_authz east-west *behaviour* should be validated on your own mesh**; CI
  exercises the north-south path end-to-end on kind + Istio, not every east-west topology.
- mTLS, identity and transport remain **Istio's** responsibility — Fortress is the decision plane, not the data
  plane for mesh encryption. For non-Istio meshes (Linkerd, Consul, …), use their external-authz / forward-auth
  hook pointing at Fortress the same way; only the Istio objects are shipped in the chart today.
