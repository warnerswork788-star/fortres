# Kubernetes operator (alpha)

Manage Fortress gateways as native Kubernetes objects. You declare a `FortressGateway` custom resource; the
operator reconciles it into a `Deployment` + `Service` (owner‑referenced, so they're garbage‑collected with the
CR). This is the cloud‑native way to run Fortress — `kubectl apply` a desired state instead of hand‑writing
Deployments or juggling env vars.

> **Status: alpha (`fortress.dev/v1alpha1`).** The CR→manifests translation (`fortress_operator/reconcile.py`) is
> pure and unit‑tested (`tests/test_operator_reconcile.py`); the live in‑cluster reconcile is verified by
> `deploy/operator/e2e.sh` on kind, not by the Python test suite.

## The custom resource

```yaml
apiVersion: fortress.dev/v1alpha1
kind: FortressGateway
metadata: {name: edge, namespace: default}
spec:
  image: ghcr.io/warnerswork788-star/fortres:v37
  replicas: 2
  allowedHosts: "app.example.com"
  upstreamUrl: "http://app:80"
  redisUrl: "redis://redis:6379/0"          # optional shared store
  serverSecret:  {secretName: fortress-secrets, key: SERVER_SECRET}
  gatewaySecret: {secretName: fortress-secrets, key: GATEWAY_SECRET}
  env: {AI_SCRAPER_POLICY: "limit"}          # extra non-secret env; NEVER secrets (use *Secret refs)
  service: {type: ClusterIP, port: 8000}
```

## Install

```bash
kubectl apply -f deploy/operator/crds/fortressgateway.yaml     # the CRD
kubectl apply -f deploy/operator/rbac.yaml                     # ServiceAccount + ClusterRole
# Build + push the operator image, then run it in-cluster:
docker build -f deploy/operator/Dockerfile -t ghcr.io/…/fortres-operator:TAG .
kubectl apply -f deploy/operator/operator.yaml                 # the operator Deployment
# Now declare gateways:
kubectl apply -f deploy/operator/examples/fortressgateway.yaml
kubectl get fortressgateways        # short name: fgw
```

To develop against a local cluster without building an image, run the controller from your machine:

```bash
pip install -r deploy/operator/requirements.txt
kopf run -m fortress_operator.operator --standalone --all-namespaces
```

## Verify end‑to‑end (kind)

```bash
deploy/operator/e2e.sh     # creates a kind cluster, applies the CRD/RBAC/CR, asserts Deployment/edge is Available
```

## Notes

- Secrets are referenced (`serverSecret`/`gatewaySecret` → `secretKeyRef`), never inlined; `env` is for non‑secret
  feature flags only.
- The managed pods run hardened (non‑root, read‑only rootfs, all caps dropped) and get readiness/liveness probes
  on `/.fortress/readyz` and `/.fortress/healthz` with an allowed `Host` header.
- Alpha scope: one CR kind (`FortressGateway`) → Deployment + Service. `FortressPolicy`/`FortressTenant` CRDs and
  status conditions are the natural next increments.
