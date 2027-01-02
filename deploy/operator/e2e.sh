#!/usr/bin/env bash
# Live verification of the operator on a kind cluster. Run on a machine with kind + kubectl + python.
# NOT executed in this build sandbox (no cluster); this is the script CI's kind runners / a maintainer uses.
set -euo pipefail
cd "$(dirname "$0")/../.."
kind create cluster --name fortress-op 2>/dev/null || true
kubectl apply -f deploy/operator/crds/fortressgateway.yaml
kubectl apply -f deploy/operator/rbac.yaml
pip install -q -r deploy/operator/requirements.txt
kopf run -m fortress_operator.operator --standalone --all-namespaces >/tmp/operator.log 2>&1 &
OP=$!; trap 'kill $OP 2>/dev/null || true' EXIT
sleep 8
kubectl create secret generic fortress-secrets \
  --from-literal=SERVER_SECRET="$(python -c 'import secrets;print(secrets.token_hex(32))')" \
  --from-literal=GATEWAY_SECRET="$(python -c 'import secrets;print(secrets.token_hex(32))')" 2>/dev/null || true
kubectl apply -f deploy/operator/examples/fortressgateway.yaml
kubectl wait --for=condition=available --timeout=150s deploy/edge \
  || { echo "FAILED"; kubectl get deploy,svc; kubectl describe deploy/edge; cat /tmp/operator.log; exit 1; }
test "$(kubectl get deploy/edge -o jsonpath='{.spec.replicas}')" = "2"
kubectl get svc/edge >/dev/null
echo "OK: FortressGateway/edge reconciled -> Deployment/edge available (2 replicas) + Service/edge"
