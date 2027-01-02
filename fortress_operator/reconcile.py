"""Pure translation from a FortressGateway spec to the Kubernetes objects that realise it.

This is the heart of the operator and it is deliberately a PURE function -- no cluster, no kopf, no side effects
-- so it is fully unit-testable without a Kubernetes API. The operator wrapper (operator.py) just calls
`desired_objects()` and applies what it returns. Keeping the logic here means "does the CR produce the right
Deployment/Service?" is answered by ordinary tests; only "does applying them to a live cluster work?" needs kind.

A FortressGateway spec (see the CRD) looks like:

    spec:
      image: ghcr.io/warnerswork788-star/fortres:v37
      replicas: 2
      allowedHosts: "app.example.com"
      upstreamUrl: http://app:80
      redisUrl: redis://redis:6379/0                 # optional shared store
      serverSecret:  {secretName: fortress-secrets, key: SERVER_SECRET}
      gatewaySecret: {secretName: fortress-secrets, key: GATEWAY_SECRET}   # optional
      env:           {AI_SCRAPER_POLICY: limit}       # optional extra non-secret env
      service:       {type: ClusterIP, port: 8000}
"""
from __future__ import annotations

_DEFAULT_IMAGE = "ghcr.io/warnerswork788-star/fortres:latest"
_CONTAINER_PORT = 8000


def _labels(name):
    return {"app.kubernetes.io/name": "fortress", "app.kubernetes.io/instance": name,
            "app.kubernetes.io/managed-by": "fortress-operator"}


def _env(spec):
    """Build the container env: plain spec fields, secret refs, then operator-provided extras."""
    env = []
    if spec.get("allowedHosts"):
        env.append({"name": "ALLOWED_HOSTS", "value": str(spec["allowedHosts"])})
    if spec.get("upstreamUrl"):
        env.append({"name": "UPSTREAM_URL", "value": str(spec["upstreamUrl"])})
    if spec.get("redisUrl"):
        env.append({"name": "REDIS_URL", "value": str(spec["redisUrl"])})
    for field, var in (("serverSecret", "SERVER_SECRET"), ("gatewaySecret", "GATEWAY_SECRET")):
        ref = spec.get(field)
        if ref and ref.get("secretName") and ref.get("key"):
            env.append({"name": var, "valueFrom": {"secretKeyRef": {"name": ref["secretName"], "key": ref["key"]}}})
    # extra non-secret env (feature flags), sorted for a deterministic manifest
    for k in sorted((spec.get("env") or {})):
        env.append({"name": str(k), "value": str(spec["env"][k])})
    return env


def _probe(path, host):
    p = {"httpGet": {"path": path, "port": _CONTAINER_PORT}, "periodSeconds": 10, "timeoutSeconds": 2}
    if host and host != "*":
        p["httpGet"]["httpHeaders"] = [{"name": "Host", "value": host}]
    return p


def desired_objects(name, namespace, spec):
    """Return the list of Kubernetes manifest dicts (Deployment, Service) that realise `spec`. Pure."""
    spec = spec or {}
    labels = _labels(name)
    image = spec.get("image") or _DEFAULT_IMAGE
    replicas = int(spec.get("replicas", 1) or 1)
    # edge mode serves health under /.fortress; a probe must present an allowed Host header
    first_host = str(spec.get("allowedHosts", "")).split(",")[0].strip() or "*"
    health = "/.fortress/healthz"
    svc = spec.get("service") or {}
    svc_port = int(svc.get("port", _CONTAINER_PORT) or _CONTAINER_PORT)

    deployment = {
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": name, "namespace": namespace, "labels": labels},
        "spec": {
            "replicas": replicas,
            "selector": {"matchLabels": labels},
            "template": {
                "metadata": {"labels": labels},
                "spec": {"containers": [{
                    "name": "fortress", "image": image,
                    "ports": [{"containerPort": _CONTAINER_PORT, "name": "http"}],
                    "env": _env(spec),
                    "readinessProbe": _probe("/.fortress/readyz", first_host),
                    "livenessProbe": _probe(health, first_host),
                    "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                        "runAsNonRoot": True, "capabilities": {"drop": ["ALL"]}},
                }]},
            },
        },
    }
    service = {
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": name, "namespace": namespace, "labels": labels},
        "spec": {"type": svc.get("type", "ClusterIP"), "selector": labels,
                 "ports": [{"port": svc_port, "targetPort": _CONTAINER_PORT, "name": "http"}]},
    }
    return [deployment, service]
