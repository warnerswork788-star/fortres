"""kopf operator: reconcile FortressGateway custom resources into a Deployment + Service.

Thin by design -- all the manifest logic lives in reconcile.desired_objects(), which is pure and unit-tested
without a cluster. This module only wires that to the Kubernetes API: on create/update/resume it adopts the
objects (owner references, so the Deployment/Service are garbage-collected with the CR) and server-side-applies
them. Run with `kopf run -m fortress_operator.operator` (see deploy/operator/OPERATOR.md and the kind e2e script).

Requires kopf + the kubernetes client (deploy/operator/requirements.txt). This runtime is verified on a cluster
by deploy/operator/e2e.sh (kind), not by the Python unit tests.
"""
from __future__ import annotations

import kopf
from kubernetes import config, dynamic
from kubernetes.client import api_client

from .reconcile import desired_objects

_FIELD_MANAGER = "fortress-operator"

try:
    config.load_incluster_config()
except config.ConfigException:          # running `kopf run` off-cluster against a local kubeconfig
    config.load_kube_config()

_DYN = dynamic.DynamicClient(api_client.ApiClient())


def _apply(obj):
    res = _DYN.resources.get(api_version=obj["apiVersion"], kind=obj["kind"])
    _DYN.server_side_apply(res, body=obj, field_manager=_FIELD_MANAGER, force_conflicts=True)


@kopf.on.create("fortress.dev", "v1alpha1", "fortressgateways")
@kopf.on.update("fortress.dev", "v1alpha1", "fortressgateways")
@kopf.on.resume("fortress.dev", "v1alpha1", "fortressgateways")
def reconcile(spec, name, namespace, patch, **_):
    objs = desired_objects(name, namespace, dict(spec or {}))
    for obj in objs:
        kopf.adopt(obj)                 # ownerReferences -> children GC'd when the CR is deleted
        _apply(obj)
    patch.status["ready"] = True
    patch.status["replicas"] = int((spec or {}).get("replicas", 1) or 1)
