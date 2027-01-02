"""The operator's pure CR->manifests translation (fortress_operator/reconcile.py). Fully testable without a
cluster; the live reconcile is covered by the kind CI job."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fortress_operator.reconcile import desired_objects   # noqa: E402


def _by_kind(objs):
    return {o["kind"]: o for o in objs}


def test_full_spec_produces_correct_deployment_and_service():
    spec = {
        "image": "ghcr.io/warnerswork788-star/fortres:v37", "replicas": 3,
        "allowedHosts": "app.example.com,www.example.com", "upstreamUrl": "http://app:80",
        "redisUrl": "redis://redis:6379/0",
        "serverSecret": {"secretName": "fortress-secrets", "key": "SERVER_SECRET"},
        "gatewaySecret": {"secretName": "fortress-secrets", "key": "GATEWAY_SECRET"},
        "env": {"AI_SCRAPER_POLICY": "limit", "AUTHZ_TOKEN": "x"},
        "service": {"type": "ClusterIP", "port": 8080},
    }
    objs = _by_kind(desired_objects("edge", "prod", spec))
    dep, svc = objs["Deployment"], objs["Service"]
    c = dep["spec"]["template"]["spec"]["containers"][0]
    assert dep["spec"]["replicas"] == 3 and c["image"].endswith(":v37")
    assert dep["metadata"]["namespace"] == "prod"
    env = {e["name"]: e for e in c["env"]}
    assert env["ALLOWED_HOSTS"]["value"] == "app.example.com,www.example.com"
    assert env["UPSTREAM_URL"]["value"] == "http://app:80" and env["REDIS_URL"]["value"].startswith("redis://")
    assert env["SERVER_SECRET"]["valueFrom"]["secretKeyRef"] == {"name": "fortress-secrets", "key": "SERVER_SECRET"}
    assert env["GATEWAY_SECRET"]["valueFrom"]["secretKeyRef"]["key"] == "GATEWAY_SECRET"
    assert env["AI_SCRAPER_POLICY"]["value"] == "limit" and env["AUTHZ_TOKEN"]["value"] == "x"
    # probe presents an allowed Host header (first host), and hits the edge health paths
    assert c["livenessProbe"]["httpGet"]["path"] == "/.fortress/healthz"
    assert {"name": "Host", "value": "app.example.com"} in c["livenessProbe"]["httpGet"]["httpHeaders"]
    assert c["readinessProbe"]["httpGet"]["path"] == "/.fortress/readyz"
    # hardened container
    assert c["securityContext"]["readOnlyRootFilesystem"] is True and c["securityContext"]["runAsNonRoot"] is True
    assert svc["spec"]["ports"][0] == {"port": 8080, "targetPort": 8000, "name": "http"}
    assert svc["spec"]["selector"] == dep["spec"]["selector"]["matchLabels"]


def test_defaults_when_minimal():
    objs = _by_kind(desired_objects("g", "default", {}))
    c = objs["Deployment"]["spec"]["template"]["spec"]["containers"][0]
    assert objs["Deployment"]["spec"]["replicas"] == 1          # default
    assert c["image"].startswith("ghcr.io/warnerswork788-star/fortres:")  # default image
    assert c["env"] == []                                       # nothing configured
    assert objs["Service"]["spec"]["ports"][0]["port"] == 8000  # default port


def test_wildcard_host_sets_no_probe_host_header():
    c = desired_objects("g", "default", {"allowedHosts": "*"})[0]["spec"]["template"]["spec"]["containers"][0]
    assert "httpHeaders" not in c["livenessProbe"]["httpGet"]       # '*' -> no Host header pinned


def test_secret_ref_ignored_when_incomplete():
    spec = {"serverSecret": {"secretName": "s"}}                 # missing 'key'
    c = desired_objects("g", "default", spec)[0]["spec"]["template"]["spec"]["containers"][0]
    assert all(e["name"] != "SERVER_SECRET" for e in c["env"])   # not added without a complete ref


def test_labels_are_consistent_and_selectable():
    objs = _by_kind(desired_objects("edge", "prod", {}))
    dep_labels = objs["Deployment"]["metadata"]["labels"]
    assert dep_labels["app.kubernetes.io/instance"] == "edge"
    assert objs["Deployment"]["spec"]["selector"]["matchLabels"] == dep_labels      # selector matches pods
    assert objs["Service"]["spec"]["selector"] == dep_labels
