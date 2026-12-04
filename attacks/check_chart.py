"""Checks the Helm chart in charts/fortress with a real `helm` (run in CI): lint, the rendered manifest's hardening,
refusal of unsafe values, and writes the rendered manifest for the ingress-nginx attack phase:

    python attacks/check_chart.py rendered.yaml
    K8S_MANIFEST=rendered.yaml PHASES=k8s-ingress-nginx python attacks/run_attacks.py memory
"""
import os
import subprocess
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHART = os.path.join(ROOT, "charts", "fortress")
HELM = os.getenv("HELM_BIN", "helm")
GOOD = {"secrets.serverSecret": "s" * 64, "secrets.gatewaySecret": "g" * 40, "fortress.allowedHosts": "example.com",
        "ingress.host": "example.com", "ingress.app.service": "your-app"}


def helm(*args, values=None, ok=True):
    sets = []
    for k, v in (values if values is not None else GOOD).items():
        sets += ["--set-string" if isinstance(v, str) else "--set", "%s=%s" % (k, v)]
    p = subprocess.run([HELM, *args, CHART, *sets], capture_output=True, text=True)
    if ok and p.returncode:
        sys.exit("helm %s failed:\n%s%s" % (args[0], p.stdout, p.stderr))
    return p


def render(**extra):
    out = helm("template", "fortress", "--namespace", "web", values=dict(GOOD, **extra)).stdout
    return out, [d for d in yaml.safe_load_all(out) if d]


def check(cond, msg):
    if not cond:
        sys.exit("FAIL: " + msg)
    print("ok  " + msg)


def main():
    helm("lint", "--strict")
    print("ok  helm lint --strict")
    text, docs = render()
    kinds = {d["kind"]: d for d in docs}
    check({"Secret", "Deployment", "Service", "Ingress", "NetworkPolicy"} <= set(kinds), "all objects rendered")
    pod = kinds["Deployment"]["spec"]["template"]["spec"]
    c = pod["containers"][0]
    sc, psc = c["securityContext"], pod["securityContext"]
    check(psc["runAsNonRoot"] and psc["seccompProfile"]["type"] == "RuntimeDefault", "non-root, seccomp")
    check(sc["readOnlyRootFilesystem"] and not sc["allowPrivilegeEscalation"] and sc["capabilities"]["drop"] == ["ALL"],
          "read-only root, no privilege escalation, no capabilities")
    check(pod["automountServiceAccountToken"] is False, "no Kubernetes API token in the pod")
    env = {e["name"]: e for e in c["env"]}
    check(env["FORWARD_AUTH"]["value"] == "nginx" and env["ALLOWED_HOSTS"]["value"] == "example.com", "plug-in mode")
    check(all("value" not in env[k] for k in ("SERVER_SECRET", "GATEWAY_SECRET")), "secrets only from the Secret")
    check("s" * 64 not in yaml.safe_dump(kinds["Deployment"]), "secret value not in the Deployment")
    check(kinds["Service"]["spec"]["type"] == "ClusterIP", "Fortress not exposed outside the cluster")
    ings = [d for d in docs if d["kind"] == "Ingress"]
    gated = [i for i in ings if "nginx.ingress.kubernetes.io/auth-url" in i["metadata"].get("annotations", {})]
    check(len(gated) == 1, "one protected Ingress")
    check(gated[0]["metadata"]["annotations"]["nginx.ingress.kubernetes.io/auth-url"]
          == "http://fortress.web.svc.cluster.local:8000/.fortress/auth", "auth-url points at this release's Service")
    open_paths = [p for i in ings if i is not gated[0] for r in i["spec"]["rules"] for p in r["http"]["paths"]]
    check(all(p["pathType"] == "Exact" for p in open_paths) and
          {p["path"] for p in open_paths} == {"/.fortress/" + x for x in ("page", "challenge", "verify", "csrf", "logout")},
          "only the browser-check pages bypass the auth (never /.fortress/auth)")
    np = kinds["NetworkPolicy"]["spec"]["ingress"][0]["from"]
    check(np[0]["namespaceSelector"]["matchLabels"] == {"kubernetes.io/metadata.name": "ingress-nginx"},
          "NetworkPolicy: only the ingress controller reaches Fortress")
    _, d2 = render(**{"image.digest": "sha256:" + "a" * 64})
    img = [d for d in d2 if d["kind"] == "Deployment"][0]["spec"]["template"]["spec"]["containers"][0]["image"]
    check(img == "fortres@sha256:" + "a" * 64, "image pinned by digest when given")
    _, d3 = render(**{"replicaCount": 3, "fortress.store": "redis", "secrets.redisUrl": "redis://r:6379/0"})
    check([d for d in d3 if d["kind"] == "Deployment"][0]["spec"]["replicas"] == 3, "several copies with Redis")
    for bad, why in (({"secrets.serverSecret": ""}, "missing server secret"),
                     ({"secrets.serverSecret": "short"}, "short server secret"),
                     ({"replicaCount": 3}, "several copies without a shared store"),
                     ({"fortress.store": "redis"}, "Redis without its URL"),
                     ({"fortress.store": "mongo"}, "unknown store"),
                     ({"fortress.allowedHosts": ""}, "no allowed hosts"),
                     ({"ingress.app.service": ""}, "no app service")):
        p = helm("template", "fortress", values=dict(GOOD, **bad), ok=False)
        check(p.returncode != 0, "refused: " + why)
    if len(sys.argv) > 1:
        open(sys.argv[1], "w").write(text)
        print("rendered manifest written to", sys.argv[1])


if __name__ == "__main__":
    main()
