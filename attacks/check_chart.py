"""Checks the Helm chart in charts/fortress with a real `helm` (run in CI): lint, the rendered manifest's hardening,
refusal of unsafe values, and writes the rendered manifest for the ingress-nginx attack phase:

    python attacks/check_chart.py rendered.yaml [rendered-traefik.yaml [rendered-gateway.yaml]]
    K8S_MANIFEST=rendered.yaml PHASES=k8s-ingress-nginx python attacks/run_attacks.py memory
    K8S_TRAEFIK_MANIFEST=rendered-traefik.yaml PHASES=k8s-traefik python attacks/run_attacks.py memory
    K8S_TRAEFIK_MANIFEST=rendered-gateway.yaml PHASES=k8s-traefik python attacks/run_attacks.py memory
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
        if v is None:                   # null: helm removes the key
            sets += ["--set", "%s=null" % k]
            continue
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
    check(not [d for d in docs if d["kind"] == "Middleware"], "ingress-nginx: no Traefik objects")

    # Traefik: the same protection through three Middlewares
    ttext, tdocs = render(**{"ingress.controller": "traefik"})
    tk = {d["kind"]: d for d in tdocs}
    tenv = {e["name"]: e for e in tk["Deployment"]["spec"]["template"]["spec"]["containers"][0]["env"]}
    check(tenv["FORWARD_AUTH"]["value"] == "traefik", "traefik: Fortress in traefik mode")
    mws = {d["metadata"]["name"]: d["spec"] for d in tdocs if d["kind"] == "Middleware"}
    check(set(mws) == {"fortress-limits", "fortress-clean", "fortress-auth"}, "traefik: three Middlewares")
    fa = mws["fortress-auth"]["forwardAuth"]
    check(fa["address"] == "http://fortress.web.svc.cluster.local:8000/.fortress/auth"
          and fa["authResponseHeaders"] == ["X-Fortress-Verified", "X-Fortress-Crawler", "X-Fortress-Auth"],
          "traefik: forwardAuth asks this release's Service and passes only Fortress's headers")
    cleaned = mws["fortress-clean"]["headers"]["customRequestHeaders"]
    check(all(cleaned.get(h) == "" for h in ("X-Fortress-Verified", "X-Fortress-Crawler", "X-Fortress-Auth",
                                             "X-Forwarded-Uri", "X-Forwarded-Method", "X-Forwarded-Host")),
          "traefik: client copies of trusted headers and of the request description removed")
    check(mws["fortress-limits"]["buffering"]["maxRequestBodyBytes"] == 10485760, "traefik: upload limit")
    tings = [d for d in tdocs if d["kind"] == "Ingress"]
    tgated = [i for i in tings if "traefik.ingress.kubernetes.io/router.middlewares" in i["metadata"].get("annotations", {})]
    check(len(tgated) == 1 and tgated[0]["metadata"]["annotations"]["traefik.ingress.kubernetes.io/router.middlewares"]
          == "web-fortress-limits@kubernetescrd,web-fortress-clean@kubernetescrd,web-fortress-auth@kubernetescrd",
          "traefik: protected Ingress runs limits, clean, auth in that order")
    check(all(i["spec"]["ingressClassName"] == "traefik" for i in tings), "traefik: ingress class")
    check(not any("nginx.ingress.kubernetes.io/auth-url" in i["metadata"].get("annotations", {}) for i in tings),
          "traefik: no ingress-nginx annotations")
    topen = [p for i in tings if i is not tgated[0] for r in i["spec"]["rules"] for p in r["http"]["paths"]]
    check({p["path"] for p in topen} == {"/.fortress/" + x for x in ("page", "challenge", "verify", "csrf", "logout")}
          and all(p["pathType"] == "Exact" for p in topen), "traefik: only the browser-check pages skip the decision")
    check(tk["NetworkPolicy"]["spec"]["ingress"][0]["from"][0]["namespaceSelector"]["matchLabels"]
          == {"kubernetes.io/metadata.name": "traefik"}, "traefik: NetworkPolicy lets only Traefik's namespace in")
    check(not any("traefik.ingress.kubernetes.io/router.tls" in i["metadata"].get("annotations", {}) for i in tings),
          "traefik without tls: plain HTTP routes (TLS left to the controller)")
    _, sdocs = render(**{"ingress.controller": "traefik", "ingress.tls[0].secretName": "example-com-tls",
                         "ingress.tls[0].hosts[0]": "example.com"})
    sings = [d for d in sdocs if d["kind"] == "Ingress"]
    check(len(sings) == 2 and all(i["metadata"]["annotations"].get("traefik.ingress.kubernetes.io/router.tls") == "true"
                                  and i["spec"]["tls"][0]["secretName"] == "example-com-tls" for i in sings),
          "traefik with tls: both Ingresses served over HTTPS (Traefik ignores tls: alone)")
    if len(sys.argv) > 2:
        open(sys.argv[2], "w").write(ttext)
        print("rendered Traefik manifest written to", sys.argv[2])

    # Gateway API: HTTPRoutes on the user's Gateway instead of Ingresses, same Middlewares in the same order.
    gw = {"ingress.controller": "traefik", "ingress.api": "gateway", "ingress.gateway.parentRefs[0].name": "web",
          "ingress.gateway.parentRefs[0].namespace": "gateways", "ingress.gateway.parentRefs[0].sectionName": "https"}
    gtext, gdocs = render(**gw)
    check(not [d for d in gdocs if d["kind"] == "Ingress"], "gateway: no Ingresses")
    check({d["metadata"]["name"] for d in gdocs if d["kind"] == "Middleware"}
          == {"fortress-limits", "fortress-clean", "fortress-auth"}, "gateway: the same three Middlewares")
    routes = {d["metadata"]["name"]: d["spec"] for d in gdocs if d["kind"] == "HTTPRoute"}
    check(set(routes) == {"fortress-protected", "fortress-check"}, "gateway: protected and check routes")
    check(all(r["parentRefs"] == [{"name": "web", "namespace": "gateways", "sectionName": "https"}]
              and r["hostnames"] == ["example.com"] for r in routes.values()), "gateway: attached to the given Gateway, host only")
    prot = routes["fortress-protected"]["rules"]
    check(len(prot) == 1 and prot[0]["matches"] == [{"path": {"type": "PathPrefix", "value": "/"}}]
          and [(f["type"], f["extensionRef"]) for f in prot[0]["filters"]]
          == [("ExtensionRef", {"group": "traefik.io", "kind": "Middleware", "name": "fortress-" + x})
              for x in ("limits", "clean", "auth")]
          and prot[0]["backendRefs"] == [{"name": "your-app", "port": 80}],
          "gateway: everything runs limits, clean, auth in that order before the app")
    chk = routes["fortress-check"]["rules"]
    check(len(chk) == 1 and "filters" not in chk[0]
          and chk[0]["matches"] == [{"path": {"type": "Exact", "value": "/.fortress/" + x}}
                                    for x in ("page", "challenge", "verify", "csrf", "logout")]
          and chk[0]["backendRefs"] == [{"name": "fortress", "port": 8000}],
          "gateway: only the exact browser-check pages skip the decision")
    gdep = [d for d in gdocs if d["kind"] == "Deployment"][0]["spec"]["template"]["spec"]["containers"][0]
    check({e["name"]: e.get("value") for e in gdep["env"]}["FORWARD_AUTH"] == "traefik", "gateway: Fortress in traefik mode")
    if len(sys.argv) > 3:
        open(sys.argv[3], "w").write(gtext)
        print("rendered Gateway API manifest written to", sys.argv[3])

    # Envoy Gateway: the same HTTPRoutes, the decision through a SecurityPolicy (ext_authz) on the protected one.
    eg = dict(gw, **{"ingress.controller": "envoy-gateway"})
    _, edocs = render(**eg)
    ek = {}
    for d in edocs:
        ek.setdefault(d["kind"], []).append(d)
    check("Middleware" not in ek and "Ingress" not in ek and "BackendTrafficPolicy" not in ek,
          "envoy-gateway: no Traefik or Ingress objects, no body buffering unless asked")
    eroutes = {d["metadata"]["name"]: d["spec"] for d in ek["HTTPRoute"]}
    eprot = eroutes["fortress-protected"]["rules"][0]
    check([f["type"] for f in eprot["filters"]] == ["RequestHeaderModifier"]
          and {"x-original-url", "x-forwarded-uri", "x-http-method-override", "forwarded"}
          <= {h.lower() for h in eprot["filters"][0]["requestHeaderModifier"]["remove"]},
          "envoy-gateway: request-description headers removed before the app")
    check("filters" not in eroutes["fortress-check"]["rules"][0], "envoy-gateway: check pages unfiltered")
    sp = ek["SecurityPolicy"][0]["spec"]
    check(len(ek["SecurityPolicy"]) == 1 and sp["targetRefs"] == [{"group": "gateway.networking.k8s.io",
                                                                    "kind": "HTTPRoute", "name": "fortress-protected"}],
          "envoy-gateway: the decision applies to the protected route (all paths but the check pages)")
    ea = sp["extAuth"]
    check(ea["failOpen"] is False and ea["http"]["path"] == "/.fortress/auth"
          and ea["http"]["backendRefs"] == [{"name": "fortress", "port": 8000}]
          and ea["http"]["headersToBackend"] == ["x-fortress-verified", "x-fortress-crawler", "x-fortress-auth"],
          "envoy-gateway: fail closed, asks this release's Service, passes only Fortress's headers")
    sent = set(ea["headersToExtAuth"])
    check({"cookie", "user-agent", "origin", "sec-fetch-site", "sec-fetch-mode", "x-forwarded-for", "x-csrf-token",
           "sec-websocket-key", "x-original-url", "x-forwarded-uri"} <= sent
          and not sent & {"upgrade", "connection", "transfer-encoding", "te"},
          "envoy-gateway: Fortress sees the visitor's headers and spoofing attempts, never hop-by-hop ones")
    edep = ek["Deployment"][0]["spec"]["template"]["spec"]["containers"][0]
    check({e["name"]: e.get("value") for e in edep["env"]}["FORWARD_AUTH"] == "envoy", "envoy-gateway: Fortress in envoy mode")
    check(ek["NetworkPolicy"][0]["spec"]["ingress"][0]["from"][0]["namespaceSelector"]["matchLabels"]
          == {"kubernetes.io/metadata.name": "envoy-gateway-system"}, "envoy-gateway: NetworkPolicy lets only its proxies in")
    _, bdocs = render(**dict(eg, **{"ingress.envoyGateway.maxRequestBody": "10Mi"}))
    btp = [d["spec"] for d in bdocs if d["kind"] == "BackendTrafficPolicy"]
    check(btp == [{"targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "fortress-protected"}],
                   "requestBuffer": {"limit": "10Mi", "mode": "BufferAndLimit"}}], "envoy-gateway: upload limit when asked")

    # Istio: a VirtualService for routing, an AuthorizationPolicy (CUSTOM) on the gateway pods for the decision.
    ist = {"ingress.controller": "istio", "ingress.istio.gateways[0]": "istio-ingress/web"}
    _, idocs = render(**ist)
    ik = {d["kind"]: d for d in idocs}
    check(not [d for d in idocs if d["kind"] in ("Ingress", "Middleware", "HTTPRoute")], "istio: no Ingress objects")
    idep = ik["Deployment"]["spec"]["template"]["spec"]["containers"][0]
    check({e["name"]: e.get("value") for e in idep["env"]}["FORWARD_AUTH"] == "envoy", "istio: Fortress in envoy mode")
    vs = ik["VirtualService"]["spec"]
    check(vs["hosts"] == ["example.com"] and vs["gateways"] == ["istio-ingress/web"], "istio: on the given Gateway, host only")
    check([r["name"] for r in vs["http"]] == ["check", "app"]
          and vs["http"][0]["match"] == [{"uri": {"exact": "/.fortress/" + x}}
                                         for x in ("page", "challenge", "verify", "csrf", "logout")]
          and vs["http"][0]["route"] == [{"destination": {"host": "fortress", "port": {"number": 8000}}}]
          and "match" not in vs["http"][1]
          and vs["http"][1]["route"] == [{"destination": {"host": "your-app", "port": {"number": 80}}}],
          "istio: exact check pages to Fortress, everything else to the app")
    check({"x-original-url", "x-forwarded-uri", "x-http-method-override", "forwarded"}
          <= {h.lower() for h in vs["http"][1]["headers"]["request"]["remove"]}
          and not any(h.lower().startswith("x-fortress") for h in vs["http"][1]["headers"]["request"]["remove"]),
          "istio: request-description headers removed before the app (Fortress's own kept)")
    ap = ik["AuthorizationPolicy"]
    check(ap["metadata"]["namespace"] == "istio-ingress" and ap["spec"]["selector"]["matchLabels"] == {"istio": "ingress"}
          and ap["spec"]["action"] == "CUSTOM" and ap["spec"]["provider"] == {"name": "fortress"},
          "istio: CUSTOM policy on the gateway pods, asking the fortress provider")
    op = ap["spec"]["rules"][0]["to"][0]["operation"]
    check(len(ap["spec"]["rules"]) == 1 and op["hosts"] == ["example.com", "example.com:*"]
          and op["notPaths"] == ["/.fortress/" + x for x in ("page", "challenge", "verify", "csrf", "logout")]
          and set(op) == {"hosts", "notPaths"}, "istio: every path of the host judged except the exact check pages")
    check(len([d for d in idocs if d["kind"] == "AuthorizationPolicy"]) == 1,
          "istio: no east-west policies by default (workloads is empty)")

    # Istio east-west (opt-in): a per-workload AuthorizationPolicy sends service-to-service calls to Fortress too.
    ew = dict(ist, **{"ingress.istio.workloads[0].name": "orders",
                      "ingress.istio.workloads[0].namespace": "apps",
                      "ingress.istio.workloads[0].selector.app": "orders"})
    _, ewdocs = render(**ew)
    aps = [d for d in ewdocs if d["kind"] == "AuthorizationPolicy"]
    check(len(aps) == 2, "istio east-west: the gateway policy plus one workload policy")
    wap = [d for d in aps if d["metadata"]["namespace"] == "apps"][0]
    check(wap["metadata"]["name"] == "fortress-ew-orders"
          and wap["spec"]["selector"]["matchLabels"] == {"app": "orders"}
          and wap["spec"]["action"] == "CUSTOM" and wap["spec"]["provider"] == {"name": "fortress"}
          and wap["spec"]["rules"] == [{}],
          "istio east-west: CUSTOM policy on the workload's sidecars, every inbound call judged by fortress")
    check(ik["NetworkPolicy"]["spec"]["ingress"][0]["from"][0]["namespaceSelector"]["matchLabels"]
          == {"kubernetes.io/metadata.name": "istio-ingress"}, "istio: NetworkPolicy lets only the gateway's namespace in")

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
                     ({"ingress.app.service": ""}, "no app service"),
                     ({"ingress.controller": "haproxy"}, "unknown ingress controller"),
                     ({"ingress.api": "gateway", "ingress.gateway.parentRefs[0].name": "web"},
                      "Gateway API without Traefik's Middlewares"),
                     ({"ingress.api": "gateway", "ingress.controller": "traefik"}, "Gateway API without a Gateway"),
                     (dict(gw, **{"ingress.tls[0].secretName": "x"}), "ingress.tls with Gateway API (TLS is the Gateway's)"),
                     ({"ingress.api": "httproute"}, "unknown route API"),
                     ({"ingress.controller": "istio"}, "Istio without a Gateway"),
                     ({"ingress.controller": "envoy-gateway"}, "Envoy Gateway with Ingress objects (it needs HTTPRoutes)"),
                     (dict(ist, **{"ingress.tls[0].secretName": "x"}), "ingress.tls with Istio (TLS is the Gateway's)"),
                     (dict(ist, **{"ingress.istio.gatewaySelector": None}), "Istio policy without a pod selector")):
        p = helm("template", "fortress", values=dict(GOOD, **bad), ok=False)
        check(p.returncode != 0, "refused: " + why)
    if len(sys.argv) > 1:
        open(sys.argv[1], "w").write(text)
        print("rendered manifest written to", sys.argv[1])


if __name__ == "__main__":
    main()
