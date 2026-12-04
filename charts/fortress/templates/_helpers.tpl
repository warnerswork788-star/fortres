{{- define "fortress.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}{{ .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else -}}{{ printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- end -}}

{{- define "fortress.labels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "fortress.selector" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "fortress.secretName" -}}
{{- .Values.secrets.existingSecret | default (include "fortress.fullname" .) -}}
{{- end -}}

{{- define "fortress.image" -}}
{{- if .Values.image.digest -}}{{ printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else -}}{{ printf "%s:%s" .Values.image.repository .Values.image.tag }}{{- end -}}
{{- end -}}

{{- define "fortress.validate" -}}
{{- if not .Values.fortress.allowedHosts }}{{ fail "fortress.allowedHosts is required (your domain)" }}{{ end -}}
{{- if not (has .Values.fortress.store (list "memory" "sqlite" "redis")) }}{{ fail "fortress.store must be memory, sqlite or redis" }}{{ end -}}
{{- if and (gt (int .Values.replicaCount) 1) (ne .Values.fortress.store "redis") }}{{ fail "replicaCount > 1 needs fortress.store=redis: otherwise each copy keeps its own bans and limits" }}{{ end -}}
{{- if not .Values.secrets.existingSecret }}
{{- if lt (len .Values.secrets.serverSecret) 32 }}{{ fail "secrets.serverSecret is required: at least 32 random characters (or set secrets.existingSecret)" }}{{ end -}}
{{- if and (eq .Values.fortress.store "redis") (not .Values.secrets.redisUrl) }}{{ fail "fortress.store=redis needs secrets.redisUrl" }}{{ end -}}
{{- end -}}
{{- if not (has .Values.ingress.controller (list "ingress-nginx" "traefik" "istio" "envoy-gateway")) }}{{ fail "ingress.controller must be traefik, istio, envoy-gateway or ingress-nginx" }}{{ end -}}
{{- if and (eq .Values.ingress.controller "envoy-gateway") (ne .Values.ingress.api "gateway") }}{{ fail "ingress.controller=envoy-gateway needs ingress.api=gateway" }}{{ end -}}
{{- if eq .Values.ingress.controller "istio" }}
{{- if and .Values.ingress.enabled (not .Values.ingress.istio.gateways) }}{{ fail "ingress.controller=istio needs ingress.istio.gateways (your Istio Gateway, e.g. istio-ingress/web)" }}{{ end -}}
{{- if .Values.ingress.tls }}{{ fail "ingress.tls does not apply with Istio: TLS is your Istio Gateway's (credentialName)" }}{{ end -}}
{{- if not .Values.ingress.istio.gatewaySelector }}{{ fail "ingress.istio.gatewaySelector is required: without it the AuthorizationPolicy would cover every workload in its namespace" }}{{ end -}}
{{- end -}}
{{- if not (has .Values.ingress.api (list "ingress" "gateway")) }}{{ fail "ingress.api must be ingress or gateway" }}{{ end -}}
{{- if eq .Values.ingress.api "gateway" }}
{{- if not (has .Values.ingress.controller (list "traefik" "envoy-gateway")) }}{{ fail "ingress.api=gateway needs ingress.controller=traefik or envoy-gateway (the two that can ask Fortress from an HTTPRoute)" }}{{ end -}}
{{- if and .Values.ingress.enabled (not .Values.ingress.gateway.parentRefs) }}{{ fail "ingress.api=gateway needs ingress.gateway.parentRefs (your Gateway)" }}{{ end -}}
{{- if .Values.ingress.tls }}{{ fail "ingress.tls does not apply with ingress.api=gateway: TLS is configured on your Gateway's listener" }}{{ end -}}
{{- end -}}
{{- if .Values.ingress.enabled }}
{{- if not .Values.ingress.host }}{{ fail "ingress.host is required" }}{{ end -}}
{{- if not .Values.ingress.app.service }}{{ fail "ingress.app.service is required (your app's Service)" }}{{ end -}}
{{- end -}}
{{- end -}}

{{- define "fortress.className" -}}
{{- .Values.ingress.className | default (ternary "traefik" "nginx" (eq .Values.ingress.controller "traefik")) -}}
{{- end -}}

{{- define "fortress.controllerNamespace" -}}
{{- .Values.networkPolicy.ingressControllerNamespace | default (get (dict "traefik" "traefik" "istio" .Values.ingress.istio.gatewayNamespace "envoy-gateway" .Values.ingress.envoyGateway.namespace "ingress-nginx" "ingress-nginx") .Values.ingress.controller) -}}
{{- end -}}

{{- define "fortress.forwardAuth" -}}
{{- get (dict "traefik" "traefik" "istio" "envoy" "envoy-gateway" "envoy" "ingress-nginx" "nginx") .Values.ingress.controller -}}
{{- end -}}
