{{- define "splitter.name" -}}splitter{{- end -}}
{{- define "splitter.fullname" -}}
{{- if contains "splitter" .Release.Name -}}{{ .Release.Name | trunc 50 | trimSuffix "-" }}{{- else -}}{{ printf "%s-splitter" .Release.Name | trunc 50 | trimSuffix "-" }}{{- end -}}
{{- end -}}
{{- define "splitter.labels" -}}
app.kubernetes.io/name: splitter
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}
{{- define "splitter.selector" -}}
app.kubernetes.io/name: splitter
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "splitter.sa" -}}
{{- if .Values.serviceAccount.create -}}{{ default (include "splitter.fullname" .) .Values.serviceAccount.name }}{{- else -}}{{ default "default" .Values.serviceAccount.name }}{{- end -}}
{{- end -}}
{{- define "splitter.image" -}}{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}{{- end -}}
{{/* the declarative ingress.json for mode=ha */}}
{{- define "splitter.config" -}}
{{- $cfg := dict "provider" "kubernetes" "base_domain" .Values.baseDomain "default_expose" .Values.defaultExpose "interval" (int .Values.syncInterval) "access_lists" .Values.accessLists "namespaces" .Values.namespaces -}}
{{ $cfg | toPrettyJson }}
{{- end -}}
{{/* non-empty = true */}}
{{- define "splitter.daemonset" -}}{{- if and (eq .Values.mode "cluster") (eq .Values.kind "DaemonSet") -}}1{{- end -}}{{- end -}}
{{- define "splitter.autoscaling" -}}
{{- if and (ne .Values.mode "single") (not (include "splitter.daemonset" .)) -}}
{{- if kindIs "bool" .Values.autoscaling.enabled -}}{{- if .Values.autoscaling.enabled -}}1{{- end -}}{{- else if eq .Values.mode "ha" -}}1{{- end -}}
{{- end -}}
{{- end -}}
{{- define "splitter.trafficPolicy" -}}
{{- if .Values.service.externalTrafficPolicy -}}{{ .Values.service.externalTrafficPolicy }}
{{- else if or (eq .Values.service.type "LoadBalancer") (include "splitter.daemonset" .) -}}Local{{- else -}}Cluster{{- end -}}
{{- end -}}
{{- define "splitter.validate" -}}
{{- if not (has .Values.mode (list "cluster" "single" "ha")) -}}{{- fail "values.mode must be \"cluster\", \"single\" or \"ha\"" -}}{{- end -}}
{{- if not (has .Values.kind (list "Deployment" "DaemonSet")) -}}{{- fail "values.kind must be Deployment or DaemonSet" -}}{{- end -}}
{{- range $t := list .Values.service.type .Values.ui.type -}}{{- if not (has $t (list "ClusterIP" "NodePort" "LoadBalancer")) -}}{{- fail (printf "service/ui type %q must be ClusterIP, NodePort or LoadBalancer" $t) -}}{{- end -}}{{- end -}}
{{- if not .Values.baseDomain -}}{{- fail "values.baseDomain is required" -}}{{- end -}}
{{- end -}}
