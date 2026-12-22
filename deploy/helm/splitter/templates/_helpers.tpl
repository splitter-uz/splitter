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
{{- define "splitter.validate" -}}
{{- if not (has .Values.mode (list "single" "ha")) -}}{{- fail "values.mode must be \"single\" or \"ha\"" -}}{{- end -}}
{{- range $t := list .Values.service.type .Values.ui.type -}}{{- if not (has $t (list "ClusterIP" "NodePort" "LoadBalancer")) -}}{{- fail (printf "service/ui type %q must be ClusterIP, NodePort or LoadBalancer" $t) -}}{{- end -}}{{- end -}}
{{- if not .Values.baseDomain -}}{{- fail "values.baseDomain is required" -}}{{- end -}}
{{- end -}}
