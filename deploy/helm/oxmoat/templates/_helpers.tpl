{{/*
Common naming and label helpers.

Names follow Helm's usual conventions: `<release>-<chart>` unless the release
name already contains the chart name, so `helm install oxmoat ...` keeps the
short names used by `deploy/k8s`.
*/}}

{{- define "oxmoat.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "oxmoat.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := include "oxmoat.name" . -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "oxmoat.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Labels every object carries (Kubernetes recommended set). */}}
{{- define "oxmoat.labels" -}}
helm.sh/chart: {{ include "oxmoat.chart" . }}
{{ include "oxmoat.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/component: agent
app.kubernetes.io/part-of: {{ include "oxmoat.name" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/*
Selector labels. These are immutable: they never include the version, chart
or component, so upgrades cannot make a selector mismatch.
*/}}
{{- define "oxmoat.selectorLabels" -}}
app.kubernetes.io/name: {{ include "oxmoat.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "oxmoat.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}
{{- end -}}

{{- define "oxmoat.serviceAccountName" -}}
{{- default (include "oxmoat.fullname" .) .Values.serviceAccount.name -}}
{{- end -}}

{{- define "oxmoat.policyConfigMapName" -}}
{{- printf "%s-policies" (include "oxmoat.fullname" .) -}}
{{- end -}}

{{- define "oxmoat.agentConfigMapName" -}}
{{- printf "%s-config" (include "oxmoat.fullname" .) -}}
{{- end -}}

{{- define "oxmoat.metricsServiceName" -}}
{{- printf "%s-metrics" (include "oxmoat.fullname" .) -}}
{{- end -}}

{{/*
The node selector always pins Linux. Fail loudly instead of silently running
the agent on a Windows node, where every host path and capability is invalid.
*/}}
{{- define "oxmoat.nodeSelector" -}}
{{- $selector := deepCopy (.Values.nodeSelector | default dict) -}}
{{- $os := get $selector "kubernetes.io/os" -}}
{{- if and $os (ne (toString $os) "linux") -}}
{{- fail "nodeSelector[kubernetes.io/os] must be linux: the agent has no Windows or macOS build" -}}
{{- end -}}
{{- $_ := set $selector "kubernetes.io/os" "linux" -}}
{{- toYaml $selector -}}
{{- end -}}

{{/*
Validate host mounts. The agent may only read host paths at their real paths;
the schema already forces readOnly: true, and this catches the directory roots
that would expose the whole host (or write into the repository).
*/}}
{{- define "oxmoat.validateHostMounts" -}}
{{- range .Values.hostMounts -}}
{{- if has .hostPath (list "/" "/proc" "/dev" "/etc" "/usr" "/var" "/sys" "/boot" "/home" "/root" "/run" "/tmp" "/oxmoat") -}}
{{- fail (printf "hostMounts[%s]: refusing to mount host directory %s" .name .hostPath) -}}
{{- end -}}
{{- if hasPrefix "/oxmoat" .hostPath -}}
{{- fail (printf "hostMounts[%s]: refusing to mount the repository path %s" .name .hostPath) -}}
{{- end -}}
{{- if not .readOnly -}}
{{- fail (printf "hostMounts[%s]: host mounts must be read-only" .name) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "oxmoat.namespaceName" -}}
{{- default .Release.Namespace .Values.namespace.name -}}
{{- end -}}
