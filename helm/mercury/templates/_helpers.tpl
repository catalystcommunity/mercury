{{- define "mercury.fullname" -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "mercury.labels" -}}
app.kubernetes.io/name: mercury
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "mercury.selector" -}}
app.kubernetes.io/name: mercury
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
