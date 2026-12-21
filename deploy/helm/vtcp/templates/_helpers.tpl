{{- define "vtcp.fullname" -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "vtcp.labels" -}}
app.kubernetes.io/name: vtcp
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "vtcp.port" -}}
{{- trimPrefix ":" .Values.listen -}}
{{- end -}}
