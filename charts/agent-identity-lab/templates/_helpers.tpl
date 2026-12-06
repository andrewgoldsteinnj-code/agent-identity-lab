{{/* The lab namespace is fixed: the issuer, the admission policy and the Falco rules name it. */}}
{{- define "lab.namespace" -}}agent-identity-lab{{- end -}}

{{- define "lab.image" -}}{{ .Values.image.repository }}:{{ .Values.image.tag }}{{- end -}}
