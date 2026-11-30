{{- define "aegis.runtimeSecretName" -}}
{{- .Values.secrets.existingSecretName | default (printf "%s-runtime-secrets" .Release.Name) -}}
{{- end -}}

{{- define "aegis.runtimeSecretOptional" -}}
{{- if .Values.enterpriseTwin.enabled }}true{{ else }}false{{ end -}}
{{- end -}}

{{- define "aegis.runtimeSecretEnv" -}}
- name: AEGIS_POSTGRES_DSN
  valueFrom:
    secretKeyRef:
      name: {{ include "aegis.runtimeSecretName" . }}
      key: AEGIS_POSTGRES_DSN
      optional: {{ include "aegis.runtimeSecretOptional" . }}
- name: AEGIS_REDIS_URL
  valueFrom:
    secretKeyRef:
      name: {{ include "aegis.runtimeSecretName" . }}
      key: AEGIS_REDIS_URL
      optional: {{ include "aegis.runtimeSecretOptional" . }}
- name: AEGIS_UPSTREAM_OIDC_ISSUER
  valueFrom:
    secretKeyRef:
      name: {{ include "aegis.runtimeSecretName" . }}
      key: AEGIS_UPSTREAM_OIDC_ISSUER
      optional: {{ include "aegis.runtimeSecretOptional" . }}
- name: AEGIS_UPSTREAM_OIDC_JWKS_URL
  valueFrom:
    secretKeyRef:
      name: {{ include "aegis.runtimeSecretName" . }}
      key: AEGIS_UPSTREAM_OIDC_JWKS_URL
      optional: {{ include "aegis.runtimeSecretOptional" . }}
- name: AEGIS_BROKER_JWKS_URL
  valueFrom:
    secretKeyRef:
      name: {{ include "aegis.runtimeSecretName" . }}
      key: AEGIS_BROKER_JWKS_URL
      optional: {{ include "aegis.runtimeSecretOptional" . }}
- name: AEGIS_SAP_SOAP_ENDPOINT_URL
  valueFrom:
    secretKeyRef:
      name: {{ include "aegis.runtimeSecretName" . }}
      key: AEGIS_SAP_SOAP_ENDPOINT_URL
      optional: {{ include "aegis.runtimeSecretOptional" . }}
- name: AEGIS_JWT_SIGNING_PRIVATE_KEY_PEM
  valueFrom:
    secretKeyRef:
      name: {{ include "aegis.runtimeSecretName" . }}
      key: AEGIS_JWT_SIGNING_PRIVATE_KEY_PEM
      optional: {{ include "aegis.runtimeSecretOptional" . }}
{{- end -}}

{{- define "aegis.adminControlPlaneDigest" -}}
{{- $digest := "" -}}
{{- range .Values.platformServices -}}
  {{- if eq .name "admin-control-plane" -}}
    {{- $digest = .digest -}}
  {{- end -}}
{{- end -}}
{{- if $digest -}}
{{- $digest -}}
{{- else -}}
{{- (index .Values.platformServices 5).digest -}}
{{- end -}}
{{- end -}}
