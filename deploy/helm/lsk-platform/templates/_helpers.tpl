{{- define "lsk.labels" -}}
app.kubernetes.io/part-of: lsk-platform
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end }}

{{/* Usage: include "lsk.image" (list . .Values.images.services) */}}
{{- define "lsk.image" -}}
{{- $root := index . 0 -}}{{- $image := index . 1 -}}
{{- $name := $image.name -}}
{{- if $root.Values.images.registry -}}{{- $name = printf "%s/%s" $root.Values.images.registry $image.name -}}{{- end -}}
{{- if $image.digest -}}{{ $name }}@{{ $image.digest }}
{{- else if ne $root.Values.environment "dev" -}}{{ fail (printf "%s: staging and production need an image digest, not a tag" $image.name) }}
{{- else -}}{{ $name }}:{{ $image.tag }}{{- end -}}
{{- end }}

{{- define "lsk.podSecurity" -}}
runAsNonRoot: true
runAsUser: 10001
runAsGroup: 10001
fsGroup: 10001
seccompProfile: {type: RuntimeDefault}
{{- end }}

{{- define "lsk.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities: {drop: [ALL]}
{{- end }}

{{/* CPU has a request but no limit (throttling hurts latency); memory is limited to contain leaks. */}}
{{- define "lsk.resources" -}}
requests: {cpu: {{ .cpu }}, memory: {{ .memory }}, ephemeral-storage: 256Mi}
limits: {memory: {{ .memoryLimit }}, ephemeral-storage: 1Gi}
{{- end }}

{{- define "lsk.spread" -}}
- maxSkew: 1
  topologyKey: topology.kubernetes.io/zone
  whenUnsatisfiable: ScheduleAnyway
  labelSelector: {matchLabels: {app.kubernetes.io/name: {{ . }}}}
{{- end }}

{{/* Which secret files a workload may read (least privilege). */}}
{{- define "lsk.secretsFor" -}}
{{- $map := dict
  "security-gateway" "database_url redis_url client_secret_svc-gateway"
  "mcp-gateway" "database_url redis_url tool_credential_key client_secret_svc-mcp-gateway"
  "approval" "database_url redis_url client_secret_svc-approval"
  "audit" "audit_database_url redis_url audit_signing_key client_secret_svc-audit"
  "evaluation" "database_url redis_url evaluation_app_secret client_secret_svc-evaluation"
  "incident-manager" "database_url redis_url alert_webhook_token client_secret_svc-incidents"
  "incident-investigator" "database_url redis_url client_secret_incident-investigator"
  "synthetic-integrations" "database_url redis_url tool_credential_key synthetic_admin_token client_secret_svc-synthetic"
  "admin-jobs" "admin_database_url app_db_password audit_db_password database_url"
  "keycloak" "keycloak_db_password keycloak_admin_password" -}}
{{- index $map . -}}
{{- end }}

{{/* The managed Redis uses a private CA, delivered next to the URL that refers to it. */}}
{{- define "lsk.gcpSecretsFor" -}}
{{- $names := include "lsk.secretsFor" . -}}
{{- if contains "redis_url" $names }}{{ $names }} redis_ca{{ else }}{{ $names }}{{ end -}}
{{- end }}

{{- define "lsk.secretVolume" -}}
{{- $root := index . 0 -}}{{- $name := index . 1 -}}
- name: secrets
{{- if eq $root.Values.secrets.mode "gcp" }}
  csi:
    driver: secrets-store-gke.csi.k8s.io
    readOnly: true
    volumeAttributes: {secretProviderClass: lsk-{{ $name }}}
{{- else }}
  secret:
    secretName: {{ $root.Values.secrets.existingSecret }}
    defaultMode: 0440
    items:
    {{- range splitList " " (include "lsk.secretsFor" $name) }}
      - {key: {{ . }}, path: {{ . }}}
    {{- end }}
{{- end }}
{{- end }}

{{/* Pod spec for database administration jobs. Usage: include "lsk.jobPod" (list . "script") */}}
{{- define "lsk.jobPod" -}}
{{- $root := index . 0 }}{{- $script := index . 1 -}}
restartPolicy: OnFailure
serviceAccountName: admin-jobs
automountServiceAccountToken: false
securityContext: {{- include "lsk.podSecurity" $root | nindent 2 }}
containers:
  - name: job
    image: {{ include "lsk.image" (list $root $root.Values.images.services) }}
    imagePullPolicy: {{ $root.Values.images.pullPolicy }}
    command: [/bin/sh, -ec]
    args:
      - |
        s=/var/run/secrets/lsk
        export LSK_ADMIN_DATABASE_URL="$(cat $s/admin_database_url)" LSK_DATABASE_URL="$(cat $s/database_url)"
        export LSK_APP_DB_PASSWORD="$(cat $s/app_db_password)" LSK_AUDIT_DB_PASSWORD="$(cat $s/audit_db_password)"
        {{- $script | nindent 8 }}
    envFrom: [{configMapRef: {name: lsk-config}}]
    securityContext: {{- include "lsk.containerSecurity" $root | nindent 6 }}
    resources: {requests: {cpu: 100m, memory: 256Mi}, limits: {memory: 512Mi}}
    volumeMounts:
      - {name: tmp, mountPath: /tmp}
      - {name: secrets, mountPath: /var/run/secrets/lsk, readOnly: true}
volumes:
  - {name: tmp, emptyDir: {sizeLimit: 64Mi}}
  {{- include "lsk.secretVolume" (list $root "admin-jobs") | nindent 2 }}
{{- end }}
