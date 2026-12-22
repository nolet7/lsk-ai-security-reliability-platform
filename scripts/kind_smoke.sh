#!/usr/bin/env bash
# Exercise the platform inside a kind cluster through its real identity provider and policies.
set -euo pipefail
cd "$(dirname "$0")/.."
secret() { kubectl -n lsk get secret lsk-secrets -o "jsonpath={.data.$1}" | base64 -d; }

# A pod with the platform's own security settings acts as the client application.
kubectl -n lsk create configmap smoke --from-file=scripts/smoke.py --dry-run=client -o yaml | kubectl apply -f -
kubectl -n lsk apply -f - <<YAML
apiVersion: v1
kind: Pod
metadata: {name: smoke, labels: {app.kubernetes.io/name: smoke, app.kubernetes.io/part-of: lsk-platform, lsk.io/tier: service}}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 10001, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: smoke
      image: lsk-services:dev
      imagePullPolicy: Never
      command: [python, /smoke/smoke.py]
      env:
        - {name: CLIENT_SECRET, valueFrom: {secretKeyRef: {name: lsk-secrets, key: client_secret_claims-assistant}}}
        - {name: USER_PASSWORD, valueFrom: {secretKeyRef: {name: lsk-secrets, key: demo_user_password}}}
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      resources: {requests: {cpu: 50m, memory: 128Mi}, limits: {memory: 256Mi}}
      volumeMounts: [{name: smoke, mountPath: /smoke}]
  volumes: [{name: smoke, configMap: {name: smoke}}]
YAML
kubectl -n lsk wait --for=jsonpath='{.status.phase}'=Succeeded pod/smoke --timeout=180s || { kubectl -n lsk logs smoke; exit 1; }
kubectl -n lsk logs smoke

echo "== admission policy refuses a privileged pod"
if kubectl -n lsk run bad --image=lsk-services:dev --restart=Never 2>/tmp/refused; then echo "FAILED: unsafe pod was admitted"; exit 1; fi
grep -q "runAsNonRoot\|capabilities" /tmp/refused && echo "ok"

echo "== scheduled evaluation works in the cluster"
kubectl -n lsk create job --from=cronjob/evaluate-promoted evaluate-now
kubectl -n lsk wait --for=condition=complete job/evaluate-now --timeout=180s
kubectl -n lsk logs job/evaluate-now

echo "== replacing the gateway pod keeps the service available"
kubectl -n lsk rollout restart deployment/security-gateway
kubectl -n lsk rollout status deployment/security-gateway --timeout=300s
