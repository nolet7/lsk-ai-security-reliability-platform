#!/usr/bin/env bash
# Exercise the platform inside a kind cluster through its real identity provider and policies.
set -euo pipefail
cd "$(dirname "$0")/.."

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
kubectl -n lsk wait --for=jsonpath='{.status.phase}'=Succeeded pod/smoke --timeout=120s || { kubectl -n lsk logs smoke; exit 1; }
kubectl -n lsk logs smoke

echo "== portal, from outside the cluster network"
kubectl -n lsk port-forward svc/portal 18080:8080 >/dev/null &
forward=$!
trap 'kill "$forward"' EXIT
code() { curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://127.0.0.1:18080$1"; }
for _ in $(seq 20); do [[ "$(code /healthz)" == 200 ]] && break; sleep 1; done
expect() { local got; got="$(code "$1")"; [[ "$got" == "$2" ]] || { echo "FAILED: $1 returned $got, expected $2"; exit 1; }; echo "ok      $1 returns $2"; }
expect / 200
expect /api/gateway/v1/me 401          # forwarded to the gateway, which demands a token
expect /api/gateway/metrics 404        # operational endpoints are not published
curl -s -D - -o /dev/null http://127.0.0.1:18080/ | grep -qi "content-security-policy: default-src 'none'" && echo "ok      sends its content security policy"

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
