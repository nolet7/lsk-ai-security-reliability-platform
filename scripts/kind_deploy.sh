#!/usr/bin/env bash
# Install the chart on a throwaway kind cluster from locally built images.
set -euo pipefail
cd "$(dirname "$0")/.."
context="$(kubectl config current-context)"
[[ "$context" == kind-* ]] || { echo "refusing: current context '$context' is not a kind cluster" >&2; exit 1; }
for image in lsk-services lsk-policy-engine lsk-portal; do kind load docker-image "$image:dev" --name "${context#kind-}"; done
# These public images are pulled by the cluster itself, so allow pulling for them only.
for image in pgvector/pgvector:pg16 redis:7.4-alpine quay.io/keycloak/keycloak:26.8.3; do docker pull -q "$image"; kind load docker-image "$image" --name "${context#kind-}"; done
helm upgrade --install lsk deploy/helm/lsk-platform --namespace lsk --create-namespace \
  --values deploy/helm/lsk-platform/values-kind.yaml --wait --timeout 12m
kubectl -n lsk wait --for=condition=complete job -l app.kubernetes.io/part-of=lsk-platform --timeout=300s
kubectl -n lsk get pods
