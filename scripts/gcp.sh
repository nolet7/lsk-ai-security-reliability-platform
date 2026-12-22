#!/usr/bin/env bash
# Google Cloud lifecycle with explicit environment selection.
#   scripts/gcp.sh bootstrap|plan|apply|images|deploy|destroy <dev|staging|production>
# Nothing here runs without your own gcloud login. "apply", "deploy" and "destroy" ask you to type the environment name.
set -euo pipefail
cd "$(dirname "$0")/.."

action="${1:-}" env="${2:-}"
case "$env" in dev|staging|production) ;; *) echo "usage: $0 <bootstrap|plan|apply|images|deploy|destroy> <dev|staging|production>" >&2; exit 2;; esac
tf_dir=infra/terraform
vars="environments/$env.tfvars"
plan="$env.tfplan"
[[ -f "$tf_dir/$vars" ]] || { echo "copy $tf_dir/environments/$env.example.tfvars to $tf_dir/$vars and fill it in" >&2; exit 2; }
value() { sed -nE "s/^$1[[:space:]]*=[[:space:]]*\"([^\"]*)\".*/\1/p" "$tf_dir/$vars"; }
project="$(value project_id)" region="$(value region)"
[[ -n "$project" && "$project" != YOUR-PROJECT* ]] || { echo "set project_id in $vars" >&2; exit 2; }
[[ "$(value environment)" == "$env" ]] || { echo "$vars is for environment '$(value environment)', not '$env'" >&2; exit 2; }
bucket="$project-lsk-tfstate"

confirm() {
  echo "$1"
  echo "  project:     $project"
  echo "  environment: $env"
  [[ -t 0 ]] || { echo "refusing to continue without a terminal" >&2; exit 1; }
  read -r -p "Type the environment name to continue: " answer
  [[ "$answer" == "$env" ]] || { echo "cancelled" >&2; exit 1; }
  if [[ "$env" == production ]]; then
    [[ "$(git branch --show-current)" == main && -z "$(git status --porcelain)" ]] || { echo "production changes need a clean checkout of main" >&2; exit 1; }
  fi
}
init() { terraform -chdir="$tf_dir" init -input=false -reconfigure -backend-config="bucket=$bucket" -backend-config="prefix=$env"; }
output() { terraform -chdir="$tf_dir" output -json "$1"; }

case "$action" in
  bootstrap)
    confirm "This creates the Terraform state bucket (a few cents per month)."
    gcloud storage buckets describe "gs://$bucket" --project "$project" >/dev/null 2>&1 ||
      gcloud storage buckets create "gs://$bucket" --project "$project" --location "$region" \
        --uniform-bucket-level-access --public-access-prevention
    gcloud storage buckets update "gs://$bucket" --versioning
    ;;
  plan)
    init
    terraform -chdir="$tf_dir" plan -input=false -var-file="$vars" -out="$plan"
    echo "Nothing was changed. Review the plan and docs/operations/cloud-costs.md, then run: make gcp-apply ENV=$env"
    ;;
  apply)
    [[ -f "$tf_dir/$plan" ]] || { echo "run the plan first" >&2; exit 1; }
    confirm "This creates billable Google Cloud resources."
    init
    # Terraform refuses a plan that no longer matches the state, so a reused plan file is harmless.
    terraform -chdir="$tf_dir" apply -input=false "$plan"
    ;;
  images)
    [[ "$env" == dev ]] || { echo "staging and production images come from the signed release workflow only" >&2; exit 1; }
    init >/dev/null
    registry="$(output image_registry | tr -d '"')" tag="$(git rev-parse --short=12 HEAD)"
    gcloud auth configure-docker "${registry%%/*}" --quiet
    docker build -f deploy/docker/services.Dockerfile -t "$registry/lsk-services:$tag" .
    docker build -f services/policy-engine/Dockerfile -t "$registry/lsk-policy-engine:$tag" .
    docker build -f apps/security-portal/Dockerfile -t "$registry/lsk-portal:$tag" .
    for image in lsk-services lsk-policy-engine lsk-portal; do docker push "$registry/$image:$tag"; done
    ;;
  deploy)
    [[ "$env" == dev ]] || { echo "staging and production are deployed by Argo CD from Git (docs/operations/deployment.md)" >&2; exit 1; }
    confirm "This installs or upgrades the platform on the $env cluster."
    init >/dev/null
    registry="$(output image_registry | tr -d '"')" tag="$(git rev-parse --short=12 HEAD)"
    gcloud container clusters get-credentials "lsk-$env" --region "$region" --project "$project"
    helm upgrade --install lsk deploy/helm/lsk-platform --namespace lsk --create-namespace \
      --values "deploy/helm/lsk-platform/values-$env.yaml" --set "images.registry=$registry" \
      --set "images.services.tag=$tag,images.policyEngine.tag=$tag,images.portal.tag=$tag" \
      --wait --timeout 15m
    ;;
  destroy)
    [[ "$env" == dev ]] || { echo "deletion protection is on for $env; follow docs/operations/deployment.md#teardown" >&2; exit 1; }
    confirm "This DELETES the $env environment and its data. It cannot be undone."
    init
    terraform -chdir="$tf_dir" destroy -input=false -var-file="$vars"
    ;;
  *) echo "unknown action '$action'" >&2; exit 2 ;;
esac
