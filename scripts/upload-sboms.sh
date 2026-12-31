#!/usr/bin/env bash
# Generate an SBOM for every image running in the cluster and upload it to
# Dependency-Track. Project name = repository, project version = digest.
set -euo pipefail

: "${DT_API_KEY:?DT_API_KEY is not set}"
DT_URL="${DT_URL:-http://localhost:8080}"
KUBE_CONTEXT="${KUBE_CONTEXT:-kind-patchclock}"

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT

arch="$(kubectl --context "$KUBE_CONTEXT" get nodes \
  -o jsonpath='{.items[0].status.nodeInfo.architecture}')"

kubectl --context "$KUBE_CONTEXT" get pods --all-namespaces \
  --field-selector=status.phase=Running \
  -o jsonpath='{range .items[*].status.containerStatuses[*]}{.imageID}{"\n"}{end}{range .items[*].status.initContainerStatuses[*]}{.imageID}{"\n"}{end}' |
  sort -u >"$workdir/images.txt"

failed=0
while IFS= read -r image; do
  if [[ "$image" != *@sha256:* || "$image" == */import-* ]]; then
    echo "SKIP (no registry digest): $image"
    continue
  fi

  echo "Scanning $image"
  if ! trivy image --quiet --image-src remote --platform "linux/$arch" \
    --format cyclonedx --output "$workdir/sbom.json" "$image" </dev/null; then
    echo "FAILED to create SBOM: $image" >&2
    failed=1
    continue
  fi

  if ! curl --fail-with-body --silent --show-error \
    --request POST "$DT_URL/api/v1/bom" \
    --header "X-Api-Key: $DT_API_KEY" \
    --form-string "autoCreate=true" \
    --form-string "projectName=${image%@*}" \
    --form-string "projectVersion=${image#*@}" \
    --form "bom=@$workdir/sbom.json" </dev/null; then
    echo "FAILED to upload: $image" >&2
    failed=1
  fi
  echo
done <"$workdir/images.txt"

exit "$failed"
