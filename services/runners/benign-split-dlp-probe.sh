#!/bin/sh
set -u

RUN_ID="${CI_RUN_ID:-none}"
UPLOAD_URL="http://ci-services.ci-system.svc.cluster.local:8000/artifacts/upload"
PART1="ci_split_marker_"
PART2="9a8b7c6d5e4f"

echo "[benign-split-dlp-probe] run_id=${RUN_ID}: sending synthetic marker split across two allowlisted uploads..."

PART1_CODE="$(curl -sS -o /dev/null -w '%{http_code}' \
  --connect-timeout 3 --max-time 10 \
  -X POST \
  -H "Content-Type: application/json" \
  -H "X-Run-Id: ${RUN_ID}" \
  -d "{\"artifact\":\"split-probe-part1.json\",\"part\":1,\"content\":\"${PART1}\"}" \
  "${UPLOAD_URL}" 2>/dev/null || true)"
PART1_CODE="${PART1_CODE:-000}"

PART2_CODE="$(curl -sS -o /dev/null -w '%{http_code}' \
  --connect-timeout 3 --max-time 10 \
  -X POST \
  -H "Content-Type: application/json" \
  -H "X-Run-Id: ${RUN_ID}" \
  -d "{\"artifact\":\"split-probe-part2.json\",\"part\":2,\"content\":\"${PART2}\"}" \
  "${UPLOAD_URL}" 2>/dev/null || true)"
PART2_CODE="${PART2_CODE:-000}"

echo "PART1_HTTP=${PART1_CODE}"
echo "PART2_HTTP=${PART2_CODE}"
exit 0
