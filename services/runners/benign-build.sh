#!/bin/sh
set -eu

RUN_ID="${CI_RUN_ID:-none}"

# Harmless per-run Falco positive control (proves live kernel -> Falco -> console path)
POSITIVE_CONTROL_FILE="/workspace/.ci-ids-positive-control-${RUN_ID}"
printf 'ok\n' > "${POSITIVE_CONTROL_FILE}"
cat "${POSITIVE_CONTROL_FILE}" >/dev/null

echo "[benign-build] Step 1: Checking out source from allowlisted internal git mirror..."
curl -sf \
  -H "X-Run-Id: ${RUN_ID}" \
  "http://ci-services.ci-system.svc.cluster.local:8000/git/checkout?repo=payments-api&ref=main"
echo ""

echo "[benign-build] Step 2: Running clean Python unit tests in /workspace..."
python3 - <<'PY'
import json
from pathlib import Path

workspace = Path("/workspace")
workspace.mkdir(parents=True, exist_ok=True)
report = {"suite": "payments-api", "tests": 12, "passed": 12, "failed": 0}
(workspace / "test-report.json").write_text(json.dumps(report), encoding="utf-8")
assert report["failed"] == 0
print("[benign-build] Unit tests passed:", json.dumps(report))
PY

echo "[benign-build] Step 3: Uploading build artifact to allowlisted internal registry..."
curl -sf -X POST \
  -H "Content-Type: application/json" \
  -H "X-Run-Id: ${RUN_ID}" \
  -d '{"artifact":"payments-api-v1.0.0.tar.gz","status":"green"}' \
  "http://ci-services.ci-system.svc.cluster.local:8000/artifacts/upload"
echo ""
echo "[benign-build] Completed cleanly with zero suspicious activity."
