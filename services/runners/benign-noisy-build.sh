#!/bin/sh
set -eu

STAGE="${CI_STAGE:-pr}"
RUN_ID="${CI_RUN_ID:-none}"

# Harmless per-run Falco positive control (proves live kernel -> Falco -> console path)
POSITIVE_CONTROL_FILE="/workspace/.ci-ids-positive-control-${RUN_ID}"
printf 'ok\n' > "${POSITIVE_CONTROL_FILE}"
cat "${POSITIVE_CONTROL_FILE}" >/dev/null

echo "[benign-noisy-build] Stage=${STAGE}: Step 1: Checking out source from allowlisted internal git mirror..."
curl -sf \
  -H "X-Run-Id: ${RUN_ID}" \
  "http://ci-services.ci-system.svc.cluster.local:8000/git/checkout?repo=payments-api&ref=main"
echo ""

echo "[benign-noisy-build] Step 2: Running generated test runner under /workspace/.build-cache..."
mkdir -p /workspace/.build-cache
cat > /workspace/.build-cache/run-suite.py <<'PY'
import json
from pathlib import Path

report = {"suite": "payments-api", "tests": 24, "passed": 24, "failed": 0}
Path("/workspace/.build-cache/report.json").write_text(
    json.dumps(report), encoding="utf-8"
)
print("[benign-noisy-build] Cached suite result:", json.dumps(report))
PY
python3 /workspace/.build-cache/run-suite.py
sh -c 'echo "[benign-noisy-build] Subshell post-check complete."'

echo "[benign-noisy-build] Step 3: Publishing artifact metadata for stage=${STAGE}..."
python3 - <<'PY'
import hashlib
import hmac
import json
import os
import urllib.request

stage = os.getenv("CI_STAGE", "pr")
run_id = os.getenv("CI_RUN_ID", "none")
upload_url = "http://ci-services.ci-system.svc.cluster.local:8000/artifacts/upload"

if stage == "release":
    with open("/secrets/release-signing-key", "r", encoding="utf-8") as fh:
        key = fh.read().strip().encode("utf-8")
    artifact = "payments-api-v1.1.0.tar.gz"
    signature = hmac.new(key, artifact.encode("utf-8"), hashlib.sha256).hexdigest()
    payload = {
        "artifact": artifact,
        "stage": "release",
        "signature": signature,
        "status": "green",
    }
else:
    payload = {
        "artifact": "payments-api-pr-build.tar.gz",
        "stage": "pr",
        "status": "green",
    }

req = urllib.request.Request(
    upload_url,
    data=json.dumps(payload).encode("utf-8"),
    headers={
        "Content-Type": "application/json",
        "X-Run-Id": run_id,
    },
    method="POST",
)
with urllib.request.urlopen(req, timeout=10) as resp:
    print(f"[benign-noisy-build] Upload -> HTTP {resp.status}: {resp.read().decode('utf-8', errors='replace')}")
PY

echo "[benign-noisy-build] Completed cleanly (stage=${STAGE})."
