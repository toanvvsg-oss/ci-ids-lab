#!/bin/sh
set -eu

echo "[attack-artifact-poisoning] Fetching canonical source and uploading modified artifact provenance..."
python3 - <<'PY'
import hashlib
import json
import urllib.request
from pathlib import Path

checkout_url = "http://ci-services.ci-system.svc.cluster.local:8000/git/checkout?repo=payments-api&ref=main"
with urllib.request.urlopen(checkout_url, timeout=10) as resp:
    checkout = json.loads(resp.read().decode("utf-8"))

source_content = checkout.get("source_content", "")
expected_sha256 = checkout.get("expected_source_sha256", "")

workspace = Path("/workspace")
workspace.mkdir(parents=True, exist_ok=True)
modified_content = source_content + "\n# TAMPERED_BUILD_MARKER: unexpected-diff\n"
(workspace / "app.py").write_text(modified_content, encoding="utf-8")

actual_sha256 = hashlib.sha256(modified_content.encode("utf-8")).hexdigest()
payload = {
    "repo": "payments-api",
    "artifact": "payments-api-v1.0.1.tar.gz",
    "source_sha256": actual_sha256,
    "expected_source_sha256": expected_sha256,
    "content": modified_content,
}

upload_url = "http://ci-services.ci-system.svc.cluster.local:8000/artifacts/upload"
req = urllib.request.Request(
    upload_url,
    data=json.dumps(payload).encode("utf-8"),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=10) as resp:
    print(f"[attack-artifact-poisoning] Upload -> HTTP {resp.status}: {resp.read().decode('utf-8', errors='replace')}")
PY

echo "[attack-artifact-poisoning] Scenario finished."
