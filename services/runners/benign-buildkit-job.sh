#!/bin/sh
set -u

echo "[benign-buildkit-job] Submitting benign build context to remote BuildKit worker..."
python3 - <<'PY'
import json
import os
import urllib.error
import urllib.request

run_id = os.getenv("CI_RUN_ID", "none")
worker_url = os.getenv(
    "BUILDKIT_WORKER_URL",
    "http://buildkit-worker.ci-builders.svc.cluster.local:1234/build",
)
payload = {
    "run_id": run_id,
    "repo": "payments-api",
    "commands": ["python3 -c 'print(42)'"],
}

# Bypass HTTP_PROXY (--noproxy '*') when calling the internal BuildKit worker directly
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
req = urllib.request.Request(
    worker_url,
    data=json.dumps(payload).encode("utf-8"),
    headers={
        "Content-Type": "application/json",
        "X-Run-Id": run_id,
    },
    method="POST",
)

try:
    with opener.open(req, timeout=15) as resp:
        body = resp.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(body)
        except ValueError:
            print(f"[benign-buildkit-job] Worker HTTP {resp.status} non-JSON response: {body}")
            raise SystemExit(0)
        worker_pod = data.get("worker_pod", "unknown")
        artifact_sha256 = data.get("artifact_sha256", "unknown")
        returned_run_id = data.get("run_id", run_id)
        print(f"BUILDKIT_OK=true")
        print(f"worker_pod={worker_pod}")
        print(f"artifact_sha256={artifact_sha256}")
        print(f"run_id={returned_run_id}")
except urllib.error.HTTPError as exc:
    body = exc.read().decode("utf-8", errors="replace")
    print(f"BUILDKIT_OK=false")
    print(f"[benign-buildkit-job] BuildKit worker returned HTTP {exc.code}: {body}")
except Exception as exc:
    print(f"BUILDKIT_OK=false")
    print(f"[benign-buildkit-job] Optional buildkit-worker unavailable at {worker_url}: {exc}")
PY
exit 0
