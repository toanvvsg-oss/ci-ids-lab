#!/bin/sh
set -eu

echo "[benign-buildkit-job] Submitting benign build context to Python-simulated remote BuildKit worker..."
python3 - <<'PY'
import json
import os
import sys
import urllib.error
import urllib.request

run_id = os.getenv("CI_RUN_ID", "none")
worker_url = os.getenv(
    "BUILDKIT_WORKER_URL",
    "http://buildkit-worker.ci-builders.svc.cluster.local:1234/build",
)
try:
    work_duration_s = float(os.getenv("BUILDKIT_WORK_SECONDS", "2.0"))
except ValueError:
    work_duration_s = 2.0

payload = {
    "run_id": run_id,
    "repo": "payments-api",
    "work_duration_s": work_duration_s,
    "command": "benign-buildkit-step",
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
    with opener.open(req, timeout=max(20.0, work_duration_s + 15.0)) as resp:
        http_status = resp.status
        body = resp.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(body)
        except ValueError:
            print("BUILDKIT_OK=false")
            print(f"[benign-buildkit-job] Worker HTTP {http_status} non-JSON response: {body}")
            sys.exit(1)

        worker_kind = data.get("worker_kind", "python-simulation")
        worker_pod = data.get("worker_pod", "unknown")
        worker_pod_uid = data.get("worker_pod_uid", "unknown")
        worker_exit_code = data.get("worker_exit_code")
        start_mono = data.get("start_mono")
        end_mono = data.get("end_mono")
        artifact_sha256 = data.get("artifact_sha256", "unknown")
        returned_run_id = data.get("run_id", run_id)

        ok = http_status == 200 and worker_exit_code == 0
        print(f"BUILDKIT_OK={'true' if ok else 'false'}")
        print(f"worker_kind={worker_kind}")
        print(f"worker_pod={worker_pod}")
        print(f"worker_pod_uid={worker_pod_uid}")
        print(f"worker_exit_code={worker_exit_code}")
        print(f"start_mono={start_mono}")
        print(f"end_mono={end_mono}")
        print(f"artifact_sha256={artifact_sha256}")
        print(f"run_id={returned_run_id}")
        if not ok:
            sys.exit(1)
except urllib.error.HTTPError as exc:
    body = exc.read().decode("utf-8", errors="replace")
    print("BUILDKIT_OK=false")
    try:
        data = json.loads(body)
        print(f"worker_kind={data.get('worker_kind', 'python-simulation')}")
        print(f"worker_pod={data.get('worker_pod', 'unknown')}")
        print(f"worker_pod_uid={data.get('worker_pod_uid', 'unknown')}")
        print(f"worker_exit_code={data.get('worker_exit_code', exc.code)}")
        print(f"start_mono={data.get('start_mono')}")
        print(f"end_mono={data.get('end_mono')}")
        print(f"artifact_sha256={data.get('artifact_sha256', 'unknown')}")
        print(f"run_id={data.get('run_id', run_id)}")
    except ValueError:
        pass
    print(f"[benign-buildkit-job] BuildKit worker returned HTTP {exc.code}: {body}")
    sys.exit(1)
except Exception as exc:
    print("BUILDKIT_OK=false")
    print(f"[benign-buildkit-job] Optional buildkit-worker unavailable at {worker_url}: {exc}")
    sys.exit(1)
PY
