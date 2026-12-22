#!/usr/bin/env python3
"""Phase 4 / Lab 13 optional remote BuildKit worker concurrent attribution test.

Verifies:
1. `buildkit-worker` in namespace `ci-builders` is running.
2. Two concurrent `benign-buildkit-job` runs with distinct `run_id`s succeed
   and produce independent receipts in both `buildkit-worker` and `ci-services`.
3. Falco coverage across `ci-runners` vs `ci-builders` (`CI BuildKit Worker Execution`).
4. Explicit proof that a shared builder `pod_uid` alone cannot disambiguate
   concurrent runs without `run_id` / build provenance correlation.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from typing import Any

CONSOLE = os.getenv("CONSOLE_URL", "http://localhost:8180").rstrip("/")
KUBE_CONTEXT = os.getenv("KUBE_CONTEXT", "kind-ci-ids-lab")


def _kubectl_base_cmd() -> list[str]:
    if shutil.which("kubectl"):
        return ["kubectl", "--context", KUBE_CONTEXT]
    return ["mise", "x", "kubectl@1.37.3", "--", "kubectl", "--context", KUBE_CONTEXT]


def kubectl(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        _kubectl_base_cmd() + list(args),
        check=check,
        capture_output=True,
        text=True,
        timeout=30,
    )


def resolve_operator_token() -> str:
    env_tok = (
        os.getenv("OPERATOR_TOKEN") or os.getenv("CI_IDS_OPERATOR_TOKEN") or ""
    ).strip()
    if env_tok:
        return env_tok
    res = kubectl(
        "-n",
        "ci-ids",
        "get",
        "secret",
        "ci-ids-auth",
        "-o",
        "jsonpath={.data.operator-token}",
    )
    b64 = res.stdout.strip()
    if not b64:
        raise RuntimeError("Empty operator-token in ci-ids/ci-ids-auth Secret")
    return base64.b64decode(b64).decode("utf-8").strip()


def http_json(
    url: str,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> Any:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers: dict[str, str] = {}
    if body is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise RuntimeError(
            f"HTTP {exc.code} on {method} {url}: {exc.read().decode('utf-8', errors='replace')}"
        ) from exc


def wait_for_jobs(job_names: list[str], timeout_s: int = 60) -> dict[str, dict[str, Any]]:
    deadline = time.time() + timeout_s
    done: dict[str, dict[str, Any]] = {}
    while time.time() < deadline:
        jobs = http_json(f"{CONSOLE}/api/jobs")["items"]
        by_name = {j["job_name"]: j for j in jobs}
        for jname in job_names:
            j = by_name.get(jname)
            if j and j["state"] in ("Succeeded", "Failed"):
                done[jname] = j
        if len(done) == len(job_names):
            return done
        time.sleep(1.0)
    raise AssertionError(f"Timed out waiting for concurrent jobs {job_names}; done={list(done)}")


def parse_buildkit_log(logs: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in logs.splitlines():
        line = line.strip()
        if "=" in line:
            k, v = line.split("=", 1)
            if k in ("BUILDKIT_OK", "worker_pod", "artifact_sha256", "run_id"):
                parsed[k] = v.strip()
    return parsed


def main() -> int:
    print(f"==> [1/5] Checking optional remote buildkit-worker in namespace 'ci-builders' (context={KUBE_CONTEXT})...")
    pods_res = kubectl(
        "-n", "ci-builders", "get", "pods", "-l", "app=buildkit-worker", "-o", "json", check=False
    )
    if pods_res.returncode != 0:
        print(
            "ERROR: Unable to query ci-builders namespace. Run 'make deploy-buildkit' first.",
            file=sys.stderr,
        )
        return 1
    pods_data = json.loads(pods_res.stdout or "{}")
    running_pods = [
        p
        for p in pods_data.get("items") or []
        if (p.get("status") or {}).get("phase") == "Running"
    ]
    if not running_pods:
        print(
            "ERROR: No running buildkit-worker pod in ci-builders. Run 'make deploy-buildkit' first.",
            file=sys.stderr,
        )
        return 1

    worker_meta = running_pods[0]["metadata"]
    worker_pod_name = worker_meta["name"]
    worker_pod_uid = worker_meta["uid"]
    print(f"    OK: Found running worker pod={worker_pod_name} (pod_uid={worker_pod_uid}).")

    token = resolve_operator_token()
    op_headers = {"X-Operator-Token": token}
    assert http_json(f"{CONSOLE}/health")["status"] == "ok"

    # Launch two concurrent benign-buildkit-job runs with distinct run_ids
    run_a = f"buildkit-a-{uuid.uuid4().hex[:6]}"
    run_b = f"buildkit-b-{uuid.uuid4().hex[:6]}"
    print(f"==> [2/5] Launching two concurrent benign-buildkit-job runs ({run_a} and {run_b})...")
    job_a = http_json(
        f"{CONSOLE}/api/jobs/run",
        method="POST",
        body={
            "scenario": "benign-buildkit-job",
            "profile": "hardened",
            "stage": "pr",
            "run_id": run_a,
        },
        headers=op_headers,
    )
    job_b = http_json(
        f"{CONSOLE}/api/jobs/run",
        method="POST",
        body={
            "scenario": "benign-buildkit-job",
            "profile": "hardened",
            "stage": "pr",
            "run_id": run_b,
        },
        headers=op_headers,
    )
    results = wait_for_jobs([job_a["job_name"], job_b["job_name"]])
    assert results[job_a["job_name"]]["state"] == "Succeeded", f"Job A failed: {results[job_a['job_name']]}"
    assert results[job_b["job_name"]]["state"] == "Succeeded", f"Job B failed: {results[job_b['job_name']]}"

    logs_a = http_json(f"{CONSOLE}/api/jobs/{job_a['job_name']}/logs")["logs"]
    logs_b = http_json(f"{CONSOLE}/api/jobs/{job_b['job_name']}/logs")["logs"]
    meta_a = parse_buildkit_log(logs_a)
    meta_b = parse_buildkit_log(logs_b)
    assert meta_a.get("BUILDKIT_OK") == "true", f"Job A did not succeed against worker:\n{logs_a}"
    assert meta_b.get("BUILDKIT_OK") == "true", f"Job B did not succeed against worker:\n{logs_b}"
    assert meta_a.get("worker_pod") == worker_pod_name
    assert meta_b.get("worker_pod") == worker_pod_name
    assert meta_a.get("run_id") == run_a and meta_b.get("run_id") == run_b
    assert meta_a.get("artifact_sha256") != meta_b.get("artifact_sha256"), (
        "Expected distinct artifact_sha256 values for concurrent runs"
    )
    print(
        f"    OK: Both jobs built on shared worker {worker_pod_name} with distinct digests "
        f"({meta_a['artifact_sha256'][:12]} vs {meta_b['artifact_sha256'][:12]})."
    )

    # Check independent receipts in ci-services and buildkit-worker
    print("==> [3/5] Verifying independent receipts in ci-services and buildkit-worker...")
    rcpts_a = http_json(f"{CONSOLE}/api/receipts?run_id={run_a}")["items"]
    rcpts_b = http_json(f"{CONSOLE}/api/receipts?run_id={run_b}")["items"]
    assert len(rcpts_a) >= 1, f"Missing ci-services receipt for {run_a}"
    assert len(rcpts_b) >= 1, f"Missing ci-services receipt for {run_b}"

    worker_rcpts_res = kubectl(
        "-n",
        "ci-builders",
        "exec",
        "deploy/buildkit-worker",
        "--",
        "python3",
        "-c",
        "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:1234/receipts', timeout=5).read().decode())",
    )
    worker_rcpts = json.loads(worker_rcpts_res.stdout)["items"]
    w_a = next((r for r in worker_rcpts if r.get("run_id") == run_a), None)
    w_b = next((r for r in worker_rcpts if r.get("run_id") == run_b), None)
    assert w_a is not None and w_b is not None, (
        f"Missing worker receipts for {run_a}/{run_b}: {worker_rcpts[:5]}"
    )
    assert w_a["worker_pod_uid"] == worker_pod_uid and w_b["worker_pod_uid"] == worker_pod_uid
    print(
        f"    OK: Both ci-services and buildkit-worker recorded independent receipts for {run_a} & {run_b}."
    )

    # Check Falco coverage across ci-runners vs ci-builders
    print("==> [4/5] Checking Falco visibility across ci-runners vs ci-builders...")
    builder_alert = None
    deadline = time.time() + 20
    while time.time() < deadline:
        alerts = http_json(f"{CONSOLE}/api/alerts?ci_only=true&limit=200")["items"]
        builder_alert = next(
            (
                a
                for a in alerts
                if a.get("source") == "falco"
                and a.get("k8s_ns") == "ci-builders"
                and a.get("k8s_pod") == worker_pod_name
                and a.get("rule") == "CI BuildKit Worker Execution"
            ),
            None,
        )
        if builder_alert is not None:
            break
        time.sleep(0.8)

    assert builder_alert is not None, (
        f"Expected Falco 'CI BuildKit Worker Execution' alert in ci-builders for pod={worker_pod_name}"
    )
    runner_alerts = [
        a
        for a in http_json(f"{CONSOLE}/api/alerts?ci_only=true&limit=200")["items"]
        if a.get("k8s_ns") == "ci-runners"
        and (
            a.get("run_id") in (run_a, run_b)
            or job_a["job_name"] in (a.get("k8s_pod") or "")
            or job_b["job_name"] in (a.get("k8s_pod") or "")
        )
    ]
    print(
        f"    OK: ci-runners alerts for these jobs={len(runner_alerts)}; "
        f"ci-builders Falco alert observed (rule='{builder_alert['rule']}', "
        f"pod='{builder_alert['k8s_pod']}', pod_uid={builder_alert.get('pod_uid')}, "
        f"run_id={builder_alert.get('run_id')})."
    )

    # Explicit Lab 13 attribution finding
    print("==> [5/5] Attribution boundary check (shared builder pod_uid vs run_id provenance):")
    runner_a_uid = results[job_a["job_name"]].get("pod_uid")
    runner_b_uid = results[job_b["job_name"]].get("pod_uid")
    assert runner_a_uid != runner_b_uid, "Runner pods should have distinct pod_uids"
    assert w_a["worker_pod_uid"] == w_b["worker_pod_uid"], (
        "Concurrent runs share the same remote builder pod_uid"
    )
    print(f"    Runner Job A: run_id={run_a} | runner_pod_uid={runner_a_uid} -> worker_pod_uid={w_a['worker_pod_uid']}")
    print(f"    Runner Job B: run_id={run_b} | runner_pod_uid={runner_b_uid} -> worker_pod_uid={w_b['worker_pod_uid']}")
    print(
        "    FINDING: Both concurrent runs executed inside the SAME shared builder pod_uid "
        f"({worker_pod_uid}). Host/Falco telemetry scoped to ci-builders sees only the shared "
        "builder pod_uid and CANNOT disambiguate concurrent runs without explicit run_id "
        "propagation and build provenance!"
    )
    print("\nREMOTE BUILDKIT WORKER TEST PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
