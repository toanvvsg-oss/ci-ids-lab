#!/usr/bin/env python3
"""Phase 4 / Lab 13 optional remote BuildKit worker (Python simulation) test.

Note: `buildkit-worker` in `ci-builders` is a Python simulation of a remote
BuildKit worker (`worker_kind="python-simulation"`).
- What transfers to real remote BuildKit: separate namespace/pod trust boundary,
  shared worker `pod_uid` across concurrent runs, and the need for `run_id` /
  build provenance propagation to disambiguate host/Falco telemetry.
- What remains untested here: real BuildKit LLB solver/DAG execution,
  containerd/overlay snapshotter internals, and BuildKit gRPC/mTLS daemon behavior.

Verifies:
1. `buildkit-worker` (Python simulation) in namespace `ci-builders` is running.
2. Two concurrent `benign-buildkit-job` runs with distinct `run_id`s succeed
   (both runner jobs exit 0 AND both worker receipts report `worker_exit_code == 0`)
   and produce matching independent receipts in `buildkit-worker` and `ci-services`.
3. True concurrent overlap on the worker's own monotonic clock:
   `max(start_A, start_B) < min(end_A, end_B)`.
4. Receipts are collected via a temporary loopback `kubectl port-forward`
   (zero `kubectl exec` observer processes inside `buildkit-worker`).
5. Fresh Falco `CI BuildKit Worker Execution` alerts from THIS experiment
   (`received_at >= exp_start`, matching worker `pod_uid` and per-run
   `/workspace/run-<run_id>` step marker, excluding observer activity).
"""

from __future__ import annotations

import base64
import concurrent.futures
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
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
    timeout: float = 20.0,
) -> Any:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers: dict[str, str] = {}
    if body is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise RuntimeError(
            f"HTTP {exc.code} on {method} {url}: {exc.read().decode('utf-8', errors='replace')}"
        ) from exc


def parse_iso_timestamp(ts: str | float | int | None) -> float | None:
    if ts is None:
        return None
    if isinstance(ts, (int, float)) and not isinstance(ts, bool):
        return float(ts)
    text = str(ts).strip()
    if not text:
        return None
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _safe_slug(val: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(val or "none"))
    return cleaned[:64] or "none"


def _is_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _alert_command_text(alert: dict[str, Any]) -> str:
    output_fields = alert.get("output_fields")
    if not isinstance(output_fields, dict):
        output_fields = {}
    raw = alert.get("raw")
    if not isinstance(raw, dict):
        raw = {}
    raw_fields = raw.get("output_fields")
    if not isinstance(raw_fields, dict):
        raw_fields = {}
    parts = [
        str(output_fields.get("proc.cmdline") or ""),
        str(output_fields.get("proc.args") or ""),
        str(output_fields.get("proc.cwd") or ""),
        str(raw_fields.get("proc.cmdline") or ""),
        str(raw_fields.get("proc.args") or ""),
        str(raw_fields.get("proc.cwd") or ""),
        str(alert.get("output") or ""),
    ]
    return " ".join(p for p in parts if p)


def _is_observer_command(cmd_text: str) -> bool:
    lower = cmd_text.lower()
    if "/workspace/run-" in cmd_text:
        return False
    observer_markers = (
        "urllib.request",
        "127.0.0.1:1234/receipts",
        "localhost:1234/receipts",
        "/receipts",
        "port-forward",
    )
    return any(marker in lower for marker in observer_markers)


def evaluate_buildkit_experiment(
    *,
    exp_start_iso: str,
    run_a: str,
    run_b: str,
    worker_pod_name: str,
    worker_pod_uid: str,
    job_a_result: dict[str, Any],
    job_b_result: dict[str, Any],
    ci_receipts_a: list[dict[str, Any]],
    ci_receipts_b: list[dict[str, Any]],
    worker_receipts: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    meta_a: dict[str, str] | None = None,
    meta_b: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Pure evaluation helper for Lab 13 remote BuildKit simulation proof.

    Used both by the live `scripts/test_buildkit.py` runner and by offline
    negative-control regression tests in `tests/test_offline.py`.
    """
    failures: list[str] = []

    exp_start_ts = parse_iso_timestamp(exp_start_iso)
    if exp_start_ts is None:
        failures.append("INVALID_EXPERIMENT_START_TS")

    # 1. Runner jobs must both succeed
    state_a = job_a_result.get("job_state") or job_a_result.get("state")
    state_b = job_b_result.get("job_state") or job_b_result.get("state")
    if state_a != "Succeeded":
        failures.append(f"JOB_A_NOT_SUCCEEDED:{state_a}")
    if state_b != "Succeeded":
        failures.append(f"JOB_B_NOT_SUCCEEDED:{state_b}")

    runner_a_uid = job_a_result.get("pod_uid")
    runner_b_uid = job_b_result.get("pod_uid")
    if runner_a_uid and runner_b_uid and runner_a_uid == runner_b_uid:
        failures.append("RUNNER_POD_UIDS_NOT_DISTINCT")

    # Optional runner log metadata checks
    if meta_a is not None:
        if meta_a.get("BUILDKIT_OK") != "true":
            failures.append("META_A_BUILDKIT_NOT_OK")
        if meta_a.get("worker_pod") and meta_a.get("worker_pod") != worker_pod_name:
            failures.append("META_A_WORKER_POD_MISMATCH")
        if meta_a.get("run_id") and meta_a.get("run_id") != run_a:
            failures.append("META_A_RUN_ID_MISMATCH")
        if "worker_exit_code" in meta_a and str(meta_a["worker_exit_code"]) != "0":
            failures.append(f"META_A_NONZERO_WORKER_EXIT:{meta_a['worker_exit_code']}")
    if meta_b is not None:
        if meta_b.get("BUILDKIT_OK") != "true":
            failures.append("META_B_BUILDKIT_NOT_OK")
        if meta_b.get("worker_pod") and meta_b.get("worker_pod") != worker_pod_name:
            failures.append("META_B_WORKER_POD_MISMATCH")
        if meta_b.get("run_id") and meta_b.get("run_id") != run_b:
            failures.append("META_B_RUN_ID_MISMATCH")
        if "worker_exit_code" in meta_b and str(meta_b["worker_exit_code"]) != "0":
            failures.append(f"META_B_NONZERO_WORKER_EXIT:{meta_b['worker_exit_code']}")

    # 2. Matching independent receipts in ci-services AND buildkit-worker
    w_a = next((r for r in worker_receipts if r.get("run_id") == run_a), None)
    w_b = next((r for r in worker_receipts if r.get("run_id") == run_b), None)
    if w_a is None:
        failures.append(f"MISSING_WORKER_RECEIPT:{run_a}")
    if w_b is None:
        failures.append(f"MISSING_WORKER_RECEIPT:{run_b}")

    ci_a = next((r for r in ci_receipts_a if r.get("run_id") in (None, run_a)), None)
    ci_b = next((r for r in ci_receipts_b if r.get("run_id") in (None, run_b)), None)
    if ci_a is None:
        failures.append(f"MISSING_CI_SERVICES_RECEIPT:{run_a}")
    if ci_b is None:
        failures.append(f"MISSING_CI_SERVICES_RECEIPT:{run_b}")

    overlap_ms: float | None = None
    overlap_confirmed = False

    if w_a is not None and w_b is not None:
        # Shared worker pod_uid verification
        if w_a.get("worker_pod_uid") != worker_pod_uid:
            failures.append("WORKER_RECEIPT_A_POD_UID_MISMATCH")
        if w_b.get("worker_pod_uid") != worker_pod_uid:
            failures.append("WORKER_RECEIPT_B_POD_UID_MISMATCH")

        # Worker exit code verification (both must be 0)
        rc_a = (
            w_a.get("worker_exit_code")
            if "worker_exit_code" in w_a
            else w_a.get("exit_code")
        )
        rc_b = (
            w_b.get("worker_exit_code")
            if "worker_exit_code" in w_b
            else w_b.get("exit_code")
        )
        if rc_a != 0:
            failures.append(f"NONZERO_WORKER_EXIT_CODE_A:{rc_a}")
        if rc_b != 0:
            failures.append(f"NONZERO_WORKER_EXIT_CODE_B:{rc_b}")

        # Distinct artifact digests and cross-receipt consistency
        sha_a = w_a.get("artifact_sha256")
        sha_b = w_b.get("artifact_sha256")
        if not sha_a or not sha_b:
            failures.append("MISSING_ARTIFACT_SHA256")
        elif sha_a == sha_b:
            failures.append("DUPLICATE_ARTIFACT_SHA256")

        if ci_a is not None:
            ci_sha_a = ci_a.get("artifact_sha256") or (ci_a.get("raw") or {}).get("artifact_sha256")
            if ci_sha_a and sha_a and ci_sha_a != sha_a:
                failures.append("RECEIPT_SHA256_MISMATCH_A")
        if ci_b is not None:
            ci_sha_b = ci_b.get("artifact_sha256") or (ci_b.get("raw") or {}).get("artifact_sha256")
            if ci_sha_b and sha_b and ci_sha_b != sha_b:
                failures.append("RECEIPT_SHA256_MISMATCH_B")

        # 3. True overlap on the worker's monotonic clock: max(start_A, start_B) < min(end_A, end_B)
        start_a = w_a.get("start_mono")
        end_a = w_a.get("end_mono")
        start_b = w_b.get("start_mono")
        end_b = w_b.get("end_mono")
        if not all(_is_number(v) for v in (start_a, end_a, start_b, end_b)):
            failures.append("MISSING_MONOTONIC_TIMESTAMPS")
        else:
            start_a_f = float(start_a)
            end_a_f = float(end_a)
            start_b_f = float(start_b)
            end_b_f = float(end_b)
            if end_a_f < start_a_f or end_b_f < start_b_f:
                failures.append("INVALID_MONOTONIC_INTERVAL")
            else:
                overlap_s = min(end_a_f, end_b_f) - max(start_a_f, start_b_f)
                overlap_ms = round(overlap_s * 1000.0, 1)
                if max(start_a_f, start_b_f) < min(end_a_f, end_b_f):
                    overlap_confirmed = True
                else:
                    failures.append(f"NO_MONOTONIC_OVERLAP:{overlap_ms}ms")

    # 4. Fresh Falco `CI BuildKit Worker Execution` alerts from THIS experiment
    run_markers = {
        run_a: (f"/workspace/run-{run_a}", f"/workspace/run-{_safe_slug(run_a)}"),
        run_b: (f"/workspace/run-{run_b}", f"/workspace/run-{_safe_slug(run_b)}"),
    }

    fresh_worker_alerts: list[dict[str, Any]] = []
    matched_alert_run_ids: set[str] = set()
    observer_alerts_ignored = 0
    stale_alerts_ignored = 0

    for alert in alerts:
        if alert.get("source") != "falco":
            continue
        if alert.get("rule") != "CI BuildKit Worker Execution":
            continue
        if alert.get("k8s_ns") != "ci-builders":
            continue
        if alert.get("k8s_pod") != worker_pod_name:
            continue
        if alert.get("pod_uid") != worker_pod_uid:
            continue

        cmd_text = _alert_command_text(alert)
        if _is_observer_command(cmd_text):
            observer_alerts_ignored += 1
            continue

        alert_ts = parse_iso_timestamp(alert.get("received_at") or alert.get("timestamp"))
        if exp_start_ts is not None and (alert_ts is None or alert_ts < exp_start_ts):
            stale_alerts_ignored += 1
            continue

        if "/workspace/run-" not in cmd_text:
            continue

        matched_for_alert = [
            rid
            for rid, markers in run_markers.items()
            if any(marker in cmd_text for marker in markers)
        ]
        if not matched_for_alert:
            stale_alerts_ignored += 1
            continue

        fresh_worker_alerts.append(alert)
        matched_alert_run_ids.update(matched_for_alert)

    if not fresh_worker_alerts:
        failures.append("MISSING_FRESH_FALCO_WORKER_EVENT")

    worker_kind = (
        (w_a or {}).get("worker_kind")
        or (w_b or {}).get("worker_kind")
        or "python-simulation"
    )

    return {
        "passed": len(failures) == 0,
        "failures": failures,
        "overlap_ms": overlap_ms,
        "overlap_confirmed": overlap_confirmed,
        "fresh_worker_alerts": fresh_worker_alerts,
        "matched_alert_run_ids": sorted(matched_alert_run_ids),
        "observer_alerts_ignored": observer_alerts_ignored,
        "stale_alerts_ignored": stale_alerts_ignored,
        "worker_receipt_a": w_a,
        "worker_receipt_b": w_b,
        "worker_pod_uid": worker_pod_uid,
        "worker_kind": worker_kind,
    }


def wait_for_jobs(job_names: list[str], timeout_s: int = 60) -> dict[str, dict[str, Any]]:
    deadline = time.time() + timeout_s
    done: dict[str, dict[str, Any]] = {}
    while time.time() < deadline:
        jobs = http_json(f"{CONSOLE}/api/jobs")["items"]
        by_name = {j["job_name"]: j for j in jobs}
        for jname in job_names:
            j = by_name.get(jname)
            state = (j.get("job_state") or j.get("state")) if j else None
            if j and state in ("Succeeded", "Failed"):
                done[jname] = j
        if len(done) == len(job_names):
            return done
        time.sleep(1.0)
    raise AssertionError(
        f"Timed out waiting for concurrent jobs {job_names}; done={list(done)}"
    )


def parse_buildkit_log(logs: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    keys = {
        "BUILDKIT_OK",
        "worker_pod",
        "worker_pod_uid",
        "worker_exit_code",
        "start_mono",
        "end_mono",
        "artifact_sha256",
        "run_id",
    }
    for line in logs.splitlines():
        line = line.strip()
        if "=" in line:
            k, v = line.split("=", 1)
            if k in keys:
                parsed[k] = v.strip()
    return parsed


def _find_free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def fetch_worker_receipts_via_port_forward(
    timeout_s: float = 15.0,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Collect /health and /receipts via temporary loopback port-forward (no kubectl exec)."""
    local_port = _find_free_local_port()
    cmd = _kubectl_base_cmd() + [
        "-n",
        "ci-builders",
        "port-forward",
        "--address",
        "127.0.0.1",
        "svc/buildkit-worker",
        f"{local_port}:1234",
    ]
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.time() + timeout_s
        health_payload: dict[str, Any] | None = None
        last_err: Exception | None = None
        while time.time() < deadline:
            if proc.poll() is not None:
                stderr = proc.stderr.read() if proc.stderr else ""
                raise RuntimeError(
                    f"kubectl port-forward exited early (rc={proc.returncode}): {stderr.strip()}"
                )
            try:
                health_payload = http_json(
                    f"http://127.0.0.1:{local_port}/health", timeout=2.0
                )
                break
            except Exception as exc:
                last_err = exc
                time.sleep(0.2)
        if health_payload is None:
            raise RuntimeError(
                f"Timed out waiting for buildkit-worker port-forward on 127.0.0.1:{local_port}: {last_err}"
            )
        receipts_payload = http_json(
            f"http://127.0.0.1:{local_port}/receipts", timeout=5.0
        )
        return health_payload, receipts_payload
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def main() -> int:
    print(
        "==> Lab 13 Remote BuildKit Test (Python simulation of remote BuildKit)\n"
        "    Transfers to real remote BuildKit: separate ci-builders namespace/pod boundary,\n"
        "    shared worker pod_uid across concurrent runs, and run_id/provenance attribution gap.\n"
        "    Untested in simulation: real BuildKit LLB solver, containerd/overlay snapshotter, gRPC/mTLS daemon."
    )
    print(
        f"==> [1/5] Checking optional buildkit-worker (Python simulation) in 'ci-builders' (context={KUBE_CONTEXT})..."
    )
    pods_res = kubectl(
        "-n",
        "ci-builders",
        "get",
        "pods",
        "-l",
        "app=buildkit-worker",
        "-o",
        "json",
        check=False,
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
    print(
        f"    OK: Found running Python-simulation worker pod={worker_pod_name} (pod_uid={worker_pod_uid})."
    )

    token = resolve_operator_token()
    op_headers = {"X-Operator-Token": token}
    assert http_json(f"{CONSOLE}/health")["status"] == "ok"

    # Record experiment start timestamp BEFORE launching the two concurrent runs
    exp_start_iso = datetime.now(timezone.utc).isoformat()
    run_a = f"buildkit-a-{uuid.uuid4().hex[:6]}"
    run_b = f"buildkit-b-{uuid.uuid4().hex[:6]}"
    print(
        f"==> [2/5] Launching two concurrent benign-buildkit-job runs ({run_a} and {run_b}) "
        f"at exp_start={exp_start_iso}..."
    )

    def _launch(rid: str) -> dict[str, Any]:
        return http_json(
            f"{CONSOLE}/api/jobs/run",
            method="POST",
            body={
                "scenario": "benign-buildkit-job",
                "profile": "hardened",
                "stage": "pr",
                "run_id": rid,
            },
            headers=op_headers,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        fut_a = pool.submit(_launch, run_a)
        fut_b = pool.submit(_launch, run_b)
        job_a = fut_a.result()
        job_b = fut_b.result()

    results = wait_for_jobs([job_a["job_name"], job_b["job_name"]])
    logs_a = http_json(f"{CONSOLE}/api/jobs/{job_a['job_name']}/logs")["logs"]
    logs_b = http_json(f"{CONSOLE}/api/jobs/{job_b['job_name']}/logs")["logs"]
    meta_a = parse_buildkit_log(logs_a)
    meta_b = parse_buildkit_log(logs_b)

    # Collect independent receipts via temporary loopback port-forward (zero kubectl exec!)
    print(
        "==> [3/5] Collecting independent receipts from ci-services and buildkit-worker "
        "via temporary loopback port-forward (zero observer processes in worker)..."
    )
    rcpts_a = http_json(f"{CONSOLE}/api/receipts?run_id={run_a}")["items"]
    rcpts_b = http_json(f"{CONSOLE}/api/receipts?run_id={run_b}")["items"]
    worker_health, worker_rcpts_payload = fetch_worker_receipts_via_port_forward()
    worker_rcpts = worker_rcpts_payload.get("items") or []
    print(
        f"    OK: Worker health worker_kind={worker_health.get('worker_kind', 'python-simulation')}, "
        f"ci-services receipts=({len(rcpts_a)}, {len(rcpts_b)}), worker receipts={len(worker_rcpts)}."
    )

    # Poll briefly for fresh Falco alerts from THIS experiment
    print(
        "==> [4/5] Evaluating monotonic overlap, exit codes, receipts, and fresh Falco evidence..."
    )
    evaluation: dict[str, Any] = {}
    deadline = time.time() + 20.0
    while time.time() < deadline:
        alerts = http_json(f"{CONSOLE}/api/alerts?ci_only=true&limit=200")["items"]
        evaluation = evaluate_buildkit_experiment(
            exp_start_iso=exp_start_iso,
            run_a=run_a,
            run_b=run_b,
            worker_pod_name=worker_pod_name,
            worker_pod_uid=worker_pod_uid,
            job_a_result=results[job_a["job_name"]],
            job_b_result=results[job_b["job_name"]],
            ci_receipts_a=rcpts_a,
            ci_receipts_b=rcpts_b,
            worker_receipts=worker_rcpts,
            alerts=alerts,
            meta_a=meta_a,
            meta_b=meta_b,
        )
        if evaluation["passed"]:
            break
        # If the only missing item is fresh Falco alert arrival, keep polling until deadline
        if evaluation["failures"] == ["MISSING_FRESH_FALCO_WORKER_EVENT"]:
            time.sleep(0.8)
            continue
        break

    if not evaluation.get("passed"):
        raise AssertionError(
            f"Remote BuildKit simulation verification FAILED: {evaluation.get('failures')} "
            f"(overlap_ms={evaluation.get('overlap_ms')}, "
            f"fresh_worker_alerts={len(evaluation.get('fresh_worker_alerts') or [])})"
        )

    w_a = evaluation["worker_receipt_a"]
    w_b = evaluation["worker_receipt_b"]
    print(
        f"    OK: Both runner jobs exited 0 and both worker receipts reported worker_exit_code=0.\n"
        f"    OK: Monotonic overlap confirmed on worker clock: overlap={evaluation['overlap_ms']} ms "
        f"(run_a=[{w_a['start_mono']:.3f}, {w_a['end_mono']:.3f}], "
        f"run_b=[{w_b['start_mono']:.3f}, {w_b['end_mono']:.3f}]).\n"
        f"    OK: Fresh Falco 'CI BuildKit Worker Execution' alerts observed={len(evaluation['fresh_worker_alerts'])} "
        f"(matched_run_ids={evaluation['matched_alert_run_ids']}, "
        f"stale_ignored={evaluation['stale_alerts_ignored']}, "
        f"observer_ignored={evaluation['observer_alerts_ignored']})."
    )

    # Explicit Lab 13 attribution finding
    print(
        "==> [5/5] Attribution boundary check (shared builder pod_uid vs run_id provenance):"
    )
    runner_a_uid = results[job_a["job_name"]].get("pod_uid")
    runner_b_uid = results[job_b["job_name"]].get("pod_uid")
    print(
        f"    Runner Job A: run_id={run_a} | runner_pod_uid={runner_a_uid} -> "
        f"worker_pod_uid={w_a['worker_pod_uid']} (sha256={w_a['artifact_sha256'][:12]})"
    )
    print(
        f"    Runner Job B: run_id={run_b} | runner_pod_uid={runner_b_uid} -> "
        f"worker_pod_uid={w_b['worker_pod_uid']} (sha256={w_b['artifact_sha256'][:12]})"
    )
    print(
        "    FINDING: Both concurrent runs overlapped inside the SAME shared Python-simulation "
        f"builder pod_uid ({worker_pod_uid}). Host/Falco telemetry scoped to ci-builders sees "
        "only the shared builder pod_uid and CANNOT disambiguate concurrent runs by pod_uid alone "
        "without explicit run_id propagation and build provenance."
    )
    print("\nREMOTE BUILDKIT WORKER (PYTHON SIMULATION) TEST PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
