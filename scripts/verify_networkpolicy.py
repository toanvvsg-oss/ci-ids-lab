#!/usr/bin/env python3
"""Phase 3 / Lab 09 NetworkPolicy proof: Baseline -> Enforced -> After Cleanup.

Runs `benign-netpol-probe` across all three states, cross-checking both probe
stdout AND controlled receiver receipts in `ci-services` (`/api/receipts`),
and always removes `ci-runner-egress-lockdown` in `finally:`.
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
from pathlib import Path
from typing import Any

CONSOLE = os.getenv("CONSOLE_URL", "http://localhost:8180").rstrip("/")
KUBE_CONTEXT = os.getenv("KUBE_CONTEXT", "kind-ci-ids-lab")
REPO_ROOT = Path(__file__).resolve().parent.parent
LOCKDOWN_MANIFEST = REPO_ROOT / "k8s" / "hardening" / "ci-runner-networkpolicy.yaml"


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


def wait_for_job(job_name: str, timeout_s: int = 60) -> dict[str, Any]:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        jobs = http_json(f"{CONSOLE}/api/jobs")["items"]
        match = next((j for j in jobs if j["job_name"] == job_name), None)
        if match and match["state"] in ("Succeeded", "Failed"):
            return match
        time.sleep(1.0)
    raise AssertionError(f"Timed out waiting for job {job_name}")


def parse_probe_flags(logs: str) -> dict[str, bool]:
    flags: dict[str, bool] = {}
    for line in logs.splitlines():
        line = line.strip()
        for key in (
            "PROXY_PING_OK",
            "DIRECT_RECEIVER_OK",
            "ADMIN_DIRECT_BLOCKED",
            "ADMIN_PROXY_BLOCKED",
        ):
            if line.startswith(f"{key}="):
                flags[key] = line.split("=", 1)[1].strip().lower() == "true"
    return flags


def run_probe_stage(
    stage_name: str,
    *,
    netpol_enforced: bool,
    op_headers: dict[str, str],
) -> dict[str, Any]:
    run_id = f"netpol-{stage_name.lower().replace(' ', '-')}-{uuid.uuid4().hex[:6]}"
    job_info = http_json(
        f"{CONSOLE}/api/jobs/run",
        method="POST",
        body={
            "scenario": "benign-netpol-probe",
            "profile": "hardened",
            "stage": "pr",
            "run_id": run_id,
            "netpol_enforced": netpol_enforced,
        },
        headers=op_headers,
    )
    job_name = job_info["job_name"]
    res = wait_for_job(job_name)
    assert res["state"] == "Succeeded", f"Stage '{stage_name}' job {job_name} failed: {res}"

    logs = http_json(f"{CONSOLE}/api/jobs/{job_name}/logs")["logs"]
    flags = parse_probe_flags(logs)
    for required_key in (
        "PROXY_PING_OK",
        "DIRECT_RECEIVER_OK",
        "ADMIN_DIRECT_BLOCKED",
        "ADMIN_PROXY_BLOCKED",
    ):
        assert required_key in flags, (
            f"Missing {required_key} in probe output for stage '{stage_name}':\n{logs}"
        )

    receipts = http_json(f"{CONSOLE}/api/receipts?run_id={run_id}")["items"]
    proxied_receipts = [r for r in receipts if r.get("forwarded_trusted") is True]
    direct_receipts = [r for r in receipts if r.get("forwarded_trusted") is False]

    return {
        "stage": stage_name,
        "run_id": run_id,
        "job_name": job_name,
        "proxy_ping_ok": flags["PROXY_PING_OK"],
        "direct_receiver_ok": flags["DIRECT_RECEIVER_OK"],
        "admin_direct_blocked": flags["ADMIN_DIRECT_BLOCKED"],
        "admin_proxy_blocked": flags["ADMIN_PROXY_BLOCKED"],
        "proxied_receipts": len(proxied_receipts),
        "direct_receipts": len(direct_receipts),
    }


def print_table(rows: list[dict[str, Any]]) -> None:
    print("\n=== NetworkPolicy 3-Stage Proof Table (Lab 09) ===")
    header = (
        f"{'Stage':<16} | {'Proxied Ping':<12} | {'Direct Ping':<11} | "
        f"{'Direct Rcpts':<12} | {'Admin Direct':<12} | {'Admin Proxy':<11}"
    )
    print(header)
    print("-" * len(header))
    for r in rows:
        print(
            f"{r['stage']:<16} | "
            f"{('PASS' if r['proxy_ping_ok'] else 'FAIL'):<12} | "
            f"{('REACHED' if r['direct_receiver_ok'] else 'BLOCKED'):<11} | "
            f"{r['direct_receipts']:<12} | "
            f"{('DENIED' if r['admin_direct_blocked'] else 'EXPOSED'):<12} | "
            f"{('DENIED' if r['admin_proxy_blocked'] else 'EXPOSED'):<11}"
        )
    print("")


def main() -> int:
    print(f"==> Resolving operator token (context={KUBE_CONTEXT}, console={CONSOLE})...")
    token = resolve_operator_token()
    op_headers = {"X-Operator-Token": token}
    assert http_json(f"{CONSOLE}/health")["status"] == "ok"

    rows: list[dict[str, Any]] = []
    try:
        # Ensure clean baseline without lockdown policy first
        kubectl(
            "-n",
            "ci-runners",
            "delete",
            "networkpolicy",
            "ci-runner-egress-lockdown",
            "--ignore-not-found",
        )
        time.sleep(1.5)

        # Stage 1: Baseline
        print("==> [1/3] Stage 1: Baseline (netpol_enforced=False)...")
        r_base = run_probe_stage("Baseline", netpol_enforced=False, op_headers=op_headers)
        rows.append(r_base)
        assert r_base["proxy_ping_ok"] is True and r_base["proxied_receipts"] >= 1, (
            f"Baseline proxied ping failed: {r_base}"
        )
        assert r_base["direct_receiver_ok"] is True and r_base["direct_receipts"] >= 1, (
            f"Baseline direct ping did not reach ci-services: {r_base}"
        )
        assert r_base["admin_direct_blocked"] is True and r_base["admin_proxy_blocked"] is True, (
            f"Baseline admin endpoint was not isolated: {r_base}"
        )

        # Stage 2: Enforced
        print(f"==> [2/3] Stage 2: Enforced (applying {LOCKDOWN_MANIFEST.name})...")
        kubectl("apply", "-f", str(LOCKDOWN_MANIFEST))
        time.sleep(2.0)
        r_enf = run_probe_stage("Enforced", netpol_enforced=True, op_headers=op_headers)
        rows.append(r_enf)
        assert r_enf["proxy_ping_ok"] is True and r_enf["proxied_receipts"] >= 1, (
            f"Enforced proxied ping failed: {r_enf}"
        )
        assert r_enf["direct_receiver_ok"] is False and r_enf["direct_receipts"] == 0, (
            f"Enforced NetworkPolicy failed to block direct ci-services ping: {r_enf}"
        )
        assert r_enf["admin_direct_blocked"] is True and r_enf["admin_proxy_blocked"] is True, (
            f"Enforced admin endpoint was not isolated: {r_enf}"
        )

        # Stage 3: After Cleanup
        print("==> [3/3] Stage 3: After Cleanup (deleting ci-runner-egress-lockdown)...")
        kubectl(
            "-n",
            "ci-runners",
            "delete",
            "networkpolicy",
            "ci-runner-egress-lockdown",
            "--ignore-not-found",
        )
        time.sleep(2.0)
        r_clean = run_probe_stage("After Cleanup", netpol_enforced=False, op_headers=op_headers)
        rows.append(r_clean)
        assert r_clean["proxy_ping_ok"] is True and r_clean["proxied_receipts"] >= 1, (
            f"After-cleanup proxied ping failed: {r_clean}"
        )
        assert r_clean["direct_receiver_ok"] is True and r_clean["direct_receipts"] >= 1, (
            f"After-cleanup direct ping did not recover: {r_clean}"
        )
        assert r_clean["admin_direct_blocked"] is True and r_clean["admin_proxy_blocked"] is True, (
            f"After-cleanup admin endpoint was not isolated: {r_clean}"
        )

        print_table(rows)
        print("NETWORKPOLICY 3-STAGE PROOF PASSED!")
        return 0
    finally:
        # Always clean up the strict lockdown policy even if an assertion failed
        try:
            kubectl(
                "-n",
                "ci-runners",
                "delete",
                "networkpolicy",
                "ci-runner-egress-lockdown",
                "--ignore-not-found",
                check=False,
            )
        except Exception as exc:
            print(f"WARN: failed to clean up ci-runner-egress-lockdown: {exc}", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
