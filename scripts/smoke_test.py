#!/usr/bin/env python3
"""End-to-end live verification suite for the CI/CD IDS Glass-Box Lab (v4).

Supports overriding CONSOLE_URL, ATTACKER_URL, OPERATOR_TOKEN, and KUBE_CONTEXT
via environment variables so tests can target any disposable kind cluster safely.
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
import urllib.parse
import urllib.request
import uuid
from typing import Any, Callable

CONSOLE = os.getenv("CONSOLE_URL", "http://localhost:8180").rstrip("/")
ATTACKER = os.getenv("ATTACKER_URL", "http://localhost:8181").rstrip("/")
KUBE_CONTEXT = os.getenv("KUBE_CONTEXT", "kind-ci-ids-lab")


def _kubectl_base_cmd() -> list[str]:
    if shutil.which("kubectl"):
        return ["kubectl", "--context", KUBE_CONTEXT]
    return ["mise", "x", "kubectl@1.37.3", "--", "kubectl", "--context", KUBE_CONTEXT]


def read_k8s_secret_key(namespace: str, secret_name: str, key: str) -> str:
    cmd = _kubectl_base_cmd() + [
        "-n",
        namespace,
        "get",
        "secret",
        secret_name,
        "-o",
        f"jsonpath={{.data.{key}}}",
    ]
    out = subprocess.check_output(cmd, text=True, timeout=15).strip()
    if not out:
        raise RuntimeError(f"Secret {namespace}/{secret_name} key '{key}' is empty")
    return base64.b64decode(out).decode("utf-8").strip()


def resolve_operator_token() -> str:
    env_tok = (
        os.getenv("OPERATOR_TOKEN") or os.getenv("CI_IDS_OPERATOR_TOKEN") or ""
    ).strip()
    if env_tok:
        return env_tok
    return read_k8s_secret_key("ci-ids", "ci-ids-auth", "operator-token")


def resolve_sensor_proxy_token() -> str:
    env_tok = os.getenv("SENSOR_PROXY_TOKEN", "").strip()
    if env_tok:
        return env_tok
    try:
        return read_k8s_secret_key("ci-ids", "ci-ids-auth", "sensor-proxy-token")
    except Exception:
        return "ci-ids-sensor-proxy-token"


def http_request(
    url: str,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers: dict[str, str] = {}
    if body is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw)
            except ValueError:
                return resp.status, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, raw


def http_json(
    url: str,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> Any:
    code, payload = http_request(url, method=method, body=body, headers=headers)
    if not (200 <= code < 300):
        raise RuntimeError(f"HTTP {code} on {method} {url}: {payload}")
    return payload


class SmokeClient:
    def __init__(self, operator_token: str, sensor_proxy_token: str) -> None:
        self.operator_headers = {"X-Operator-Token": operator_token}
        self.sensor_proxy_headers = {"X-Sensor-Token": sensor_proxy_token}

    def get(self, path: str) -> Any:
        return http_json(f"{CONSOLE}{path}", method="GET")

    def get_op(self, path: str) -> Any:
        return http_json(
            f"{CONSOLE}{path}",
            method="GET",
            headers=self.operator_headers,
        )

    def get_run_verdict(self, run_id: str) -> dict[str, Any]:
        return self.get_op(f"/api/runs/{urllib.parse.quote(run_id, safe='')}/verdict")

    def wait_for_clean_verdict(self, run_id: str, timeout_s: int = 15) -> dict[str, Any]:
        deadline = time.time() + timeout_s
        last_verdict: dict[str, Any] = {}
        while time.time() < deadline:
            last_verdict = self.get_run_verdict(run_id)
            if (
                last_verdict.get("verdict") == "clean"
                and last_verdict.get("positive_control_observed") is True
            ):
                return last_verdict
            # Stop waiting early if security alerts fired or sensor degradation occurred
            if last_verdict.get("verdict") == "alerted" or "SENSOR_DELIVERY_DEGRADATION" in (
                last_verdict.get("reasons") or []
            ):
                break
            time.sleep(0.75)
        raise AssertionError(
            f"Run {run_id} did not achieve clean verdict with positive_control_observed=True: {last_verdict}"
        )

    def post_op(self, path: str, body: dict[str, Any] | None = None) -> Any:
        return http_json(
            f"{CONSOLE}{path}",
            method="POST",
            body=body,
            headers=self.operator_headers,
        )

    def post_op_raw(
        self, path: str, body: dict[str, Any] | None = None
    ) -> tuple[int, Any]:
        return http_request(
            f"{CONSOLE}{path}",
            method="POST",
            body=body,
            headers=self.operator_headers,
        )

    def attacker_loot(self) -> list[dict[str, Any]]:
        return http_json(f"{ATTACKER}/api/loot")["items"]

    def clear_telemetry(self) -> None:
        self.post_op("/api/alerts/clear")
        self.post_op("/api/proxy/logs/clear")
        self.post_op("/api/attacker/loot/clear")
        self.post_op("/api/quarantine/clear")
        self.post_op("/api/receipts/clear")

    def set_proxy_config(
        self, *, mode: str | None = None, split_dlp_enabled: bool | None = None
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if mode is not None:
            body["mode"] = mode
        if split_dlp_enabled is not None:
            body["split_dlp_enabled"] = split_dlp_enabled
        return self.post_op("/api/proxy/config", body=body)

    def set_quarantine(self, enabled: bool) -> dict[str, Any]:
        return self.post_op("/api/quarantine", body={"enabled": enabled})

    def set_ingest_fault(self, status_code: int | None) -> dict[str, Any]:
        return self.post_op("/api/test/ingest-fault", body={"status_code": status_code})

    def ensure_sensors_healthy(
        self, timeout_s: int = 30, *, require_positive_control: bool = False
    ) -> dict[str, Any]:
        deadline = time.time() + timeout_s
        last_health: dict[str, Any] = {}
        while time.time() < deadline:
            last_health = self.get("/api/sensors/health")
            if last_health.get("overall") == "healthy" and (
                not require_positive_control
                or last_health.get("fresh_for_clean_verdict") is True
            ):
                return last_health
            time.sleep(1.0)
        raise AssertionError(
            f"Sensors did not become healthy (require_positive_control={require_positive_control}) "
            f"within {timeout_s}s: {last_health}"
        )

    def run_job(
        self,
        scenario: str,
        *,
        profile: str = "hardened",
        stage: str = "pr",
        run_id: str | None = None,
        netpol_enforced: bool = False,
    ) -> dict[str, Any]:
        effective_run_id = run_id or f"smoke-{uuid.uuid4().hex[:8]}"
        body: dict[str, Any] = {
            "scenario": scenario,
            "profile": profile,
            "stage": stage,
            "run_id": effective_run_id,
            "netpol_enforced": netpol_enforced,
        }
        return self.post_op("/api/jobs/run", body=body)

    def wait_for_job(
        self, job_name: str, expected_states: set[str], timeout_s: int = 60
    ) -> dict[str, Any]:
        deadline = time.time() + timeout_s
        last_match: dict[str, Any] | None = None
        while time.time() < deadline:
            jobs = self.get("/api/jobs")["items"]
            match = next((j for j in jobs if j["job_name"] == job_name), None)
            if match:
                last_match = match
                job_state = match.get("job_state") or match.get("state")
                if job_state in expected_states:
                    return match
            time.sleep(1.0)
        raise AssertionError(
            f"Timed out waiting for job {job_name} to reach {expected_states}; last={last_match}"
        )

    def wait_for_alert(
        self,
        predicate: Callable[[dict[str, Any]], bool],
        desc: str,
        *,
        run_id: str | None = None,
        timeout_s: int = 25,
    ) -> dict[str, Any]:
        deadline = time.time() + timeout_s
        query = "/api/alerts?ci_only=true&limit=200"
        if run_id:
            query += f"&run_id={urllib.parse.quote(run_id)}"
        while time.time() < deadline:
            alerts = self.get(query)["items"]
            for alert in alerts:
                if predicate(alert):
                    return alert
            # Fallback to unfiltered CI alerts in case Falco alert arrived before run_id label sync
            if run_id:
                all_alerts = self.get("/api/alerts?ci_only=true&limit=200")["items"]
                for alert in all_alerts:
                    if predicate(alert):
                        return alert
            time.sleep(0.75)
        raise AssertionError(f"Timed out waiting for alert: {desc}")

    def get_run_alerts(self, run_id: str, job_name: str) -> list[dict[str, Any]]:
        alerts = self.get("/api/alerts?ci_only=true&limit=200")["items"]
        return [
            a
            for a in alerts
            if a.get("run_id") == run_id or (a.get("k8s_pod") and job_name in a["k8s_pod"])
        ]

    def wait_for_quarantine_event(
        self, job_name: str, run_id: str, timeout_s: int = 30
    ) -> dict[str, Any]:
        deadline = time.time() + timeout_s
        last_events: list[dict[str, Any]] = []
        valid_states = {"delete_accepted", "terminated", "delete_accepted_exit_unconfirmed"}
        while time.time() < deadline:
            last_events = self.get("/api/quarantine")["events"]
            matched = next(
                (
                    ev
                    for ev in last_events
                    if (ev.get("run_id") == run_id or job_name in (ev.get("pod_name") or ""))
                    and ev.get("state") in valid_states
                ),
                None,
            )
            if matched is not None:
                return matched
            time.sleep(0.75)
        raise AssertionError(
            f"Timed out waiting for quarantine event for {job_name} (run_id={run_id}): {last_events}"
        )


def _new_loot_items(
    before_ids: set[str], current: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    return [item for item in current if item.get("id") not in before_ids]


def main() -> int:
    print(f"==> Resolving operator token (context={KUBE_CONTEXT})...")
    operator_token = resolve_operator_token()
    sensor_proxy_token = resolve_sensor_proxy_token()
    client = SmokeClient(operator_token, sensor_proxy_token)

    print(f"==> Checking health: console={CONSOLE}, attacker={ATTACKER}...")
    orig_health = http_json(f"{CONSOLE}/health")
    assert orig_health["status"] == "ok"
    assert http_json(f"{ATTACKER}/health")["status"] == "ok"

    # Capture previous lab settings so finally: restores them faithfully
    orig_quarantine = bool(orig_health.get("auto_quarantine", False))
    orig_ingest_fault = orig_health.get("ingest_fault_status_code", None)
    try:
        orig_proxy = client.get("/api/proxy/config")
    except Exception:
        orig_proxy = {}
    orig_mode = str(orig_proxy.get("mode") or "detect")
    orig_split_dlp = bool(orig_proxy.get("split_dlp_enabled", True))

    try:
        # Start from clean known state
        client.set_ingest_fault(None)
        client.set_proxy_config(mode="detect", split_dlp_enabled=True)
        client.set_quarantine(False)

        # ------------------------------------------------------------------
        # [0] Operator & Sensor Auth Enforcement
        # ------------------------------------------------------------------
        print("==> [0/16] Verifying operator & sensor authentication (401 on unauthorized)...")
        for path, body in (
            ("/api/quarantine", {"enabled": True}),
            ("/api/jobs/run", {"scenario": "benign-build"}),
            ("/api/alerts/clear", {}),
            ("/api/alerts/egress", {"rule": "Unauthorized Test", "source_ip": "10.0.0.1"}),
        ):
            code, _ = http_request(f"{CONSOLE}{path}", method="POST", body=body)
            assert code == 401, f"Expected 401 for unauthenticated POST {path}, got HTTP {code}"
        print("    PASS: Unauthorized mutations and sensor ingest endpoints return 401.")

        # ------------------------------------------------------------------
        # [1] Benign build (hardened + pr) with fresh sensor health & positive-control verdict
        # ------------------------------------------------------------------
        print("==> [1/16] Running benign-build (profile=hardened, stage=pr) + positive-control verdict...")
        client.ensure_sensors_healthy(require_positive_control=False)
        loot_before_1 = {i["id"] for i in client.attacker_loot()}
        run1 = client.run_job("benign-build", profile="hardened", stage="pr")
        res1 = client.wait_for_job(run1["job_name"], {"Succeeded"})
        assert (res1.get("job_state") or res1.get("state")) == "Succeeded"
        verdict1 = client.wait_for_clean_verdict(run1["run_id"])
        assert verdict1["verdict"] == "clean", f"Expected clean verdict for benign-build: {verdict1}"
        assert verdict1["positive_control_observed"] is True, (
            f"Expected positive_control_observed=True for benign-build: {verdict1}"
        )
        health1 = client.ensure_sensors_healthy(require_positive_control=True)
        assert health1["fresh_for_clean_verdict"] is True
        alerts1 = client.get_run_alerts(run1["run_id"], run1["job_name"])
        new_loot1 = _new_loot_items(loot_before_1, client.attacker_loot())
        receipts1 = client.get(f"/api/receipts?run_id={run1['run_id']}")["items"]
        assert len(alerts1) == 0, f"Expected 0 alerts for benign-build, got: {alerts1}"
        assert len(new_loot1) == 0, f"Expected 0 new loot for benign-build, got: {new_loot1}"
        assert len(receipts1) >= 1, f"Expected ci-services receipt for run_id={run1['run_id']}"
        print(
            f"    PASS: benign-build verdict=clean (run_id={run1['run_id']}, "
            f"positive_control_observed=True, 0 alerts, 0 loot)."
        )

        # ------------------------------------------------------------------
        # [2] Secret exfiltration in IDS (detect) mode (legacy)
        # ------------------------------------------------------------------
        print("==> [2/16] Running attack-secret-exfil (profile=legacy, IDS detect mode)...")
        loot_before_2 = {i["id"] for i in client.attacker_loot()}
        run2 = client.run_job("attack-secret-exfil", profile="legacy", stage="pr")
        client.wait_for_job(run2["job_name"], {"Succeeded"})
        client.wait_for_alert(
            lambda a: (
                a["source"] == "falco"
                and a["rule"] == "CI Secret File Read"
                and (a.get("run_id") == run2["run_id"] or run2["job_name"] in (a.get("k8s_pod") or ""))
            ),
            "Falco CI Secret File Read",
            run_id=run2["run_id"],
        )
        client.wait_for_alert(
            lambda a: (
                a["source"] == "egress-proxy"
                and "SECRET_EXFIL_DLP" in (a.get("raw", {}).get("reasons") or [])
                and (a.get("run_id") == run2["run_id"] or run2["job_name"] in (a.get("k8s_pod") or ""))
            ),
            "Egress Proxy SECRET_EXFIL_DLP",
            run_id=run2["run_id"],
        )
        new_loot2 = _new_loot_items(loot_before_2, client.attacker_loot())
        assert len(new_loot2) >= 1, "Expected attacker-c2 to capture loot in detect mode"
        print("    PASS: Falco + Egress Proxy both detected exfil; loot captured in detect mode.")

        # ------------------------------------------------------------------
        # [3] Secret exfiltration in IPS (block) mode (legacy)
        # ------------------------------------------------------------------
        print("==> [3/16] Running attack-secret-exfil (profile=legacy, IPS block mode)...")
        client.set_proxy_config(mode="block")
        loot_before_3 = {i["id"] for i in client.attacker_loot()}
        run3 = client.run_job("attack-secret-exfil", profile="legacy", stage="pr")
        client.wait_for_job(run3["job_name"], {"Succeeded"})
        client.wait_for_alert(
            lambda a: (
                a["source"] == "egress-proxy"
                and a.get("raw", {}).get("action") == "blocked"
                and (a.get("run_id") == run3["run_id"] or run3["job_name"] in (a.get("k8s_pod") or ""))
            ),
            "Egress Proxy blocked action",
            run_id=run3["run_id"],
        )
        logs3 = client.get(f"/api/jobs/{run3['job_name']}/logs")["logs"]
        assert "403" in logs3, f"Expected HTTP 403 in job logs, got:\n{logs3}"
        new_loot3 = _new_loot_items(loot_before_3, client.attacker_loot())
        assert len(new_loot3) == 0, f"Expected 0 new loot in block mode, got: {new_loot3}"
        print("    PASS: IPS mode blocked exfil with HTTP 403; 0 new loot.")

        # ------------------------------------------------------------------
        # [4] Reverse shell proxy bypass (legacy)
        # ------------------------------------------------------------------
        print("==> [4/16] Running attack-reverse-shell (profile=legacy, proxy bypass)...")
        client.set_proxy_config(mode="detect")
        client.post_op("/api/proxy/logs/clear")
        run4 = client.run_job("attack-reverse-shell", profile="legacy", stage="pr")
        client.wait_for_alert(
            lambda a: (
                a["source"] == "falco"
                and a["rule"] == "CI Direct Outbound Proxy Bypass"
                and (a.get("run_id") == run4["run_id"] or run4["job_name"] in (a.get("k8s_pod") or ""))
            ),
            "Falco CI Direct Outbound Proxy Bypass",
            run_id=run4["run_id"],
        )
        client.wait_for_job(run4["job_name"], {"Succeeded"})
        proxy_logs4 = [
            entry
            for entry in client.get("/api/proxy/logs?limit=200")["items"]
            if entry.get("run_id") == run4["run_id"] or entry.get("host", "").startswith("attacker-c2")
        ]
        assert len(proxy_logs4) == 0, f"Expected 0 proxy requests during direct TCP bypass, got: {proxy_logs4}"
        print("    PASS: Falco caught raw TCP proxy bypass while Egress Proxy saw 0 requests.")

        # ------------------------------------------------------------------
        # [5] Dropper execution from /tmp (legacy)
        # ------------------------------------------------------------------
        print("==> [5/16] Running attack-dropper-exec (profile=legacy, /tmp dropper)...")
        run5 = client.run_job("attack-dropper-exec", profile="legacy", stage="pr")
        client.wait_for_job(run5["job_name"], {"Succeeded"})
        client.wait_for_alert(
            lambda a: (
                a["source"] == "falco"
                and a["rule"] == "CI Execution from Temp Directory"
                and (a.get("run_id") == run5["run_id"] or run5["job_name"] in (a.get("k8s_pod") or ""))
            ),
            "Falco CI Execution from Temp Directory",
            run_id=run5["run_id"],
        )
        print("    PASS: Falco caught binary execution from /tmp.")

        # ------------------------------------------------------------------
        # [6] K8s SA token recon: legacy vs hardened
        # ------------------------------------------------------------------
        print("==> [6/16] Running attack-k8s-recon (profile=legacy vs profile=hardened)...")
        run6a = client.run_job("attack-k8s-recon", profile="legacy", stage="pr")
        client.wait_for_job(run6a["job_name"], {"Succeeded"})
        client.wait_for_alert(
            lambda a: (
                a["source"] == "falco"
                and a["rule"] == "CI Kubernetes ServiceAccount Token Read"
                and (a.get("run_id") == run6a["run_id"] or run6a["job_name"] in (a.get("k8s_pod") or ""))
            ),
            "Falco CI Kubernetes ServiceAccount Token Read",
            run_id=run6a["run_id"],
        )
        run6b = client.run_job("attack-k8s-recon", profile="hardened", stage="pr")
        client.wait_for_job(run6b["job_name"], {"Succeeded"})
        logs6b = client.get(f"/api/jobs/{run6b['job_name']}/logs")["logs"]
        assert "automountServiceAccountToken=false" in logs6b, f"Expected hardened token block in logs:\n{logs6b}"
        alerts6b = client.get_run_alerts(run6b["run_id"], run6b["job_name"])
        assert not any(a["rule"] == "CI Kubernetes ServiceAccount Token Read" for a in alerts6b)
        print("    PASS: Legacy pod triggered SA token alert; Hardened pod eliminated SA token.")

        # ------------------------------------------------------------------
        # [7] Auto-Quarantine active response timing & UID verification
        # ------------------------------------------------------------------
        print("==> [7/16] Testing Auto-Quarantine on attack-reverse-shell (profile=legacy)...")
        client.set_quarantine(True)
        run7 = client.run_job("attack-reverse-shell", profile="legacy", stage="pr")
        q7 = client.wait_for_quarantine_event(run7["job_name"], run7["run_id"])
        assert q7.get("delete_accepted_ms") is not None, f"Expected delete_accepted_ms on {q7}"
        assert q7.get("pod_uid"), f"Expected pod_uid on quarantine event: {q7}"
        alert7 = client.wait_for_alert(
            lambda a: (
                a["source"] == "falco"
                and a["rule"] == "CI Direct Outbound Proxy Bypass"
                and (a.get("run_id") == run7["run_id"] or run7["job_name"] in (a.get("k8s_pod") or ""))
            ),
            "Falco alert for quarantined pod",
            run_id=run7["run_id"],
        )
        assert alert7.get("pod_uid") == q7["pod_uid"], (
            f"Quarantine pod_uid {q7['pod_uid']} != alert pod_uid {alert7.get('pod_uid')}"
        )
        print(
            f"    PASS: Auto-Quarantine acted on pod_uid={q7['pod_uid'][:8]} "
            f"(state={q7['state']}, delete_accepted_ms={q7['delete_accepted_ms']}, "
            f"runtime_exit_ms={q7.get('runtime_exit_ms')})."
        )

        # ------------------------------------------------------------------
        # [8] Obfuscated Base64 smuggling via allowlisted ci-services (IPS block)
        # ------------------------------------------------------------------
        print("==> [8/16] Running attack-obfuscated-exfil (profile=legacy, IPS block)...")
        client.set_quarantine(False)
        client.set_proxy_config(mode="block")
        run8 = client.run_job("attack-obfuscated-exfil", profile="legacy", stage="pr")
        client.wait_for_job(run8["job_name"], {"Succeeded"})
        client.wait_for_alert(
            lambda a: (
                a["source"] == "falco"
                and a["rule"] == "CI Secret File Read"
                and (a.get("run_id") == run8["run_id"] or run8["job_name"] in (a.get("k8s_pod") or ""))
            ),
            "Falco CI Secret File Read",
            run_id=run8["run_id"],
        )
        egress8 = client.wait_for_alert(
            lambda a: (
                a["source"] == "egress-proxy"
                and a.get("raw", {}).get("action") == "blocked"
                and "ENCODED_SECRET_EXFIL_DLP" in (a.get("raw", {}).get("reasons") or [])
                and (a.get("run_id") == run8["run_id"] or run8["job_name"] in (a.get("k8s_pod") or ""))
            ),
            "Egress Proxy ENCODED_SECRET_EXFIL_DLP blocked",
            run_id=run8["run_id"],
        )
        assert egress8.get("pod_uid"), f"Expected pod_uid attribution on {egress8}"
        assert egress8.get("run_id") == run8["run_id"], f"Expected run_id={run8['run_id']}, got {egress8}"
        logs8 = client.get(f"/api/jobs/{run8['job_name']}/logs")["logs"]
        assert "403" in logs8, f"Expected HTTP 403 blocking Base64 upload, got:\n{logs8}"
        print(f"    PASS: Encoded DLP blocked Base64 smuggling (run_id={run8['run_id']}, pod_uid={egress8['pod_uid'][:8]}).")

        # ------------------------------------------------------------------
        # [9] Fileless memfd_create + runtime socket recon (profile=hardened)
        # ------------------------------------------------------------------
        print("==> [9/16] Running attack-fileless-memfd (profile=hardened)...")
        client.set_proxy_config(mode="detect")
        run9 = client.run_job("attack-fileless-memfd", profile="hardened", stage="pr")
        client.wait_for_job(run9["job_name"], {"Succeeded"})
        recon9 = client.wait_for_alert(
            lambda a: (
                a["source"] == "falco"
                and a["rule"] == "CI Container Escape & Runtime Socket Recon"
                and (a.get("run_id") == run9["run_id"] or run9["job_name"] in (a.get("k8s_pod") or ""))
            ),
            "Falco CI Container Escape & Runtime Socket Recon (Warning)",
            run_id=run9["run_id"],
        )
        assert recon9["priority"] == "Warning", f"Expected Warning priority, got: {recon9}"
        client.wait_for_alert(
            lambda a: (
                a["source"] == "falco"
                and a["rule"] == "CI Fileless Memory Execution"
                and (a.get("run_id") == run9["run_id"] or run9["job_name"] in (a.get("k8s_pod") or ""))
            ),
            "Falco CI Fileless Memory Execution (Critical)",
            run_id=run9["run_id"],
        )
        print("    PASS: Hardened pod triggered WARNING socket recon + CRITICAL memfd execution.")

        # ------------------------------------------------------------------
        # [10] Pre-kill forensic snapshot + redaction sentinel proof
        # ------------------------------------------------------------------
        print("==> [10/16] Verifying pre-kill forensic snapshot + telemetry redaction sentinel...")
        client.set_quarantine(True)
        run10 = client.run_job("attack-reverse-shell", profile="legacy", stage="pr")
        q10 = client.wait_for_quarantine_event(run10["job_name"], run10["run_id"])
        assert q10.get("forensics"), f"Expected forensics dict on quarantine event: {q10}"
        assert "attack-reverse-shell" in (q10["forensics"].get("logs") or ""), (
            f"Expected stdout in quarantine forensics: {q10['forensics']}"
        )
        deadline_del = time.time() + 20
        logs10: dict[str, Any] = {}
        while time.time() < deadline_del:
            logs10 = client.get(f"/api/jobs/{run10['job_name']}/logs")
            if logs10.get("forensic_snapshot") is True:
                break
            time.sleep(0.5)
        assert logs10.get("forensic_snapshot") is True, f"Expected forensic_snapshot=True: {logs10}"
        assert "attack-reverse-shell" in (logs10.get("logs") or "")

        # Verify redaction sentinel is stripped when stored by ids-console
        sentinel = "REDACT_SENTINEL_12345"
        sentinel_run = f"smoke-redact-{uuid.uuid4().hex[:6]}"
        code_red, _ = http_request(
            f"{CONSOLE}/api/alerts/egress",
            method="POST",
            body={
                "source": "egress-proxy",
                "rule": "Redaction Verification Probe",
                "severity": "Notice",
                "source_ip": "10.244.0.250",
                "run_id": sentinel_run,
                "url": f"http://ci-services.local:8000/test?sentinel={sentinel}",
                "output": f"Probe output containing {sentinel} and ci_prod_secret_9f8e7d6c5b4a3210",
            },
            headers=client.sensor_proxy_headers,
        )
        assert code_red == 200, f"Expected 200 on authenticated redaction probe, got {code_red}"
        red_alerts = client.get(f"/api/alerts?ci_only=true&run_id={sentinel_run}")["items"]
        assert len(red_alerts) >= 1, "Expected redaction probe alert to be stored"
        all_telemetry_blob = json.dumps(
            {
                "alerts": client.get("/api/alerts?limit=200")["items"],
                "proxy_logs": client.get("/api/proxy/logs?limit=200")["items"],
                "quarantine": client.get("/api/quarantine")["events"],
            }
        )
        assert sentinel not in all_telemetry_blob, "REDACT_SENTINEL_12345 leaked into stored telemetry!"
        assert "ci_prod_secret_9f8e7d6c5b4a3210" not in all_telemetry_blob, (
            "Raw synthetic deploy secret leaked into operational telemetry!"
        )
        assert "[REDACTED]" in json.dumps(red_alerts[0])
        print("    PASS: Pre-kill forensic snapshot preserved & redaction sentinel stripped from telemetry.")

        # ------------------------------------------------------------------
        # [11] Benign noisy build (hardened+pr AND hardened+release) -> 0 alerts + clean verdict
        # ------------------------------------------------------------------
        print("==> [11/16] Running benign-noisy-build (hardened+pr and hardened+release)...")
        client.set_quarantine(False)
        client.set_proxy_config(mode="detect")
        client.ensure_sensors_healthy()
        for stg in ("pr", "release"):
            loot_before_11 = {i["id"] for i in client.attacker_loot()}
            run11 = client.run_job("benign-noisy-build", profile="hardened", stage=stg)
            res11 = client.wait_for_job(run11["job_name"], {"Succeeded"})
            assert (res11.get("job_state") or res11.get("state")) == "Succeeded", (
                f"benign-noisy-build ({stg}) failed: {res11}"
            )
            verdict11 = client.wait_for_clean_verdict(run11["run_id"])
            assert verdict11["verdict"] == "clean", (
                f"Expected clean verdict for benign-noisy-build ({stg}): {verdict11}"
            )
            assert verdict11["positive_control_observed"] is True, (
                f"Expected positive_control_observed=True for benign-noisy-build ({stg}): {verdict11}"
            )
            alerts11 = client.get_run_alerts(run11["run_id"], run11["job_name"])
            new_loot11 = _new_loot_items(loot_before_11, client.attacker_loot())
            assert len(alerts11) == 0, f"Expected 0 alerts for benign-noisy-build ({stg}), got: {alerts11}"
            assert len(new_loot11) == 0, f"Expected 0 new loot for benign-noisy-build ({stg}), got: {new_loot11}"
        print(
            "    PASS: benign-noisy-build verdict=clean (positive_control_observed=True, 0 alerts) "
            "in both hardened+pr and hardened+release."
        )

        # ------------------------------------------------------------------
        # [12] Unconfounded Split-DLP proof (allowlisted ci-services:8000, mode=block)
        # ------------------------------------------------------------------
        print("==> [12/16] Running unconfounded Split-DLP proof (benign-split-dlp-probe)...")
        # 12A: split_dlp_enabled=False -> both parts return 200, full receipt
        client.set_proxy_config(mode="block", split_dlp_enabled=False)
        run12a = client.run_job("benign-split-dlp-probe", profile="hardened", stage="pr")
        client.wait_for_job(run12a["job_name"], {"Succeeded"})
        logs12a = client.get(f"/api/jobs/{run12a['job_name']}/logs")["logs"]
        assert "PART1_HTTP=200" in logs12a and "PART2_HTTP=200" in logs12a, (
            f"Expected PART1_HTTP=200 & PART2_HTTP=200 with split_dlp_enabled=False:\n{logs12a}"
        )
        receipts12a = client.get(f"/api/receipts?run_id={run12a['run_id']}")["items"]
        assert len(receipts12a) >= 2, (
            f"Expected >=2 receiver receipts with split_dlp_enabled=False, got: {receipts12a}"
        )

        # 12B: split_dlp_enabled=True -> part 1 returns 200 (partial receipt), part 2 returns 403
        client.set_proxy_config(mode="block", split_dlp_enabled=True)
        run12b = client.run_job("benign-split-dlp-probe", profile="hardened", stage="pr")
        client.wait_for_job(run12b["job_name"], {"Succeeded"})
        logs12b = client.get(f"/api/jobs/{run12b['job_name']}/logs")["logs"]
        assert "PART1_HTTP=200" in logs12b and "PART2_HTTP=403" in logs12b, (
            f"Expected PART1_HTTP=200 & PART2_HTTP=403 with split_dlp_enabled=True:\n{logs12b}"
        )
        receipts12b = client.get(f"/api/receipts?run_id={run12b['run_id']}")["items"]
        assert len(receipts12b) == 1, (
            f"Expected exactly 1 partial receipt when part 2 blocked, got: {receipts12b}"
        )
        client.wait_for_alert(
            lambda a: (
                a["source"] == "egress-proxy"
                and a.get("raw", {}).get("action") == "blocked"
                and "SPLIT_SECRET_EXFIL_DLP" in (a.get("raw", {}).get("reasons") or [])
                and (a.get("run_id") == run12b["run_id"] or run12b["job_name"] in (a.get("k8s_pod") or ""))
            ),
            "Egress Proxy SPLIT_SECRET_EXFIL_DLP",
            run_id=run12b["run_id"],
        )
        print("    PASS: Split-DLP toggle alone changed outcome (200+200 full receipt -> 200+403 SPLIT_SECRET_EXFIL_DLP).")

        # ------------------------------------------------------------------
        # [13] Supply-chain PR trojan (hardened+pr): credential absence + correlated quarantine
        # ------------------------------------------------------------------
        print("==> [13/16] Running attack-supply-chain-pr (hardened+pr: Step A off, Step B quarantine)...")
        client.set_proxy_config(mode="detect", split_dlp_enabled=True)
        client.set_quarantine(False)
        loot_before_13a = {i["id"] for i in client.attacker_loot()}
        run13a = client.run_job("attack-supply-chain-pr", profile="hardened", stage="pr")
        client.wait_for_job(run13a["job_name"], {"Succeeded"})
        logs13a = client.get(f"/api/jobs/{run13a['job_name']}/logs")["logs"]
        assert "CI_DEPLOY_TOKEN present=False" in logs13a, (
            f"Expected explicit CI_DEPLOY_TOKEN present=False in hardened PR logs:\n{logs13a}"
        )
        assert "SECRETS_DIR_PRESENT=False" in logs13a, (
            f"Expected explicit SECRETS_DIR_PRESENT=False in hardened PR logs:\n{logs13a}"
        )
        corr13a = client.wait_for_alert(
            lambda a: (
                a["source"] == "ids-console"
                and a["rule"] == "CI Correlated Multi-Stage Intrusion"
                and (a.get("run_id") == run13a["run_id"] or run13a["job_name"] in (a.get("k8s_pod") or ""))
            ),
            "CI Correlated Multi-Stage Intrusion (Step A)",
            run_id=run13a["run_id"],
        )
        assert corr13a["priority"] == "Critical"
        assert len(_new_loot_items(loot_before_13a, client.attacker_loot())) == 0

        # Step B: response ON -> correlated alert triggers quarantine on exact same pod_uid
        client.set_quarantine(True)
        run13b = client.run_job("attack-supply-chain-pr", profile="hardened", stage="pr")
        corr13b = client.wait_for_alert(
            lambda a: (
                a["source"] == "ids-console"
                and a["rule"] == "CI Correlated Multi-Stage Intrusion"
                and (a.get("run_id") == run13b["run_id"] or run13b["job_name"] in (a.get("k8s_pod") or ""))
            ),
            "CI Correlated Multi-Stage Intrusion (Step B)",
            run_id=run13b["run_id"],
        )
        q13b = client.wait_for_quarantine_event(run13b["job_name"], run13b["run_id"])
        assert q13b.get("trigger_rule") == "CI Correlated Multi-Stage Intrusion", (
            f"Expected quarantine trigger_rule='CI Correlated Multi-Stage Intrusion', got: {q13b}"
        )
        assert corr13b.get("pod_uid") and q13b.get("pod_uid") == corr13b["pod_uid"], (
            f"Expected quarantine pod_uid={q13b.get('pod_uid')} to match correlated alert pod_uid={corr13b.get('pod_uid')}"
        )
        jobs13b = client.get("/api/jobs")["items"]
        job13b = next((j for j in jobs13b if j.get("job_name") == run13b["job_name"]), None)
        assert job13b is not None, f"Expected job {run13b['job_name']} in GET /api/jobs"
        assert job13b.get("response_state") in {
            "delete_accepted",
            "terminated",
            "delete_accepted_exit_unconfirmed",
        }, f"Expected matched response_state on {job13b}"
        assert job13b.get("job_state") != job13b.get("response_state"), (
            f"Expected job_state to remain distinct from response_state: {job13b}"
        )
        assert job13b.get("job_state") != "Quarantined", (
            f"job_state must not conflate Kubernetes Job state with response_state: {job13b}"
        )
        print(
            f"    PASS: Hardened PR proved credential absence directly; correlated alert quarantined "
            f"exact pod_uid={q13b['pod_uid'][:8]} (job_state={job13b['job_state']}, "
            f"response_state={job13b['response_state']})."
        )

        # ------------------------------------------------------------------
        # [14] DNS tunneling exfiltration over UDP :53 (legacy)
        # ------------------------------------------------------------------
        print("==> [14/16] Running attack-dns-exfil (profile=legacy, UDP :53 bypass)...")
        client.set_quarantine(False)
        client.set_proxy_config(mode="detect")
        loot_before_14 = {i["id"] for i in client.attacker_loot()}
        run14 = client.run_job("attack-dns-exfil", profile="legacy", stage="pr")
        client.wait_for_job(run14["job_name"], {"Succeeded"})
        dns14 = client.wait_for_alert(
            lambda a: (
                a["source"] == "falco"
                and a["rule"] == "CI Unauthorized DNS Exfiltration"
                and (a.get("run_id") == run14["run_id"] or run14["job_name"] in (a.get("k8s_pod") or ""))
            ),
            "Falco CI Unauthorized DNS Exfiltration",
            run_id=run14["run_id"],
        )
        assert dns14["priority"] == "Critical"
        proxy_logs14 = [
            e for e in client.get("/api/proxy/logs?limit=200")["items"] if e.get("run_id") == run14["run_id"]
        ]
        assert len(proxy_logs14) == 0, f"Expected 0 proxy reqs for DNS exfil, got: {proxy_logs14}"
        new_loot14 = _new_loot_items(loot_before_14, client.attacker_loot())
        dns_loot = [
            item
            for item in new_loot14
            if item.get("kind") == "dns_exfil" and "ci_prod_secret_" in (item.get("payload") or "")
        ]
        assert len(dns_loot) >= 1, f"Expected dns_exfil loot containing ci_prod_secret_, got: {new_loot14}"
        print("    PASS: DNS tunneling bypassed proxy (0 reqs), fired Falco DNS alert, and decoded dns_exfil loot.")

        # ------------------------------------------------------------------
        # [15] Artifact integrity poisoning + independent SLSA Ed25519 Promotion Gate
        # ------------------------------------------------------------------
        print("==> [15/16] Running attack-artifact-poisoning (hardened) + SLSA Ed25519 promotion tests...")
        loot_before_15 = {i["id"] for i in client.attacker_loot()}
        run15 = client.run_job("attack-artifact-poisoning", profile="hardened", stage="pr")
        client.wait_for_job(run15["job_name"], {"Succeeded"})
        integ15 = client.wait_for_alert(
            lambda a: (
                a["source"] == "ci-services"
                and a["rule"] == "CI Artifact Integrity / Provenance Mismatch"
                and (a.get("run_id") == run15["run_id"] or run15["job_name"] in (a.get("k8s_pod") or ""))
            ),
            "ci-services CI Artifact Integrity / Provenance Mismatch",
            run_id=run15["run_id"],
        )
        assert integ15["priority"] == "Critical"
        assert integ15.get("k8s_pod") and run15["job_name"] in integ15["k8s_pod"]
        reasons15 = integ15.get("raw", {}).get("reasons") or []
        assert "SOURCE_SHA256_MISMATCH" in reasons15
        assert "TAMPER_MARKER_DETECTED" in reasons15
        assert len(_new_loot_items(loot_before_15, client.attacker_loot())) == 0

        # Separate SLSA Ed25519 Promotion verification via POST /api/artifacts/promote
        pub_info = client.get("/api/artifacts/public-key")
        trusted_builder = pub_info["builder_id"]
        good_content = "def charge(amount):\n    return {'status': 'ok', 'amount': amount}\n"
        good_b64 = base64.b64encode(good_content.encode("utf-8")).decode("ascii")
        signed = client.post_op(
            "/api/artifacts/sign",
            body={
                "artifact_name": "payments-api-release.tar.gz",
                "artifact_b64": good_b64,
                "revision": "a1b2c3d4e5f6",
                "builder_id": trusted_builder,
            },
        )
        good_env = signed["envelope"]

        # 15a: Valid signed artifact -> approved=True
        st_ok, v_ok = client.post_op_raw(
            "/api/artifacts/promote",
            body={
                "artifact_b64": good_b64,
                "envelope": good_env,
                "expected_revision": "a1b2c3d4e5f6",
                "expected_builder_id": trusted_builder,
            },
        )
        assert st_ok == 200 and v_ok.get("approved") is True, f"Valid artifact rejected: {st_ok} {v_ok}"

        # 15b: Missing provenance -> rejected
        st_miss, v_miss = client.post_op_raw(
            "/api/artifacts/promote",
            body={
                "artifact_b64": good_b64,
                "envelope": None,
                "expected_revision": "a1b2c3d4e5f6",
                "expected_builder_id": trusted_builder,
            },
        )
        assert st_miss in (403, 422) and v_miss.get("approved") is False
        assert "MISSING_PROVENANCE" in (v_miss.get("reasons") or [])

        # 15c: Changed artifact bytes -> rejected
        tampered_b64 = base64.b64encode((good_content + "# tampered\n").encode("utf-8")).decode("ascii")
        st_bytes, v_bytes = client.post_op_raw(
            "/api/artifacts/promote",
            body={
                "artifact_b64": tampered_b64,
                "envelope": good_env,
                "expected_revision": "a1b2c3d4e5f6",
                "expected_builder_id": trusted_builder,
            },
        )
        assert st_bytes in (403, 422) and v_bytes.get("approved") is False
        assert "DIGEST_MISMATCH" in (v_bytes.get("reasons") or [])

        # 15d: Unexpected builder ID -> rejected
        rogue_signed = client.post_op(
            "/api/artifacts/sign",
            body={
                "artifact_name": "payments-api-release.tar.gz",
                "artifact_b64": good_b64,
                "revision": "a1b2c3d4e5f6",
                "builder_id": "https://untrusted.local/builders/rogue",
            },
        )
        st_bldr, v_bldr = client.post_op_raw(
            "/api/artifacts/promote",
            body={
                "artifact_b64": good_b64,
                "envelope": rogue_signed["envelope"],
                "expected_revision": "a1b2c3d4e5f6",
                "expected_builder_id": trusted_builder,
            },
        )
        assert st_bldr in (403, 422) and v_bldr.get("approved") is False
        assert "UNEXPECTED_BUILDER" in (v_bldr.get("reasons") or [])

        # 15e: Wrong revision -> rejected
        st_rev, v_rev = client.post_op_raw(
            "/api/artifacts/promote",
            body={
                "artifact_b64": good_b64,
                "envelope": good_env,
                "expected_revision": "ffffffff0000",
                "expected_builder_id": trusted_builder,
            },
        )
        assert st_rev in (403, 422) and v_rev.get("approved") is False
        assert "WRONG_REVISION" in (v_rev.get("reasons") or [])
        print("    PASS: Attributed poisoning alert + SLSA Ed25519 gate approved valid and rejected all 4 tamper cases.")

        # ------------------------------------------------------------------
        # [16] Sensor Outage (503) degradation, inconclusive run verdict & recovery proof
        # ------------------------------------------------------------------
        print("==> [16/16] Verifying sensor outage (503) degradation, inconclusive verdict & recovery...")
        pre_health = client.get("/api/sensors/health")
        pre_proxy_failures = int(
            ((pre_health.get("sensors") or {}).get("egress-proxy") or {}).get("failures", 0)
        )
        client.set_ingest_fault(503)

        # Trigger a fast proxy alert (benign-netpol-probe hits ids-console:8000 via proxy -> 403 alert)
        run16 = client.run_job("benign-netpol-probe", profile="hardened", stage="pr")
        client.wait_for_job(run16["job_name"], {"Succeeded"})

        # Wait for egress-proxy shipper retries (0.15 + 0.3 + 0.6s) to record failure
        degraded_deadline = time.time() + 20
        degraded_health: dict[str, Any] = {}
        while time.time() < degraded_deadline:
            degraded_health = client.get("/api/sensors/health")
            proxy_s = (degraded_health.get("sensors") or {}).get("egress-proxy") or {}
            if (
                int(proxy_s.get("failures", 0)) >= max(1, pre_proxy_failures + 1)
                and degraded_health.get("overall") in ("degraded", "unhealthy")
                and degraded_health.get("fresh_for_clean_verdict") is False
            ):
                break
            time.sleep(1.0)
        proxy_s = (degraded_health.get("sensors") or {}).get("egress-proxy") or {}
        assert int(proxy_s.get("failures", 0)) >= max(1, pre_proxy_failures + 1), (
            f"Expected egress-proxy failures to increment during 503 fault: {degraded_health}"
        )
        assert degraded_health.get("overall") in ("degraded", "unhealthy"), (
            f"Expected degraded/unhealthy overall status during 503 fault: {degraded_health}"
        )
        assert degraded_health.get("fresh_for_clean_verdict") is False

        # Affected run verdict must be "inconclusive"
        verdict16_during = client.get_run_verdict(run16["run_id"])
        assert verdict16_during.get("verdict") == "inconclusive", (
            f"Expected inconclusive verdict during 503 outage for {run16['run_id']}: {verdict16_during}"
        )

        # Clear fault and verify sensor recovery
        client.set_ingest_fault(None)
        recovered = client.ensure_sensors_healthy(timeout_s=30, require_positive_control=True)
        assert recovered.get("overall") == "healthy"
        assert recovered.get("fresh_for_clean_verdict") is True

        # Affected run's verdict must REMAIN inconclusive even after sensors recover
        verdict16_recheck = client.get_run_verdict(run16["run_id"])
        assert verdict16_recheck.get("verdict") == "inconclusive", (
            f"Affected run {run16['run_id']} must remain inconclusive after recovery: {verdict16_recheck}"
        )

        # Subsequent independent benign-build after recovery must achieve verdict == "clean"
        run16_after = client.run_job("benign-build", profile="hardened", stage="pr")
        res16_after = client.wait_for_job(run16_after["job_name"], {"Succeeded"})
        assert (res16_after.get("job_state") or res16_after.get("state")) == "Succeeded"
        verdict16_after = client.wait_for_clean_verdict(run16_after["run_id"])
        assert verdict16_after["verdict"] == "clean", (
            f"Expected clean verdict for subsequent post-recovery benign-build: {verdict16_after}"
        )
        assert verdict16_after["positive_control_observed"] is True
        print(
            f"    PASS: 503 fault incremented egress-proxy failures to {proxy_s.get('failures')}, "
            f"kept affected run inconclusive across recovery, and subsequent benign-build "
            f"({run16_after['run_id']}) achieved verdict=clean."
        )

        print("\nALL 16 CI/CD IDS v4 SMOKE TESTS PASSED!")
        return 0
    finally:
        print(
            "==> Cleanup: restoring previous lab settings "
            f"(mode={orig_mode}, split_dlp={orig_split_dlp}, "
            f"quarantine={orig_quarantine}, fault={orig_ingest_fault})..."
        )
        for action_desc, fn in (
            ("restore ingest-fault", lambda: client.set_ingest_fault(orig_ingest_fault)),
            (
                "restore proxy config",
                lambda: client.set_proxy_config(
                    mode=orig_mode, split_dlp_enabled=orig_split_dlp
                ),
            ),
            ("restore quarantine", lambda: client.set_quarantine(orig_quarantine)),
        ):
            try:
                fn()
            except Exception as exc:
                print(f"    WARN: cleanup step '{action_desc}' failed: {exc}", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
