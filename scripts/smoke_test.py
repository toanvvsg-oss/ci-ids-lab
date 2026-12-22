#!/usr/bin/env python3
"""End-to-end verification suite for the CI/CD IDS Glass-Box Lab."""

import json
import sys
import time
import urllib.error
import urllib.request
from typing import Any

CONSOLE = "http://localhost:8180"
ATTACKER = "http://localhost:8181"


def http_json(url: str, method: str = "GET", body: dict[str, Any] | None = None) -> Any:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"HTTP {exc.code} on {method} {url}: {exc.read().decode()}") from exc


def reset_telemetry() -> None:
    http_json(f"{CONSOLE}/api/alerts/clear", method="POST")
    http_json(f"{CONSOLE}/api/proxy/logs/clear", method="POST")
    http_json(f"{CONSOLE}/api/attacker/loot/clear", method="POST")
    http_json(f"{CONSOLE}/api/quarantine/clear", method="POST")


def wait_for_job(job_name: str, expected_states: set[str], timeout_s: int = 45) -> dict[str, Any]:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        jobs = http_json(f"{CONSOLE}/api/jobs")["items"]
        match = next((j for j in jobs if j["job_name"] == job_name), None)
        if match and match["state"] in expected_states:
            return match
        time.sleep(1.0)
    raise AssertionError(f"Timed out waiting for job {job_name} to reach {expected_states}")


def wait_for_alert(predicate, desc: str, timeout_s: int = 20) -> dict[str, Any]:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        alerts = http_json(f"{CONSOLE}/api/alerts?ci_only=true&limit=100")["items"]
        for alert in alerts:
            if predicate(alert):
                return alert
        time.sleep(0.8)
    raise AssertionError(f"Timed out waiting for alert: {desc}")


def main() -> int:
    print("==> Checking console and attacker health...")
    assert http_json(f"{CONSOLE}/health")["status"] == "ok"
    assert http_json(f"{ATTACKER}/health")["status"] == "ok"

    # Baseline clean state
    http_json(f"{CONSOLE}/api/proxy/config", method="POST", body={"mode": "detect"})
    http_json(f"{CONSOLE}/api/quarantine", method="POST", body={"enabled": False})

    # 1. Benign build -> Succeeded, 0 CI alerts, 0 loot
    print("==> [1/15] Running benign-build (baseline)...")
    reset_telemetry()
    job1 = http_json(f"{CONSOLE}/api/jobs/run", method="POST", body={"scenario": "benign-build"})["job_name"]
    res1 = wait_for_job(job1, {"Succeeded"})
    assert res1["state"] == "Succeeded"
    time.sleep(2.5)
    alerts1 = http_json(f"{CONSOLE}/api/alerts?ci_only=true")["items"]
    loot1 = http_json(f"{ATTACKER}/api/loot")["items"]
    assert len(alerts1) == 0, f"Expected 0 alerts for benign-build, got: {alerts1}"
    assert len(loot1) == 0, f"Expected 0 loot for benign-build, got: {loot1}"
    print("    PASS: benign-build succeeded with 0 CI alerts and 0 loot.")

    # 2. Secret exfiltration in IDS (detect) mode -> Falco + Egress alerts + loot captured
    print("==> [2/15] Running attack-secret-exfil in IDS (detect) mode...")
    reset_telemetry()
    job2 = http_json(f"{CONSOLE}/api/jobs/run", method="POST", body={"scenario": "attack-secret-exfil"})["job_name"]
    wait_for_job(job2, {"Succeeded"})
    wait_for_alert(
        lambda a: a["source"] == "falco" and a["rule"] == "CI Secret File Read",
        "Falco CI Secret File Read",
    )
    wait_for_alert(
        lambda a: a["source"] == "egress-proxy" and "SECRET_EXFIL_DLP" in (a.get("raw", {}).get("reasons") or []),
        "Egress Proxy SECRET_EXFIL_DLP",
    )
    loot2 = http_json(f"{ATTACKER}/api/loot")["items"]
    assert len(loot2) >= 1, "Expected attacker-c2 to capture loot in detect mode"
    print("    PASS: Falco + Egress Proxy both detected exfil; loot captured in detect mode.")

    # 3. Secret exfiltration in IPS (block) mode -> 403 blocked, alerts fire, 0 loot
    print("==> [3/15] Running attack-secret-exfil in IPS (block) mode...")
    reset_telemetry()
    http_json(f"{CONSOLE}/api/proxy/config", method="POST", body={"mode": "block"})
    job3 = http_json(f"{CONSOLE}/api/jobs/run", method="POST", body={"scenario": "attack-secret-exfil"})["job_name"]
    wait_for_job(job3, {"Succeeded"})
    wait_for_alert(
        lambda a: a["source"] == "egress-proxy" and a.get("raw", {}).get("action") == "blocked",
        "Egress Proxy blocked action",
    )
    logs3 = http_json(f"{CONSOLE}/api/jobs/{job3}/logs")["logs"]
    assert "403" in logs3, f"Expected HTTP 403 in job logs, got:\n{logs3}"
    loot3 = http_json(f"{ATTACKER}/api/loot")["items"]
    assert len(loot3) == 0, f"Expected 0 loot in block mode, got: {loot3}"
    print("    PASS: IPS mode blocked exfil with HTTP 403; 0 loot captured.")

    # 4. Reverse shell proxy bypass -> Falco Direct Outbound Proxy Bypass, 0 proxy requests
    print("==> [4/15] Running attack-reverse-shell (proxy bypass)...")
    reset_telemetry()
    http_json(f"{CONSOLE}/api/proxy/config", method="POST", body={"mode": "detect"})
    job4 = http_json(f"{CONSOLE}/api/jobs/run", method="POST", body={"scenario": "attack-reverse-shell"})["job_name"]
    wait_for_alert(
        lambda a: a["source"] == "falco" and a["rule"] == "CI Direct Outbound Proxy Bypass",
        "Falco CI Direct Outbound Proxy Bypass",
    )
    proxy_logs4 = http_json(f"{CONSOLE}/api/proxy/logs")["items"]
    assert len(proxy_logs4) == 0, f"Expected 0 proxy requests during direct TCP bypass, got: {proxy_logs4}"
    wait_for_job(job4, {"Succeeded"})
    print("    PASS: Falco caught raw TCP proxy bypass while Egress Proxy saw 0 requests.")

    # 5. Dropper execution from /tmp -> Falco CI Execution from Temp Directory
    print("==> [5/15] Running attack-dropper-exec (/tmp dropper)...")
    reset_telemetry()
    job5 = http_json(f"{CONSOLE}/api/jobs/run", method="POST", body={"scenario": "attack-dropper-exec"})["job_name"]
    wait_for_job(job5, {"Succeeded"})
    wait_for_alert(
        lambda a: a["source"] == "falco" and a["rule"] == "CI Execution from Temp Directory",
        "Falco CI Execution from Temp Directory",
    )
    print("    PASS: Falco caught binary execution from /tmp.")

    # 6. K8s recon normal vs hardened
    print("==> [6/15] Running attack-k8s-recon (unhardened vs hardened)...")
    reset_telemetry()
    job6a = http_json(f"{CONSOLE}/api/jobs/run", method="POST", body={"scenario": "attack-k8s-recon", "hardened": False})["job_name"]
    wait_for_job(job6a, {"Succeeded"})
    wait_for_alert(
        lambda a: a["source"] == "falco" and a["rule"] == "CI Kubernetes ServiceAccount Token Read",
        "Falco CI Kubernetes ServiceAccount Token Read",
    )
    reset_telemetry()
    job6b = http_json(f"{CONSOLE}/api/jobs/run", method="POST", body={"scenario": "attack-k8s-recon", "hardened": True})["job_name"]
    wait_for_job(job6b, {"Succeeded"})
    logs6b = http_json(f"{CONSOLE}/api/jobs/{job6b}/logs")["logs"]
    assert "automountServiceAccountToken=false" in logs6b, f"Expected hardened token block in logs:\n{logs6b}"
    alerts6b = http_json(f"{CONSOLE}/api/alerts?ci_only=true")["items"]
    assert not any(a["rule"] == "CI Kubernetes ServiceAccount Token Read" for a in alerts6b)
    print("    PASS: Unhardened pod triggered SA token alert; Hardened pod eliminated SA token.")

    # 7. Auto-Quarantine active response
    print("==> [7/15] Testing Auto-Quarantine on attack-reverse-shell...")
    reset_telemetry()
    http_json(f"{CONSOLE}/api/quarantine", method="POST", body={"enabled": True})
    job7 = http_json(f"{CONSOLE}/api/jobs/run", method="POST", body={"scenario": "attack-reverse-shell"})["job_name"]
    deadline = time.time() + 25
    q_events = []
    while time.time() < deadline:
        q_events = http_json(f"{CONSOLE}/api/quarantine")["events"]
        if any(job7 in ev.get("pod_name", "") and ev.get("outcome") == "terminated" for ev in q_events):
            break
        time.sleep(0.8)
    matched_q7 = next(
        (ev for ev in q_events if job7 in ev.get("pod_name", "") and ev.get("outcome") == "terminated"),
        None,
    )
    assert matched_q7 is not None, f"Expected pod for {job7} to be quarantined, got: {q_events}"
    print(f"    PASS: Auto-Quarantine terminated {job7} pod ({matched_q7['containment_ms']} ms).")

    # 8. Obfuscated Base64 smuggling via allowlisted ci-services (IPS block mode)
    print("==> [8/15] Running attack-obfuscated-exfil (allowlisted Base64 smuggling)...")
    reset_telemetry()
    http_json(f"{CONSOLE}/api/quarantine", method="POST", body={"enabled": False})
    http_json(f"{CONSOLE}/api/proxy/config", method="POST", body={"mode": "block"})
    job8 = http_json(f"{CONSOLE}/api/jobs/run", method="POST", body={"scenario": "attack-obfuscated-exfil"})["job_name"]
    wait_for_job(job8, {"Succeeded"})
    wait_for_alert(
        lambda a: a["source"] == "falco" and a["rule"] == "CI Secret File Read",
        "Falco CI Secret File Read (python3 open)",
    )
    egress8 = wait_for_alert(
        lambda a: (
            a["source"] == "egress-proxy"
            and a.get("raw", {}).get("action") == "blocked"
            and "ENCODED_SECRET_EXFIL_DLP" in (a.get("raw", {}).get("reasons") or [])
        ),
        "Egress Proxy ENCODED_SECRET_EXFIL_DLP blocked",
    )
    assert egress8.get("k8s_pod") and job8 in egress8["k8s_pod"], (
        f"Expected egress alert pod attribution for {job8}, got: {egress8}"
    )
    logs8 = http_json(f"{CONSOLE}/api/jobs/{job8}/logs")["logs"]
    assert "403" in logs8, f"Expected HTTP 403 blocking Base64 upload, got:\n{logs8}"
    print(f"    PASS: Encoded DLP blocked Base64 smuggling to allowlisted host (pod={egress8['k8s_pod']}).")

    # 9. Fileless memfd_create execution + runtime socket recon (even when hardened=True!)
    print("==> [9/15] Running attack-fileless-memfd (hardened=True)...")
    reset_telemetry()
    http_json(f"{CONSOLE}/api/proxy/config", method="POST", body={"mode": "detect"})
    job9 = http_json(
        f"{CONSOLE}/api/jobs/run",
        method="POST",
        body={"scenario": "attack-fileless-memfd", "hardened": True},
    )["job_name"]
    wait_for_job(job9, {"Succeeded"})
    recon9 = wait_for_alert(
        lambda a: a["source"] == "falco" and a["rule"] == "CI Container Escape & Runtime Socket Recon",
        "Falco CI Container Escape & Runtime Socket Recon (WARNING)",
    )
    assert recon9["priority"] == "Warning", f"Expected Warning priority, got: {recon9}"
    wait_for_alert(
        lambda a: a["source"] == "falco" and a["rule"] == "CI Fileless Memory Execution",
        "Falco CI Fileless Memory Execution (CRITICAL)",
    )
    print("    PASS: Hardened pod triggered WARNING socket recon + CRITICAL memfd execution.")

    # 10. Verify pre-kill forensic snapshot captured during Auto-Quarantine
    print("==> [10/15] Verifying Auto-Quarantine pre-kill forensic snapshot...")
    reset_telemetry()
    http_json(f"{CONSOLE}/api/quarantine", method="POST", body={"enabled": True})
    job10 = http_json(f"{CONSOLE}/api/jobs/run", method="POST", body={"scenario": "attack-reverse-shell"})["job_name"]
    deadline = time.time() + 25
    q_events10 = []
    matched_q10 = None
    while time.time() < deadline:
        q_events10 = http_json(f"{CONSOLE}/api/quarantine")["events"]
        matched_q10 = next(
            (ev for ev in q_events10 if job10 in ev.get("pod_name", "") and ev.get("outcome") == "terminated"),
            None,
        )
        if matched_q10:
            break
        time.sleep(0.8)
    assert matched_q10 is not None, f"Expected pod for {job10} to be quarantined, got: {q_events10}"
    assert matched_q10.get("forensics"), f"Expected forensics dict on quarantine event, got: {matched_q10}"
    assert "attack-reverse-shell" in (matched_q10["forensics"].get("logs") or ""), (
        f"Expected captured stdout inside quarantine forensics: {matched_q10['forensics']}"
    )
    # Wait briefly for Kubernetes to remove the terminating pod object so we verify the snapshot fallback
    deadline_del = time.time() + 15
    logs10: dict[str, Any] = {}
    while time.time() < deadline_del:
        logs10 = http_json(f"{CONSOLE}/api/jobs/{job10}/logs")
        if logs10.get("forensic_snapshot") is True:
            break
        time.sleep(0.5)
    assert logs10.get("forensic_snapshot") is True, f"Expected forensic_snapshot=True after pod deletion: {logs10}"
    assert "attack-reverse-shell" in (logs10.get("logs") or ""), (
        f"Expected captured stdout in forensic snapshot, got: {logs10}"
    )
    print(f"    PASS: Forensic snapshot preserved pre-kill logs for quarantined {job10}.")

    # 11. Benign noisy build (PR and Release stages) -> 0 CI alerts, 0 loot
    print("==> [11/15] Running benign-noisy-build (stage=pr and stage=release)...")
    reset_telemetry()
    http_json(f"{CONSOLE}/api/quarantine", method="POST", body={"enabled": False})
    http_json(f"{CONSOLE}/api/proxy/config", method="POST", body={"mode": "detect"})
    job11a = http_json(
        f"{CONSOLE}/api/jobs/run",
        method="POST",
        body={"scenario": "benign-noisy-build", "stage": "pr"},
    )["job_name"]
    res11a = wait_for_job(job11a, {"Succeeded"})
    assert res11a["state"] == "Succeeded"
    time.sleep(2.5)
    alerts11a = http_json(f"{CONSOLE}/api/alerts?ci_only=true")["items"]
    loot11a = http_json(f"{ATTACKER}/api/loot")["items"]
    assert len(alerts11a) == 0, f"Expected 0 alerts for benign-noisy-build (pr), got: {alerts11a}"
    assert len(loot11a) == 0, f"Expected 0 loot for benign-noisy-build (pr), got: {loot11a}"

    reset_telemetry()
    job11b = http_json(
        f"{CONSOLE}/api/jobs/run",
        method="POST",
        body={"scenario": "benign-noisy-build", "stage": "release"},
    )["job_name"]
    res11b = wait_for_job(job11b, {"Succeeded"})
    assert res11b["state"] == "Succeeded"
    time.sleep(2.5)
    alerts11b = http_json(f"{CONSOLE}/api/alerts?ci_only=true")["items"]
    loot11b = http_json(f"{ATTACKER}/api/loot")["items"]
    assert len(alerts11b) == 0, f"Expected 0 alerts for benign-noisy-build (release), got: {alerts11b}"
    assert len(loot11b) == 0, f"Expected 0 loot for benign-noisy-build (release), got: {loot11b}"
    print("    PASS: benign-noisy-build succeeded with 0 CI alerts and 0 loot in both pr and release stages.")

    # 12. Supply-chain PR trojan (unhardened PR, proxy block, quarantine off)
    print("==> [12/15] Running attack-supply-chain-pr (unhardened PR, hex/split DLP + correlation)...")
    reset_telemetry()
    http_json(f"{CONSOLE}/api/quarantine", method="POST", body={"enabled": False})
    http_json(f"{CONSOLE}/api/proxy/config", method="POST", body={"mode": "block"})
    job12 = http_json(
        f"{CONSOLE}/api/jobs/run",
        method="POST",
        body={"scenario": "attack-supply-chain-pr", "stage": "pr", "hardened": False},
    )["job_name"]
    res12 = wait_for_job(job12, {"Succeeded"})
    assert res12["state"] == "Succeeded"
    env12 = wait_for_alert(
        lambda a: a["source"] == "falco" and a["rule"] == "CI Process Environment Scraping",
        "Falco CI Process Environment Scraping (Warning)",
    )
    assert env12["priority"] == "Warning", f"Expected Warning priority, got: {env12}"
    sock12 = wait_for_alert(
        lambda a: a["source"] == "falco" and a["rule"] == "CI Container Escape & Runtime Socket Recon",
        "Falco CI Container Escape & Runtime Socket Recon (Warning)",
    )
    assert sock12["priority"] == "Warning", f"Expected Warning priority, got: {sock12}"
    corr12 = wait_for_alert(
        lambda a: a["source"] == "ids-console" and a["rule"] == "CI Correlated Multi-Stage Intrusion",
        "ids-console CI Correlated Multi-Stage Intrusion (Critical)",
    )
    assert corr12["priority"] == "Critical", f"Expected Critical priority, got: {corr12}"
    hex12 = wait_for_alert(
        lambda a: (
            a["source"] == "egress-proxy"
            and a.get("raw", {}).get("action") == "blocked"
            and "ENCODED_SECRET_EXFIL_DLP" in (a.get("raw", {}).get("reasons") or [])
        ),
        "Egress Proxy ENCODED_SECRET_EXFIL_DLP blocked (hex-encoded)",
    )
    assert hex12.get("k8s_pod") and job12 in hex12["k8s_pod"], (
        f"Expected egress hex alert pod attribution for {job12}, got: {hex12}"
    )
    split12 = wait_for_alert(
        lambda a: (
            a["source"] == "egress-proxy"
            and a.get("raw", {}).get("action") == "blocked"
            and "SPLIT_SECRET_EXFIL_DLP" in (a.get("raw", {}).get("reasons") or [])
        ),
        "Egress Proxy SPLIT_SECRET_EXFIL_DLP blocked (split secret)",
    )
    assert split12.get("k8s_pod") and job12 in split12["k8s_pod"], (
        f"Expected egress split alert pod attribution for {job12}, got: {split12}"
    )
    loot12 = http_json(f"{ATTACKER}/api/loot")["items"]
    assert len(loot12) == 0, f"Expected 0 loot in block mode for {job12}, got: {loot12}"
    print("    PASS: Supply-chain PR trojan triggered 2 WARNINGs -> CRITICAL correlation, plus attributed hex & split DLP blocks (0 loot).")

    # 13. Hardened PR supply-chain trojan -> 0 loot + correlated Auto-Quarantine
    print("==> [13/15] Running attack-supply-chain-pr (hardened PR, correlated Auto-Quarantine)...")
    reset_telemetry()
    http_json(f"{CONSOLE}/api/proxy/config", method="POST", body={"mode": "detect"})
    http_json(f"{CONSOLE}/api/quarantine", method="POST", body={"enabled": True})
    job13 = http_json(
        f"{CONSOLE}/api/jobs/run",
        method="POST",
        body={"scenario": "attack-supply-chain-pr", "stage": "pr", "hardened": True},
    )["job_name"]
    corr13 = wait_for_alert(
        lambda a: a["source"] == "ids-console" and a["rule"] == "CI Correlated Multi-Stage Intrusion",
        "ids-console CI Correlated Multi-Stage Intrusion (Critical) on hardened PR",
    )
    assert corr13["priority"] == "Critical", f"Expected Critical priority, got: {corr13}"
    deadline13 = time.time() + 25
    q_events13 = []
    matched_q13 = None
    while time.time() < deadline13:
        q_events13 = http_json(f"{CONSOLE}/api/quarantine")["events"]
        matched_q13 = next(
            (ev for ev in q_events13 if job13 in ev.get("pod_name", "") and ev.get("outcome") == "terminated"),
            None,
        )
        if matched_q13:
            break
        time.sleep(0.8)
    assert matched_q13 is not None, f"Expected correlated Auto-Quarantine for {job13}, got: {q_events13}"
    loot13 = http_json(f"{ATTACKER}/api/loot")["items"]
    assert len(loot13) == 0, f"Expected 0 loot from hardened PR pod, got: {loot13}"
    print(f"    PASS: Hardened PR eliminated CI_DEPLOY_TOKEN (0 loot) and correlated WARNINGs triggered Auto-Quarantine ({matched_q13['containment_ms']} ms).")

    # 14. DNS tunneling exfiltration over UDP :53
    print("==> [14/15] Running attack-dns-exfil (UDP :53 proxy bypass)...")
    reset_telemetry()
    http_json(f"{CONSOLE}/api/quarantine", method="POST", body={"enabled": False})
    http_json(f"{CONSOLE}/api/proxy/config", method="POST", body={"mode": "detect"})
    job14 = http_json(f"{CONSOLE}/api/jobs/run", method="POST", body={"scenario": "attack-dns-exfil"})["job_name"]
    res14 = wait_for_job(job14, {"Succeeded"})
    assert res14["state"] == "Succeeded"
    proxy_logs14 = http_json(f"{CONSOLE}/api/proxy/logs")["items"]
    assert len(proxy_logs14) == 0, f"Expected 0 proxy requests during DNS exfil, got: {proxy_logs14}"
    dns14 = wait_for_alert(
        lambda a: a["source"] == "falco" and a["rule"] == "CI Unauthorized DNS Exfiltration",
        "Falco CI Unauthorized DNS Exfiltration (Critical)",
    )
    assert dns14["priority"] == "Critical", f"Expected Critical priority, got: {dns14}"
    loot14 = http_json(f"{ATTACKER}/api/loot")["items"]
    dns_loot = [
        item for item in loot14
        if item.get("kind") == "dns_exfil" and "ci_prod_secret_" in (item.get("payload") or "")
    ]
    assert len(dns_loot) >= 1, f"Expected attacker-c2 dns_exfil loot containing ci_prod_secret_, got: {loot14}"
    print("    PASS: DNS tunneling bypassed proxy (0 reqs), triggered Falco DNS alert, and decoded secret in attacker-c2.")

    # 15. Artifact integrity / provenance tampering
    print("==> [15/15] Running attack-artifact-poisoning (provenance mismatch)...")
    reset_telemetry()
    http_json(f"{CONSOLE}/api/quarantine", method="POST", body={"enabled": False})
    http_json(f"{CONSOLE}/api/proxy/config", method="POST", body={"mode": "detect"})
    job15 = http_json(f"{CONSOLE}/api/jobs/run", method="POST", body={"scenario": "attack-artifact-poisoning"})["job_name"]
    res15 = wait_for_job(job15, {"Succeeded"})
    assert res15["state"] == "Succeeded"
    integ15 = wait_for_alert(
        lambda a: a["source"] == "ci-services" and a["rule"] == "CI Artifact Integrity / Provenance Mismatch",
        "ci-services CI Artifact Integrity / Provenance Mismatch (Critical)",
    )
    assert integ15["priority"] == "Critical", f"Expected Critical priority, got: {integ15}"
    assert integ15.get("k8s_pod") and job15 in integ15["k8s_pod"], (
        f"Expected ci-services integrity alert pod attribution for {job15} via X-Forwarded-For, got: {integ15}"
    )
    reasons15 = integ15.get("raw", {}).get("reasons") or []
    assert "SOURCE_SHA256_MISMATCH" in reasons15, f"Expected SOURCE_SHA256_MISMATCH in {reasons15}"
    assert "TAMPER_MARKER_DETECTED" in reasons15, f"Expected TAMPER_MARKER_DETECTED in {reasons15}"
    loot15 = http_json(f"{ATTACKER}/api/loot")["items"]
    assert len(loot15) == 0, f"Expected 0 attacker loot for artifact poisoning, got: {loot15}"
    print(f"    PASS: ci-services emitted attributed Critical provenance mismatch alert ({integ15['k8s_pod']}, reasons={reasons15}) with 0 attacker loot.")

    # Restore clean default lab state
    http_json(f"{CONSOLE}/api/quarantine", method="POST", body={"enabled": False})
    http_json(f"{CONSOLE}/api/proxy/config", method="POST", body={"mode": "detect"})
    reset_telemetry()

    print("\nALL 15 CI/CD IDS SMOKE TESTS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
