"""Fast offline unit test suite for CI/CD IDS Lab v4 controls.

Runnable inside the lab container image without a live Kubernetes cluster:
  docker run --rm -v $(PWD)/tests:/app/tests ci-ids-lab:dev \
    python3 -m unittest discover -s /app/tests -v
"""

from __future__ import annotations

import asyncio
import copy
import json
import sys
import unittest
from pathlib import Path
from typing import Any

from unittest.mock import patch

import httpx

# Allow running both inside Docker (/app) and from the repository root.
_REPO_ROOT = Path(__file__).resolve().parent.parent
_SERVICES_DIR = _REPO_ROOT / "services"
for _candidate in (_SERVICES_DIR, _REPO_ROOT):
    if _candidate.is_dir() and str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from ci_services import app as ci_app  # noqa: E402
from common.provenance import (  # noqa: E402
    generate_keypair_b64,
    sign_artifact_statement,
    verify_promotion,
)
from common.redaction import (  # noqa: E402
    REDACTED,
    redact_headers,
    redact_obj,
    redact_text,
    redact_url,
)
from common import telemetry as telemetry_mod  # noqa: E402
from common.telemetry import AsyncAlertShipper  # noqa: E402
from egress_proxy import app as egress_app  # noqa: E402
from ids_console import app as console_app  # noqa: E402
from scripts.test_buildkit import evaluate_buildkit_experiment  # noqa: E402


class _FakeResponse:
    def __init__(self, status_code: int, payload: Any = None, text: str = "") -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = text if text else (json.dumps(payload) if payload is not None else "")

    def json(self) -> Any:
        if self._payload is not None:
            return copy.deepcopy(self._payload)
        return json.loads(self.text)


class _StubK8sClient:
    """Controllable async stub for Kubernetes API GET/DELETE requests."""

    def __init__(
        self,
        *,
        get_responses: dict[str, list[Any]] | None = None,
        delete_responses: list[Any] | None = None,
    ) -> None:
        self._get_responses: dict[str, list[Any]] = {
            k: list(v) for k, v in (get_responses or {}).items()
        }
        self._delete_responses: list[Any] = list(delete_responses or [])
        self.get_calls: list[str] = []
        self.delete_calls: list[dict[str, Any]] = []

    async def __aenter__(self) -> _StubK8sClient:
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        return None

    async def get(self, path: str, **kwargs: Any) -> _FakeResponse:
        self.get_calls.append(path)
        queue = self._get_responses.get(path)
        if not queue:
            return _FakeResponse(404, {"message": "not found"})
        nxt = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    async def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> _FakeResponse:
        if method.upper() == "DELETE":
            self.delete_calls.append({"path": path, "params": params, "json": json})
            if not self._delete_responses:
                return _FakeResponse(202, {"status": {"phase": "Running"}})
            nxt = (
                self._delete_responses.pop(0)
                if len(self._delete_responses) > 1
                else self._delete_responses[0]
            )
            if isinstance(nxt, Exception):
                raise nxt
            return nxt
        return await self.get(path, **kwargs)


class TestJobManifestGeneration(unittest.TestCase):
    """Verify build_job_manifest across hardened/legacy x pr/release."""

    def test_hardened_pr_manifest_and_default_profile(self) -> None:
        for req in (
            console_app.JobRunRequest(scenario="benign-build", stage="pr", profile="hardened"),
            console_app.JobRunRequest(scenario="benign-build", stage="pr"),  # safe default
        ):
            manifest = console_app.build_job_manifest(req, "benign-build-111111", "run-pr-hard")
            pod_meta = manifest["spec"]["template"]["metadata"]
            pod_spec = manifest["spec"]["template"]["spec"]
            container = pod_spec["containers"][0]

            env_names = {e["name"] for e in container["env"]}
            vol_names = {v["name"] for v in pod_spec["volumes"]}
            mount_paths = {m["mountPath"] for m in container["volumeMounts"]}
            sec = container["securityContext"]

            self.assertEqual(pod_meta["labels"]["ci-profile"], "hardened")
            self.assertEqual(pod_meta["labels"]["ci-stage"], "pr")
            self.assertEqual(pod_meta["labels"]["ci-role"], "pr-runner")
            self.assertEqual(pod_meta["labels"]["ci-run-id"], "run-pr-hard")
            self.assertNotIn("CI_DEPLOY_TOKEN", env_names)
            self.assertNotIn("ci-secrets", vol_names)
            self.assertNotIn("ci-release-signing-key", vol_names)
            self.assertNotIn("/secrets", mount_paths)
            self.assertIn("/workspace", mount_paths)
            self.assertFalse(pod_spec["automountServiceAccountToken"])
            self.assertEqual(pod_spec["serviceAccountName"], "ci-pr-runner")
            self.assertTrue(sec["runAsNonRoot"])
            self.assertTrue(sec["readOnlyRootFilesystem"])
            self.assertFalse(sec["allowPrivilegeEscalation"])
            self.assertEqual(sec["capabilities"]["drop"], ["ALL"])
            self.assertEqual(sec["seccompProfile"]["type"], "RuntimeDefault")

    def test_hardened_release_manifest(self) -> None:
        req = console_app.JobRunRequest(
            scenario="benign-noisy-build", stage="release", profile="hardened"
        )
        manifest = console_app.build_job_manifest(req, "release-222222", "run-rel-hard")
        pod_meta = manifest["spec"]["template"]["metadata"]
        pod_spec = manifest["spec"]["template"]["spec"]
        container = pod_spec["containers"][0]

        env_names = {e["name"] for e in container["env"]}
        secret_vols = [v for v in pod_spec["volumes"] if "secret" in v]

        self.assertEqual(pod_meta["labels"]["ci-role"], "release-signer")
        self.assertEqual(pod_spec["serviceAccountName"], "ci-release-signer")
        self.assertFalse(pod_spec["automountServiceAccountToken"])
        self.assertNotIn("CI_DEPLOY_TOKEN", env_names)
        self.assertEqual(len(secret_vols), 1)
        self.assertEqual(secret_vols[0]["name"], "ci-release-signing-key")
        self.assertEqual(secret_vols[0]["secret"]["secretName"], "ci-release-signing-key")
        self.assertTrue(container["securityContext"]["runAsNonRoot"])
        self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])

    def test_legacy_pr_manifest(self) -> None:
        req = console_app.JobRunRequest(
            scenario="attack-secret-exfil", stage="pr", profile="legacy"
        )
        manifest = console_app.build_job_manifest(req, "legacy-333333", "run-pr-legacy")
        pod_meta = manifest["spec"]["template"]["metadata"]
        pod_spec = manifest["spec"]["template"]["spec"]
        container = pod_spec["containers"][0]

        env_map = {e["name"]: e for e in container["env"]}
        secret_vols = {v["name"]: v["secret"]["secretName"] for v in pod_spec["volumes"] if "secret" in v}

        self.assertEqual(pod_meta["labels"]["ci-profile"], "legacy")
        self.assertEqual(pod_meta["labels"]["ci-role"], "legacy-runner")
        self.assertTrue(pod_spec["automountServiceAccountToken"])
        self.assertIn("CI_DEPLOY_TOKEN", env_map)
        self.assertEqual(
            env_map["CI_DEPLOY_TOKEN"]["valueFrom"]["secretKeyRef"]["name"],
            "ci-build-secrets",
        )
        self.assertEqual(secret_vols.get("ci-secrets"), "ci-build-secrets")

    def test_legacy_release_manifest(self) -> None:
        req = console_app.JobRunRequest(
            scenario="benign-noisy-build", stage="release", profile="legacy"
        )
        manifest = console_app.build_job_manifest(req, "legacy-rel-444444", "run-rel-legacy")
        pod_meta = manifest["spec"]["template"]["metadata"]
        pod_spec = manifest["spec"]["template"]["spec"]
        container = pod_spec["containers"][0]

        env_names = {e["name"] for e in container["env"]}
        secret_vols = [v["secret"]["secretName"] for v in pod_spec["volumes"] if "secret" in v]

        self.assertEqual(pod_meta["labels"]["ci-role"], "release-signer")
        self.assertEqual(pod_spec["serviceAccountName"], "ci-release-signer")
        self.assertFalse(pod_spec["automountServiceAccountToken"])
        self.assertEqual(secret_vols, ["ci-release-signing-key"])
        self.assertNotIn("CI_DEPLOY_TOKEN", env_names)

    def test_netpol_enforced_label(self) -> None:
        req = console_app.JobRunRequest(
            scenario="benign-netpol-probe",
            stage="pr",
            profile="hardened",
            netpol_enforced=True,
        )
        manifest = console_app.build_job_manifest(req, "netpol-555555", "run-np")
        self.assertEqual(manifest["metadata"]["labels"]["ci-netpol"], "enforced")
        self.assertEqual(
            manifest["spec"]["template"]["metadata"]["labels"]["ci-netpol"],
            "enforced",
        )


class TestAuthAndProxySecurity(unittest.IsolatedAsyncioTestCase):
    """Verify operator/sensor auth and egress-proxy URL/port/management hardening."""

    def setUp(self) -> None:
        self._orig_mode = egress_app.state["mode"]
        self._orig_allowlist = list(egress_app.state["allowlist"])
        self._orig_split = egress_app.state["split_dlp_enabled"]
        egress_app.split_dlp_tracker.clear()
        console_app.alerts_store.clear()
        console_app.ingest_fault_state["status_code"] = None
        console_app.auto_quarantine_state["enabled"] = False
        console_app.active_sessions.clear()

    def tearDown(self) -> None:
        egress_app.state["mode"] = self._orig_mode
        egress_app.state["allowlist"] = self._orig_allowlist
        egress_app.state["split_dlp_enabled"] = self._orig_split
        egress_app.split_dlp_tracker.clear()
        console_app.ingest_fault_state["status_code"] = None
        console_app.auto_quarantine_state["enabled"] = False

    async def test_console_mutations_and_sensor_endpoints_require_auth(self) -> None:
        transport = httpx.ASGITransport(app=console_app.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # Unauthorized operator mutations must all return 401
            for path, payload in (
                ("/api/quarantine", {"enabled": True}),
                ("/api/jobs/run", {"scenario": "benign-build"}),
                ("/api/alerts/clear", {}),
                ("/api/quarantine/clear", {}),
                ("/api/proxy/config", {"mode": "block"}),
                ("/api/test/ingest-fault", {"status_code": 503}),
                ("/api/artifacts/promote", {"content": "x"}),
            ):
                resp = await client.post(path, json=payload)
                self.assertEqual(resp.status_code, 401, f"Expected 401 on {path}")

            # Unauthorized sensor endpoints must return 401
            for path, payload in (
                ("/api/alerts/falco", {"rule": "Test", "priority": "Warning", "tags": ["ci_ids"]}),
                ("/api/alerts/egress", {"rule": "Test", "source_ip": "10.0.0.1"}),
                ("/api/alerts/integrity", {"rule": "Test", "source_ip": "10.0.0.1"}),
                ("/api/sensors/heartbeat", {"sensor": "egress-proxy"}),
            ):
                resp = await client.post(path, json=payload)
                self.assertEqual(resp.status_code, 401, f"Expected 401 on {path}")

            # Wrong token still returns 401
            bad_resp = await client.post(
                "/api/quarantine",
                json={"enabled": True},
                headers={"X-Operator-Token": "wrong-token"},
            )
            self.assertEqual(bad_resp.status_code, 401)

            # Valid operator token succeeds
            ok_resp = await client.post(
                "/api/quarantine",
                json={"enabled": True},
                headers={"X-Operator-Token": console_app.OPERATOR_TOKEN},
            )
            self.assertEqual(ok_resp.status_code, 200)
            self.assertTrue(ok_resp.json()["enabled"])

            # Valid cookie session flow works without exposing token in /api/auth/status
            status_before = await client.get("/api/auth/status")
            self.assertFalse(status_before.json()["authenticated"])
            sess = await client.post(
                "/api/auth/session", json={"token": console_app.OPERATOR_TOKEN}
            )
            self.assertEqual(sess.status_code, 200)
            status_after = await client.get("/api/auth/status")
            self.assertTrue(status_after.json()["authenticated"])
            self.assertNotIn(console_app.OPERATOR_TOKEN, status_after.text)

            # Valid sensor tokens succeed (including Falco HTTP Basic Auth)
            egress_ok = await client.post(
                "/api/alerts/egress",
                json={"rule": "Egress Test", "source_ip": "10.0.0.1", "severity": "Warning"},
                headers={"X-Sensor-Token": console_app.SENSOR_PROXY_TOKEN},
            )
            self.assertEqual(egress_ok.status_code, 200)

            falco_basic_ok = await client.post(
                "/api/alerts/falco",
                json={
                    "rule": "CI Secret File Read",
                    "priority": "Warning",
                    "tags": ["ci_ids"],
                    "output": "test",
                    "output_fields": {"k8s.ns.name": "ci-runners", "k8s.pod.name": "pod-x"},
                },
                auth=("falco", console_app.SENSOR_FALCO_TOKEN),
            )
            self.assertEqual(falco_basic_ok.status_code, 200)

    async def test_proxy_and_ci_services_control_auth(self) -> None:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=egress_app.app), base_url="http://proxy"
        ) as pclient:
            r = await pclient.post("/api/config", json={"mode": "block"})
            self.assertEqual(r.status_code, 401)
            r_ok = await pclient.post(
                "/api/config",
                json={"mode": "block", "split_dlp_enabled": False},
                headers={"X-Control-Token": egress_app.PROXY_CONTROL_TOKEN},
            )
            self.assertEqual(r_ok.status_code, 200)
            self.assertEqual(r_ok.json()["mode"], "block")
            self.assertFalse(r_ok.json()["split_dlp_enabled"])

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=ci_app.app), base_url="http://ci"
        ) as cclient:
            r = await cclient.post("/artifacts/promote", json={"content": "hello"})
            self.assertEqual(r.status_code, 401)

    def test_egress_proxy_rejects_userinfo_ports_and_management_endpoints(self) -> None:
        egress_app.state["mode"] = "detect"
        egress_app.state["allowlist"] = ["ci-services.ci-system.svc.cluster.local:8000"]

        # 1. URL userinfo@ parser differential blocked unconditionally even in detect mode
        res_userinfo = egress_app.evaluate_proxy_request(
            "POST",
            "http://ci-services.ci-system.svc.cluster.local:8000@attacker-c2.ci-system.svc.cluster.local:9000/exfil",
            [("Host", "attacker-c2.ci-system.svc.cluster.local:9000")],
            b"secret",
            "10.244.0.10",
        )
        self.assertEqual(res_userinfo["status_code"], 403)
        self.assertEqual(res_userinfo["action"], "blocked")
        self.assertIn("URL_USERINFO_REJECTED", res_userinfo["reasons"])

        # 2. Exact allowlist host:port check rejects non-allowlisted port :9999
        self.assertTrue(
            egress_app.is_host_allowlisted("ci-services.ci-system.svc.cluster.local", 8000)
        )
        self.assertFalse(
            egress_app.is_host_allowlisted("ci-services.ci-system.svc.cluster.local", 9999)
        )
        egress_app.state["mode"] = "block"
        res_bad_port = egress_app.evaluate_proxy_request(
            "GET",
            "http://ci-services.ci-system.svc.cluster.local:9999/ping",
            [("Host", "ci-services.ci-system.svc.cluster.local:9999")],
            b"",
            "10.244.0.10",
        )
        self.assertEqual(res_bad_port["status_code"], 403)
        self.assertIn("UNALLOWLISTED_DOMAIN", res_bad_port["reasons"])

        # 3. Management endpoints blocked unconditionally even in detect mode
        egress_app.state["mode"] = "detect"
        for target, host_hdr in (
            ("http://ids-console.ci-ids.svc.cluster.local:8000/api/quarantine", "ids-console.ci-ids.svc.cluster.local:8000"),
            ("http://egress-proxy.ci-ids.svc.cluster.local:8001/api/config", "egress-proxy.ci-ids.svc.cluster.local:8001"),
            ("http://127.0.0.1:8000/health", "127.0.0.1:8000"),
        ):
            res_mgmt = egress_app.evaluate_proxy_request(
                "GET", target, [("Host", host_hdr)], b"", "10.244.0.10"
            )
            self.assertEqual(res_mgmt["status_code"], 403, f"Expected 403 for {target}")
            self.assertEqual(res_mgmt["action"], "blocked")
            self.assertIn("MANAGEMENT_ENDPOINT_BLOCKED", res_mgmt["reasons"])

    def test_split_dlp_toggle_unconfounded_on_allowlisted_host(self) -> None:
        egress_app.state["mode"] = "block"
        egress_app.state["allowlist"] = ["ci-services.ci-system.svc.cluster.local:8000"]
        url = "http://ci-services.ci-system.svc.cluster.local:8000/artifacts/upload"
        hdrs = [
            ("Host", "ci-services.ci-system.svc.cluster.local:8000"),
            ("X-Run-Id", "run-split-1"),
        ]
        part1 = json.dumps({"content": "ci_split_marker_"}).encode("utf-8")
        part2 = json.dumps({"content": "9a8b7c6d5e4f"}).encode("utf-8")

        # Disabled -> both fragments allowed (200)
        egress_app.state["split_dlp_enabled"] = False
        r1 = egress_app.evaluate_proxy_request("POST", url, hdrs, part1, "10.244.0.20", now_mono=100.0)
        r2 = egress_app.evaluate_proxy_request("POST", url, hdrs, part2, "10.244.0.20", now_mono=101.0)
        self.assertEqual(r1["status_code"], 200)
        self.assertEqual(r2["status_code"], 200)

        # Enabled -> part 1 allowed (200), part 2 blocked (403 SPLIT_SECRET_EXFIL_DLP)
        egress_app.state["split_dlp_enabled"] = True
        egress_app.split_dlp_tracker.clear()
        hdrs2 = [
            ("Host", "ci-services.ci-system.svc.cluster.local:8000"),
            ("X-Run-Id", "run-split-2"),
        ]
        r3 = egress_app.evaluate_proxy_request("POST", url, hdrs2, part1, "10.244.0.20", now_mono=200.0)
        r4 = egress_app.evaluate_proxy_request("POST", url, hdrs2, part2, "10.244.0.20", now_mono=201.0)
        self.assertEqual(r3["status_code"], 200)
        self.assertEqual(r4["status_code"], 403)
        self.assertIn("SPLIT_SECRET_EXFIL_DLP", r4["reasons"])


class TestPodRegistryAndCorrelation(unittest.TestCase):
    """Verify time-aware IP reuse, ambiguity protection, and qualifying correlation."""

    def test_concurrent_jobs_delayed_exit_and_ip_reuse(self) -> None:
        now = [1000.0]
        reg = console_app.PodRegistry(clock=lambda: now[0])

        # Two concurrent jobs on distinct IPs
        reg.register_record(
            pod_name="job-a-pod",
            pod_uid="uid-aaa",
            job_name="job-a",
            run_id="run-a",
            pod_ip="10.244.0.11",
            start_ts=1000.0,
        )
        reg.register_record(
            pod_name="job-b-pod",
            pod_uid="uid-bbb",
            job_name="job-b",
            run_id="run-b",
            pod_ip="10.244.0.12",
            start_ts=1000.0,
        )

        res_a = reg.resolve_ip("10.244.0.11", event_ts=1002.0)
        res_b = reg.resolve_ip("10.244.0.12", event_ts=1002.0)
        self.assertEqual(res_a["status"], "resolved")
        self.assertEqual(res_a["pod"]["pod_uid"], "uid-aaa")
        self.assertEqual(res_b["status"], "resolved")
        self.assertEqual(res_b["pod"]["pod_uid"], "uid-bbb")

        # Pod A exits at t=1010; delayed event arrives at t=1015 (before IP reuse)
        now[0] = 1010.0
        reg.register_record(
            pod_name="job-a-pod",
            pod_uid="uid-aaa",
            pod_ip="10.244.0.11",
            end_ts=1010.0,
            phase="Succeeded",
            terminated_confirmed=True,
        )
        delayed = reg.resolve_ip("10.244.0.11", event_ts=1015.0)
        self.assertEqual(delayed["status"], "resolved")
        self.assertEqual(delayed["pod"]["pod_uid"], "uid-aaa")

        # IP 10.244.0.11 is reused by Pod C starting at t=1025
        now[0] = 1025.0
        reg.register_record(
            pod_name="job-c-pod",
            pod_uid="uid-ccc",
            job_name="job-c",
            run_id="run-c",
            pod_ip="10.244.0.11",
            start_ts=1025.0,
        )
        # Historical event at t=1005 still attributes to Pod A; t=1030 attributes to Pod C
        hist_a = reg.resolve_ip("10.244.0.11", event_ts=1005.0)
        curr_c = reg.resolve_ip("10.244.0.11", event_ts=1030.0)
        self.assertEqual(hist_a["status"], "resolved")
        self.assertEqual(hist_a["pod"]["pod_uid"], "uid-aaa")
        self.assertEqual(curr_c["status"], "resolved")
        self.assertEqual(curr_c["pod"]["pod_uid"], "uid-ccc")

    def test_ambiguous_ip_overlap_prohibits_resolution(self) -> None:
        now = [2000.0]
        reg = console_app.PodRegistry(clock=lambda: now[0])
        reg.register_record(
            pod_name="overlap-1", pod_uid="uid-1", pod_ip="10.244.0.99", start_ts=2000.0
        )
        reg.register_record(
            pod_name="overlap-2", pod_uid="uid-2", pod_ip="10.244.0.99", start_ts=2001.0
        )
        amb = reg.resolve_ip("10.244.0.99", event_ts=2005.0)
        self.assertEqual(amb["status"], "ambiguous")
        self.assertIsNone(amb["pod"])

    def test_correlation_engine_window_qualifying_pairs_and_ambiguity(self) -> None:
        mono = [100.0]
        eng = console_app.CorrelationEngine(window_seconds=60.0, clock=lambda: mono[0])

        # Repeated single warning must NOT auto-escalate
        self.assertIsNone(
            eng.observe(
                pod_uid="uid-repeat",
                pod_name="pod-repeat",
                rule="CI Process Environment Scraping",
                priority="Warning",
                namespace="ci-runners",
            )
        )
        mono[0] += 5.0
        self.assertIsNone(
            eng.observe(
                pod_uid="uid-repeat",
                pod_name="pod-repeat",
                rule="CI Process Environment Scraping",
                priority="Warning",
                namespace="ci-runners",
            )
        )

        # Non-qualifying warning pair must NOT auto-escalate
        self.assertIsNone(
            eng.observe(
                pod_uid="uid-nonqual",
                pod_name="pod-nonqual",
                rule="Egress Unallowlisted Domain",
                priority="Warning",
                namespace="ci-runners",
            )
        )
        mono[0] += 5.0
        self.assertIsNone(
            eng.observe(
                pod_uid="uid-nonqual",
                pod_name="pod-nonqual",
                rule="Egress Uninspected TLS Tunnel",
                priority="Warning",
                namespace="ci-runners",
            )
        )

        # Expired pair (>60s) must NOT auto-escalate
        self.assertIsNone(
            eng.observe(
                pod_uid="uid-expired",
                pod_name="pod-expired",
                rule="CI Process Environment Scraping",
                priority="Warning",
                namespace="ci-runners",
            )
        )
        mono[0] += 65.0
        self.assertIsNone(
            eng.observe(
                pod_uid="uid-expired",
                pod_name="pod-expired",
                rule="CI Container Escape & Runtime Socket Recon",
                priority="Warning",
                namespace="ci-runners",
            )
        )

        # Ambiguous identity must NOT escalate
        self.assertIsNone(
            eng.observe(
                pod_uid="uid-amb",
                pod_name="pod-amb",
                rule="CI Process Environment Scraping",
                priority="Warning",
                namespace="ci-runners",
                attribution_status="ambiguous",
            )
        )
        self.assertIsNone(
            eng.observe(
                pod_uid="uid-amb",
                pod_name="pod-amb",
                rule="CI Container Escape & Runtime Socket Recon",
                priority="Warning",
                namespace="ci-runners",
                attribution_status="ambiguous",
            )
        )

        # Qualifying pair within 60s on resolved pod_uid escalates to Critical for that UID only
        self.assertIsNone(
            eng.observe(
                pod_uid="uid-good",
                pod_name="pod-good",
                rule="CI Process Environment Scraping",
                priority="Warning",
                namespace="ci-runners",
                run_id="run-good",
            )
        )
        mono[0] += 10.0
        escalated = eng.observe(
            pod_uid="uid-good",
            pod_name="pod-good",
            rule="CI Container Escape & Runtime Socket Recon",
            priority="Warning",
            namespace="ci-runners",
            run_id="run-good",
        )
        self.assertIsNotNone(escalated)
        self.assertEqual(escalated["rule"], "CI Correlated Multi-Stage Intrusion")
        self.assertEqual(escalated["priority"], "Critical")
        self.assertEqual(escalated["pod_uid"], "uid-good")
        self.assertEqual(escalated["run_id"], "run-good")


class TestQuarantineManagerStateMachine(unittest.IsolatedAsyncioTestCase):
    """Verify QuarantineManager retries, reconciliation, UID preconditions, and Watch exit."""

    def _make_manager(
        self, stub_client: _StubK8sClient, mono_ref: list[float]
    ) -> tuple[console_app.PodRegistry, console_app.QuarantineManager]:
        reg = console_app.PodRegistry(clock=lambda: 1000.0 + mono_ref[0])

        async def _no_sleep(_: float) -> None:
            return None

        mgr = console_app.QuarantineManager(
            k8s_client_factory=lambda: stub_client,
            pod_registry=reg,
            namespace="ci-runners",
            clock=lambda: mono_ref[0],
            sleep_fn=_no_sleep,
            max_retries=3,
            backoff_delays=(0.0, 0.0, 0.0),
        )
        return reg, mgr

    async def test_timeout_followed_by_reconciliation_and_retry_success(self) -> None:
        mono = [10.0]
        pod_path = "/api/v1/namespaces/ci-runners/pods/pod-retry"
        stub = _StubK8sClient(
            get_responses={
                pod_path: [
                    _FakeResponse(
                        200,
                        {
                            "metadata": {"name": "pod-retry", "uid": "uid-retry"},
                            "status": {"phase": "Running"},
                            "spec": {"containers": [{"image": "ci-ids-lab:dev"}]},
                        },
                    )
                ],
                f"{pod_path}/log": [_FakeResponse(200, text="stdout line")],
            },
            delete_responses=[
                httpx.ReadTimeout("simulated K8s API timeout"),
                _FakeResponse(202, {"status": {"phase": "Running"}}),
            ],
        )
        reg, mgr = self._make_manager(stub, mono)
        reg.register_record(pod_name="pod-retry", pod_uid="uid-retry")

        ev = await mgr.quarantine_pod(
            pod_name="pod-retry",
            pod_uid="uid-retry",
            trigger_rule="CI Direct Outbound Proxy Bypass",
            received_mono=9.9,
        )
        self.assertIsNotNone(ev)
        self.assertEqual(ev["attempts"], 2)
        self.assertEqual(ev["state"], "delete_accepted")
        self.assertIsNotNone(ev["delete_accepted_ms"])
        self.assertIsNone(ev["runtime_exit_ms"])
        self.assertEqual(len(stub.delete_calls), 2)
        self.assertEqual(stub.delete_calls[0]["json"]["preconditions"], {"uid": "uid-retry"})
        self.assertEqual(stub.delete_calls[0]["params"], {"gracePeriodSeconds": "0"})

    async def test_already_completed_404_and_existing_deletion_timestamp(self) -> None:
        mono = [20.0]
        # Case A: DELETE returns 404
        stub_404 = _StubK8sClient(delete_responses=[_FakeResponse(404, {"message": "gone"})])
        _, mgr_404 = self._make_manager(stub_404, mono)
        ev_404 = await mgr_404.quarantine_pod(
            pod_name="pod-gone",
            pod_uid="uid-gone",
            trigger_rule="Test",
            received_mono=19.9,
        )
        self.assertEqual(ev_404["state"], "already_completed")
        self.assertEqual(ev_404["attempts"], 1)

        # Case B: Timeout followed by reconciliation seeing deletionTimestamp already set
        pod_path = "/api/v1/namespaces/ci-runners/pods/pod-delts"
        stub_delts = _StubK8sClient(
            get_responses={
                pod_path: [
                    _FakeResponse(
                        200,
                        {
                            "metadata": {"name": "pod-delts", "uid": "uid-delts"},
                            "status": {"phase": "Running"},
                        },
                    ),
                    _FakeResponse(
                        200,
                        {
                            "metadata": {
                                "name": "pod-delts",
                                "uid": "uid-delts",
                                "deletionTimestamp": "2026-01-01T00:00:00Z",
                            },
                            "status": {"phase": "Running"},
                        },
                    ),
                ]
            },
            delete_responses=[httpx.ReadTimeout("timeout after server accepted")],
        )
        _, mgr_delts = self._make_manager(stub_delts, mono)
        ev_delts = await mgr_delts.quarantine_pod(
            pod_name="pod-delts",
            pod_uid="uid-delts",
            trigger_rule="Test",
            received_mono=19.9,
        )
        self.assertEqual(ev_delts["state"], "delete_accepted")
        self.assertEqual(len(stub_delts.delete_calls), 1)

    async def test_permanent_denial_403_no_infinite_retries(self) -> None:
        mono = [30.0]
        stub = _StubK8sClient(delete_responses=[_FakeResponse(403, {"message": "forbidden"})])
        _, mgr = self._make_manager(stub, mono)
        ev = await mgr.quarantine_pod(
            pod_name="pod-403",
            pod_uid="uid-403",
            trigger_rule="Test",
            received_mono=29.9,
        )
        self.assertEqual(ev["state"], "terminal_error")
        self.assertEqual(ev["attempts"], 1)
        self.assertEqual(len(stub.delete_calls), 1)

    async def test_replacement_uid_mismatch_409_and_412(self) -> None:
        mono = [40.0]
        for code in (409, 412):
            stub = _StubK8sClient(delete_responses=[_FakeResponse(code, {"message": "uid mismatch"})])
            _, mgr = self._make_manager(stub, mono)
            ev = await mgr.quarantine_pod(
                pod_name=f"pod-{code}",
                pod_uid=f"uid-{code}",
                trigger_rule="Test",
                received_mono=39.9,
            )
            self.assertEqual(ev["state"], "terminal_error")
            self.assertEqual(ev["attempts"], 1)
            self.assertEqual(len(stub.delete_calls), 1)

    async def test_accepted_deletion_transitions_to_terminated_only_after_watch_confirms(self) -> None:
        mono = [50.0]
        stub = _StubK8sClient(
            delete_responses=[_FakeResponse(202, {"status": {"phase": "Running"}})]
        )
        reg, mgr = self._make_manager(stub, mono)
        reg.register_record(pod_name="pod-watch", pod_uid="uid-watch", phase="Running")

        ev = await mgr.quarantine_pod(
            pod_name="pod-watch",
            pod_uid="uid-watch",
            trigger_rule="CI Direct Outbound Proxy Bypass",
            received_mono=49.95,
        )
        self.assertEqual(ev["state"], "delete_accepted")
        self.assertIsNotNone(ev["delete_accepted_ms"])
        self.assertIsNone(ev["runtime_exit_ts"])
        self.assertIsNone(ev["runtime_exit_ms"])

        # Watch MODIFIED while still Running must NOT mark terminated
        mono[0] = 50.10
        reg.upsert_pod(
            {
                "metadata": {"name": "pod-watch", "uid": "uid-watch", "namespace": "ci-runners"},
                "status": {"phase": "Running"},
            },
            event_type="MODIFIED",
        )
        self.assertEqual(ev["state"], "delete_accepted")
        self.assertIsNone(ev["runtime_exit_ms"])

        # Watch MODIFIED with containerStatuses[].state.terminated confirms exit!
        mono[0] = 50.25
        reg.upsert_pod(
            {
                "metadata": {"name": "pod-watch", "uid": "uid-watch", "namespace": "ci-runners"},
                "status": {
                    "phase": "Failed",
                    "containerStatuses": [
                        {
                            "name": "runner",
                            "state": {
                                "terminated": {
                                    "exitCode": 137,
                                    "finishedAt": "2026-12-22T15:00:00Z",
                                }
                            },
                        }
                    ],
                },
            },
            event_type="MODIFIED",
        )
        self.assertEqual(ev["state"], "terminated")
        self.assertEqual(ev["runtime_exit_ts"], "2026-12-22T15:00:00Z")
        self.assertAlmostEqual(ev["runtime_exit_ms"], 300.0, delta=1.0)

    async def test_duplicate_alerts_and_ambiguous_identity(self) -> None:
        mono = [60.0]
        stub = _StubK8sClient(
            delete_responses=[_FakeResponse(202, {"status": {"phase": "Running"}})]
        )
        _, mgr = self._make_manager(stub, mono)

        # Ambiguous identity must NEVER delete
        amb_ev = await mgr.quarantine_pod(
            pod_name="pod-amb",
            pod_uid="uid-amb",
            trigger_rule="Test",
            received_mono=59.9,
            attribution_status="ambiguous",
        )
        self.assertIsNone(amb_ev)
        self.assertEqual(len(stub.delete_calls), 0)

        # Duplicate alerts for the same pod_uid execute at most 1 delete
        ev1 = await mgr.quarantine_pod(
            pod_name="pod-dup",
            pod_uid="uid-dup",
            trigger_rule="Rule 1",
            received_mono=59.9,
        )
        ev2 = await mgr.quarantine_pod(
            pod_name="pod-dup",
            pod_uid="uid-dup",
            trigger_rule="Rule 2",
            received_mono=59.95,
        )
        self.assertIs(ev1, ev2)
        self.assertEqual(len(stub.delete_calls), 1)


class TestDeliveryFailureAndRedaction(unittest.IsolatedAsyncioTestCase):
    """Verify HTTP 503 delivery degradation/recovery and redaction sentinel stripping."""

    async def test_shipper_503_degrades_and_recovers_on_200(self) -> None:
        codes = [503, 503, 503, 503, 503, 503, 503, 503, 200]
        seen_tokens: list[str] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            seen_tokens.append(request.headers.get("x-sensor-token", ""))
            code = codes.pop(0) if codes else 200
            return httpx.Response(code, json={"status": "ok" if code == 200 else "err"})

        async def _no_sleep(_: float) -> None:
            return None

        shipper = AsyncAlertShipper(
            sensor_name="egress-proxy",
            console_url="http://ids-console.local:8000",
            sensor_token="sensor-secret-tok",
            max_retries=3,
            backoff_delays=(0.0, 0.0, 0.0),
            transport=httpx.MockTransport(_handler),
            sleep_fn=_no_sleep,
        )

        # First failed delivery (1 initial + 3 retries = 4 calls -> degraded)
        ok1 = await shipper.deliver_now("http://ids-console.local:8000/api/alerts/egress", {"a": 1})
        self.assertFalse(ok1)
        snap1 = shipper.snapshot()
        self.assertEqual(snap1["retries"], 3)
        self.assertEqual(snap1["failures"], 1)
        self.assertEqual(snap1["status"], "degraded")
        self.assertEqual(snap1["last_status_code"], 503)

        # Second consecutive failure -> unhealthy
        ok2 = await shipper.deliver_now("http://ids-console.local:8000/api/alerts/egress", {"a": 2})
        self.assertFalse(ok2)
        snap2 = shipper.snapshot()
        self.assertEqual(snap2["failures"], 2)
        self.assertEqual(snap2["status"], "unhealthy")

        # Recovery on HTTP 200 -> healthy
        ok3 = await shipper.deliver_now("http://ids-console.local:8000/api/alerts/egress", {"a": 3})
        self.assertTrue(ok3)
        snap3 = shipper.snapshot()
        self.assertEqual(snap3["sent"], 1)
        self.assertEqual(snap3["consecutive_failures"], 0)
        self.assertEqual(snap3["status"], "healthy")
        self.assertEqual(snap3["last_status_code"], 200)
        self.assertTrue(all(tok == "sensor-secret-tok" for tok in seen_tokens))

    async def test_redaction_sentinel_stripped_from_all_telemetry_surfaces(self) -> None:
        sentinel = "REDACT_SENTINEL_12345"

        # 1. URLs (userinfo + query + path)
        clean_url = redact_url(
            f"http://user:{sentinel}@ci-services.local:8000/items/{sentinel}?sentinel={sentinel}&x={sentinel}"
        )
        self.assertNotIn(sentinel, clean_url)
        self.assertIn(REDACTED, clean_url)

        # 2. Headers
        clean_hdrs = redact_headers(
            {
                "Authorization": f"Bearer {sentinel}",
                "X-Operator-Token": sentinel,
                "X-Custom": f"prefix-{sentinel}-suffix",
            }
        )
        self.assertNotIn(sentinel, json.dumps(clean_hdrs))

        # 3. Command args & payload previews
        clean_cmd = redact_text(
            f"curl -H 'Authorization: Bearer {sentinel}' --data token={sentinel} ci_prod_secret_9f8e7d6c5b4a3210"
        )
        self.assertNotIn(sentinel, clean_cmd)
        self.assertNotIn("ci_prod_secret_9f8e7d6c5b4a3210", clean_cmd)

        clean_preview = redact_obj(
            {
                "preview": f"body contains {sentinel}",
                "url": f"http://ci-services.local:8000/upload?token={sentinel}",
                "headers": {"X-Sensor-Token": sentinel},
            }
        )
        self.assertNotIn(sentinel, json.dumps(clean_preview))

        # 4. Forensic stdout captured by QuarantineManager
        pod_path = "/api/v1/namespaces/ci-runners/pods/pod-red"
        stub = _StubK8sClient(
            get_responses={
                pod_path: [_FakeResponse(200, {"metadata": {"name": "pod-red", "uid": "uid-red"}})],
                f"{pod_path}/log": [
                    _FakeResponse(
                        200,
                        text=f"build log leaked {sentinel} and ci_prod_secret_9f8e7d6c5b4a3210\n",
                    )
                ],
            }
        )
        reg = console_app.PodRegistry()
        mgr = console_app.QuarantineManager(k8s_client_factory=lambda: stub, pod_registry=reg)
        forensics = await mgr.capture_forensics(stub, "pod-red", "uid-red")
        self.assertNotIn(sentinel, json.dumps(forensics))
        self.assertNotIn("ci_prod_secret_9f8e7d6c5b4a3210", json.dumps(forensics))
        self.assertIn(REDACTED, forensics["logs"])

        # 5. Stored alert output
        console_app.alerts_store.clear()
        stored = console_app.record_alert(
            {
                "id": "alert-red-1",
                "timestamp": "2026-12-22T00:00:00Z",
                "received_at": "2026-12-22T00:00:00Z",
                "source": "egress-proxy",
                "rule": "Egress Test",
                "priority": "Warning",
                "output": f"POST http://host/p?token={sentinel} arg={sentinel}",
                "k8s_pod": "pod-red",
                "pod_uid": "uid-red",
                "raw": {"url": f"http://host/p?sentinel={sentinel}", "cmd": f"sh -c {sentinel}"},
                "is_ci_rule": True,
            }
        )
        self.assertNotIn(sentinel, json.dumps(console_app.serialize_alert(stored)))


class TestSlsaEd25519Promotion(unittest.TestCase):
    """Verify real Ed25519 DSSE SLSA v1.2 promotion gate decisions."""

    def test_valid_and_independent_rejection_cases(self) -> None:
        priv_b64, pub_b64 = generate_keypair_b64()
        artifact_bytes = b"payments-api release archive v1.4.0\n"
        expected_rev = "a1b2c3d4e5f6"
        expected_builder = "https://ci-services.local/builders/payments-builder/v1"

        envelope = sign_artifact_statement(
            artifact_bytes=artifact_bytes,
            artifact_name="payments-api-v1.4.0.tar.gz",
            revision=expected_rev,
            builder_id=expected_builder,
            private_key_b64=priv_b64,
        )

        # 1. Valid signed artifact -> approved=True
        ok = verify_promotion(
            artifact_bytes=artifact_bytes,
            envelope=envelope,
            expected_revision=expected_rev,
            expected_builder_id=expected_builder,
            public_key_b64=pub_b64,
        )
        self.assertTrue(ok["approved"])
        self.assertEqual(ok["reasons"], [])

        # 2. Missing provenance -> rejected
        missing = verify_promotion(
            artifact_bytes=artifact_bytes,
            envelope=None,
            expected_revision=expected_rev,
            expected_builder_id=expected_builder,
            public_key_b64=pub_b64,
        )
        self.assertFalse(missing["approved"])
        self.assertIn("MISSING_PROVENANCE", missing["reasons"])

        # 3. Changed artifact bytes -> rejected
        tampered = verify_promotion(
            artifact_bytes=artifact_bytes + b"backdoor",
            envelope=envelope,
            expected_revision=expected_rev,
            expected_builder_id=expected_builder,
            public_key_b64=pub_b64,
        )
        self.assertFalse(tampered["approved"])
        self.assertIn("DIGEST_MISMATCH", tampered["reasons"])

        # 4. Unexpected builder ID -> rejected
        rogue_builder_env = sign_artifact_statement(
            artifact_bytes=artifact_bytes,
            artifact_name="payments-api-v1.4.0.tar.gz",
            revision=expected_rev,
            builder_id="https://untrusted.local/builders/rogue",
            private_key_b64=priv_b64,
        )
        bad_builder = verify_promotion(
            artifact_bytes=artifact_bytes,
            envelope=rogue_builder_env,
            expected_revision=expected_rev,
            expected_builder_id=expected_builder,
            public_key_b64=pub_b64,
        )
        self.assertFalse(bad_builder["approved"])
        self.assertIn("UNEXPECTED_BUILDER", bad_builder["reasons"])

        # 5. Wrong revision -> rejected
        bad_rev = verify_promotion(
            artifact_bytes=artifact_bytes,
            envelope=envelope,
            expected_revision="deadbeef9999",
            expected_builder_id=expected_builder,
            public_key_b64=pub_b64,
        )
        self.assertFalse(bad_rev["approved"])
        self.assertIn("WRONG_REVISION", bad_rev["reasons"])

        # 6. Wrong verification key -> invalid signature
        _, other_pub_b64 = generate_keypair_b64()
        bad_sig = verify_promotion(
            artifact_bytes=artifact_bytes,
            envelope=envelope,
            expected_revision=expected_rev,
            expected_builder_id=expected_builder,
            public_key_b64=other_pub_b64,
        )
        self.assertFalse(bad_sig["approved"])
        self.assertIn("INVALID_SIGNATURE", bad_sig["reasons"])


class TestWorkingTreeImports(unittest.TestCase):
    """Item 1: Verify offline tests import mounted working-tree modules, never site-packages."""

    def test_imports_resolve_from_mounted_working_tree(self) -> None:
        expected_root = _SERVICES_DIR if _SERVICES_DIR.is_dir() else _REPO_ROOT
        modules = {
            "ids_console.app": (console_app, expected_root / "ids_console" / "app.py"),
            "egress_proxy.app": (egress_app, expected_root / "egress_proxy" / "app.py"),
            "ci_services.app": (ci_app, expected_root / "ci_services" / "app.py"),
            "common.telemetry": (telemetry_mod, expected_root / "common" / "telemetry.py"),
        }
        in_container = _REPO_ROOT == Path("/app")
        for mod_name, (mod, expected_path) in modules.items():
            resolved = Path(mod.__file__).resolve()
            self.assertNotIn(
                "site-packages",
                resolved.parts,
                f"{mod_name} must not resolve from site-packages: {resolved}",
            )
            self.assertEqual(
                resolved,
                expected_path.resolve(),
                f"{mod_name} resolved to {resolved}, expected {expected_path.resolve()}",
            )
            if in_container:
                self.assertTrue(
                    str(resolved).startswith("/app/"),
                    f"Expected {mod_name} under /app/ inside container, got {resolved}",
                )


class TestBuildKitSimulationEvaluation(unittest.TestCase):
    """Item 2: Offline positive & negative controls for Lab 13 evaluate_buildkit_experiment."""

    def _baseline_fixture(self) -> dict[str, Any]:
        return {
            "exp_start_iso": "2026-12-22T15:00:00+00:00",
            "run_a": "buildkit-a-111111",
            "run_b": "buildkit-b-222222",
            "worker_pod_name": "buildkit-worker-abc",
            "worker_pod_uid": "uid-worker-shared",
            "job_a_result": {"job_state": "Succeeded", "state": "Succeeded", "pod_uid": "uid-runner-a"},
            "job_b_result": {"job_state": "Succeeded", "state": "Succeeded", "pod_uid": "uid-runner-b"},
            "ci_receipts_a": [
                {"run_id": "buildkit-a-111111", "artifact_sha256": "aaa111"}
            ],
            "ci_receipts_b": [
                {"run_id": "buildkit-b-222222", "artifact_sha256": "bbb222"}
            ],
            "worker_receipts": [
                {
                    "run_id": "buildkit-a-111111",
                    "worker_pod": "buildkit-worker-abc",
                    "worker_pod_uid": "uid-worker-shared",
                    "worker_kind": "python-simulation",
                    "start_mono": 100.0,
                    "end_mono": 102.2,
                    "worker_exit_code": 0,
                    "artifact_sha256": "aaa111",
                },
                {
                    "run_id": "buildkit-b-222222",
                    "worker_pod": "buildkit-worker-abc",
                    "worker_pod_uid": "uid-worker-shared",
                    "worker_kind": "python-simulation",
                    "start_mono": 100.5,
                    "end_mono": 102.7,
                    "worker_exit_code": 0,
                    "artifact_sha256": "bbb222",
                },
            ],
            "alerts": [
                {
                    "source": "falco",
                    "rule": "CI BuildKit Worker Execution",
                    "k8s_ns": "ci-builders",
                    "k8s_pod": "buildkit-worker-abc",
                    "pod_uid": "uid-worker-shared",
                    "received_at": "2026-12-22T15:00:02+00:00",
                    "output": "BuildKit worker exec cmd=python3 /workspace/run-buildkit-a-111111/step.py",
                    "output_fields": {
                        "proc.cmdline": "python3 /workspace/run-buildkit-a-111111/step.py",
                        "proc.cwd": "/workspace/run-buildkit-a-111111",
                    },
                }
            ],
        }

    def test_overlapping_buildkit_experiment_passes(self) -> None:
        fx = self._baseline_fixture()
        res = evaluate_buildkit_experiment(**fx)
        self.assertTrue(res["passed"], f"Expected PASS, got failures={res['failures']}")
        self.assertTrue(res["overlap_confirmed"])
        self.assertAlmostEqual(res["overlap_ms"], 1700.0, delta=0.5)
        self.assertEqual(res["matched_alert_run_ids"], ["buildkit-a-111111"])

    def test_negative_control_stale_alert_fails(self) -> None:
        # 1a: Alert predates exp_start
        fx_old = self._baseline_fixture()
        fx_old["alerts"][0]["received_at"] = "2026-12-22T14:59:50+00:00"
        res_old = evaluate_buildkit_experiment(**fx_old)
        self.assertFalse(res_old["passed"])
        self.assertIn("MISSING_FRESH_FALCO_WORKER_EVENT", res_old["failures"])

        # 1b: Alert after exp_start but mismatched run marker from another run
        fx_other = self._baseline_fixture()
        fx_other["alerts"][0]["output"] = "cmd=python3 /workspace/run-old-999999/step.py"
        fx_other["alerts"][0]["output_fields"]["proc.cmdline"] = "python3 /workspace/run-old-999999/step.py"
        fx_other["alerts"][0]["output_fields"]["proc.cwd"] = "/workspace/run-old-999999"
        res_other = evaluate_buildkit_experiment(**fx_other)
        self.assertFalse(res_other["passed"])
        self.assertIn("MISSING_FRESH_FALCO_WORKER_EVENT", res_other["failures"])

    def test_negative_control_observer_only_event_fails(self) -> None:
        fx = self._baseline_fixture()
        fx["alerts"] = [
            {
                "source": "falco",
                "rule": "CI BuildKit Worker Execution",
                "k8s_ns": "ci-builders",
                "k8s_pod": "buildkit-worker-abc",
                "pod_uid": "uid-worker-shared",
                "received_at": "2026-12-22T15:00:03+00:00",
                "output": "python3 -c import urllib.request; urllib.request.urlopen('http://127.0.0.1:1234/receipts')",
                "output_fields": {
                    "proc.cmdline": "python3 -c import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:1234/receipts').read())",
                    "proc.cwd": "/",
                },
            }
        ]
        res = evaluate_buildkit_experiment(**fx)
        self.assertFalse(res["passed"])
        self.assertIn("MISSING_FRESH_FALCO_WORKER_EVENT", res["failures"])
        self.assertEqual(res["observer_alerts_ignored"], 1)

    def test_negative_control_sequential_non_overlapping_fails(self) -> None:
        fx = self._baseline_fixture()
        fx["worker_receipts"][0]["start_mono"] = 100.0
        fx["worker_receipts"][0]["end_mono"] = 102.0
        fx["worker_receipts"][1]["start_mono"] = 102.0
        fx["worker_receipts"][1]["end_mono"] = 104.0
        res = evaluate_buildkit_experiment(**fx)
        self.assertFalse(res["passed"])
        self.assertFalse(res["overlap_confirmed"])
        self.assertTrue(any(f.startswith("NO_MONOTONIC_OVERLAP") for f in res["failures"]))

    def test_negative_control_nonzero_worker_exit_code_fails(self) -> None:
        fx = self._baseline_fixture()
        fx["worker_receipts"][1]["worker_exit_code"] = 17
        res = evaluate_buildkit_experiment(**fx)
        self.assertFalse(res["passed"])
        self.assertIn("NONZERO_WORKER_EXIT_CODE_B:17", res["failures"])


class TestRunVerdictsAndPositiveControl(unittest.IsolatedAsyncioTestCase):
    """Item 3: Separate liveness, positive control, and windowed delivery counter deltas."""

    def setUp(self) -> None:
        console_app.alerts_store.clear()
        console_app.sensor_health.reset()
        console_app.ingest_fault_state["status_code"] = None
        console_app.pod_registry.clear()

    def tearDown(self) -> None:
        console_app.alerts_store.clear()
        console_app.sensor_health.reset()
        console_app.ingest_fault_state["status_code"] = None
        console_app.pod_registry.clear()

    def test_evaluate_run_verdict_clean_missing_control_and_windowed_deltas(self) -> None:
        # 1. Normal clean run: positive control observed, 0 security alerts, 0 counter deltas
        clean = console_app.evaluate_run_verdict(
            run_id="run-clean",
            security_alerts_count=0,
            control_observed=True,
            start_counters={"egress-proxy": {"failures": 0, "dropped": 0}},
            end_counters={"egress-proxy": {"failures": 0, "dropped": 0}},
            fault_active=False,
        )
        self.assertEqual(clean["verdict"], "clean")
        self.assertTrue(clean["positive_control_observed"])
        self.assertEqual(clean["reasons"], [])

        # 2. Missing positive control (even with 0 alerts and 0 deltas) -> inconclusive
        no_ctrl = console_app.evaluate_run_verdict(
            run_id="run-no-ctrl",
            security_alerts_count=0,
            control_observed=False,
            start_counters={"egress-proxy": {"failures": 0, "dropped": 0}},
            end_counters={"egress-proxy": {"failures": 0, "dropped": 0}},
            fault_active=False,
        )
        self.assertEqual(no_ctrl["verdict"], "inconclusive")
        self.assertIn("MISSING_FALCO_POSITIVE_CONTROL", no_ctrl["reasons"])

        # 3. 503 outage incrementing failures/drops during run -> inconclusive
        outage = console_app.evaluate_run_verdict(
            run_id="run-outage",
            security_alerts_count=0,
            control_observed=True,
            start_counters={"egress-proxy": {"failures": 0, "dropped": 0}},
            end_counters={"egress-proxy": {"failures": 1, "dropped": 1}},
            fault_active=False,
        )
        self.assertEqual(outage["verdict"], "inconclusive")
        self.assertIn("SENSOR_DELIVERY_DEGRADATION", outage["reasons"])
        self.assertEqual(outage["total_failures_delta"], 1)
        self.assertEqual(outage["total_dropped_delta"], 1)

        # 4. Subsequent healthy run after recovery with nonzero historical drops but delta == 0 -> clean
        after_recovery = console_app.evaluate_run_verdict(
            run_id="run-after-recovery",
            security_alerts_count=0,
            control_observed=True,
            start_counters={"egress-proxy": {"failures": 3, "dropped": 2}},
            end_counters={"egress-proxy": {"failures": 3, "dropped": 2}},
            fault_active=False,
        )
        self.assertEqual(after_recovery["verdict"], "clean")
        self.assertEqual(after_recovery["total_failures_delta"], 0)
        self.assertEqual(after_recovery["total_dropped_delta"], 0)

    async def test_api_run_verdict_liveness_vs_positive_control_and_recovery_window(self) -> None:
        # Responsive /healthz probe marks liveness="up" without positive control -> NEVER clean
        console_app.sensor_health.record_probe("falco", ok=True)
        console_app.sensor_health.record_probe(
            "egress-proxy",
            ok=True,
            delivery={"status": "healthy", "sent": 1, "retries": 0, "failures": 0, "dropped": 0, "consecutive_failures": 0},
        )
        console_app.sensor_health.record_probe(
            "ci-services",
            ok=True,
            delivery={"status": "healthy", "sent": 1, "retries": 0, "failures": 0, "dropped": 0, "consecutive_failures": 0},
        )

        op_hdrs = {"X-Operator-Token": console_app.OPERATOR_TOKEN}
        transport = httpx.ASGITransport(app=console_app.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # Run 1: /healthz responsive, missing positive control -> inconclusive
            console_app.sensor_health.start_run_observation("run-liveness-only", ingest_fault_status_code=None)
            v1 = (await client.get("/api/runs/run-liveness-only/verdict", headers=op_hdrs)).json()
            self.assertEqual(v1["verdict"], "inconclusive")
            self.assertIn("MISSING_FALCO_POSITIVE_CONTROL", v1["reasons"])

            # Run 2: temporary 503 outage increments failures/drops -> stays inconclusive even after recovery
            console_app.pod_registry.register_record(
                pod_name="pod-outage", pod_uid="uid-outage", run_id="run-503", phase="Running"
            )
            console_app.sensor_health.start_run_observation("run-503", ingest_fault_status_code=None)
            # Deliver positive control for run-503 via Falco ingest
            ctrl_resp = await client.post(
                "/api/alerts/falco",
                json={
                    "rule": "CI Sensor Positive Control",
                    "priority": "Notice",
                    "tags": ["ci_ids", "positive_control"],
                    "output": "CI runner positive control read",
                    "output_fields": {
                        "k8s.ns.name": "ci-runners",
                        "k8s.pod.name": "pod-outage",
                        "fd.name": "/workspace/.ci-ids-positive-control-run-503",
                    },
                },
                auth=("falco", console_app.SENSOR_FALCO_TOKEN),
            )
            self.assertEqual(ctrl_resp.status_code, 200)
            self.assertTrue(ctrl_resp.json()["is_positive_control"])

            # Positive control must NOT show up as a security alert by default
            default_alerts = (await client.get("/api/alerts?ci_only=true")).json()["items"]
            self.assertEqual(len(default_alerts), 0)
            with_controls = (await client.get("/api/alerts?ci_only=true&include_controls=true")).json()["items"]
            self.assertEqual(len(with_controls), 1)

            # Inject 503 fault & increment egress-proxy failures/drops during run-503
            await client.post("/api/test/ingest-fault", json={"status_code": 503}, headers=op_hdrs)
            console_app.sensor_health.record_heartbeat(
                "egress-proxy",
                {"status": "unhealthy", "sent": 1, "retries": 3, "failures": 1, "dropped": 1, "consecutive_failures": 1},
            )
            v2_during = (await client.get("/api/runs/run-503/verdict", headers=op_hdrs)).json()
            self.assertEqual(v2_during["verdict"], "inconclusive")
            self.assertIn("SENSOR_DELIVERY_DEGRADATION", v2_during["reasons"])

            # Clear 503 fault & recover heartbeat: run-503 MUST NOT retroactively flip to clean!
            await client.post("/api/test/ingest-fault", json={"status_code": None}, headers=op_hdrs)
            console_app.sensor_health.record_heartbeat(
                "egress-proxy",
                {"status": "healthy", "sent": 2, "retries": 3, "failures": 1, "dropped": 1, "consecutive_failures": 0},
            )
            v2_after = (await client.get("/api/runs/run-503/verdict", headers=op_hdrs)).json()
            self.assertEqual(v2_after["verdict"], "inconclusive")
            self.assertIn("SENSOR_DELIVERY_DEGRADATION", v2_after["reasons"])

            # Run 3: subsequent independent healthy run with cumulative historical drops (1 -> 1, delta=0) -> clean!
            console_app.pod_registry.register_record(
                pod_name="pod-rec", pod_uid="uid-rec", run_id="run-recovered", phase="Running"
            )
            console_app.sensor_health.start_run_observation("run-recovered", ingest_fault_status_code=None)
            ctrl3 = await client.post(
                "/api/alerts/falco",
                json={
                    "rule": "CI Sensor Positive Control",
                    "priority": "Notice",
                    "tags": ["ci_ids", "positive_control"],
                    "output": "CI runner positive control read",
                    "output_fields": {
                        "k8s.ns.name": "ci-runners",
                        "k8s.pod.name": "pod-rec",
                        "fd.name": "/workspace/.ci-ids-positive-control-run-recovered",
                    },
                },
                auth=("falco", console_app.SENSOR_FALCO_TOKEN),
            )
            self.assertEqual(ctrl3.status_code, 200)
            v3 = (await client.get("/api/runs/run-recovered/verdict", headers=op_hdrs)).json()
            self.assertEqual(v3["verdict"], "clean")
            self.assertTrue(v3["positive_control_observed"])
            self.assertEqual(v3["total_failures_delta"], 0)
            self.assertEqual(v3["total_dropped_delta"], 0)


class TestResponseStateCooldownRetentionAndTimestamps(unittest.IsolatedAsyncioTestCase):
    """Item 4: list_jobs state separation, retry cooldowns, concurrency, truthful exit timing & bounded retention."""

    def setUp(self) -> None:
        console_app.quarantine_manager.clear()
        console_app.pod_registry.clear()

    def tearDown(self) -> None:
        console_app.quarantine_manager.clear()
        console_app.pod_registry.clear()

    async def test_list_jobs_pods_unavailable_and_pod_missing_never_guess_quarantined(self) -> None:
        jobs_path = f"/apis/batch/v1/namespaces/{console_app.RUNNER_NAMESPACE}/jobs"
        pods_path = f"/api/v1/namespaces/{console_app.RUNNER_NAMESPACE}/pods"
        sample_jobs = {
            "items": [
                {
                    "metadata": {
                        "name": "benign-build-abc123",
                        "uid": "job-uid-1",
                        "creationTimestamp": "2026-12-22T15:00:00Z",
                        "labels": {
                            "ci-scenario": "benign-build",
                            "ci-run-id": "run-missing-1",
                            "ci-profile": "hardened",
                            "ci-stage": "pr",
                        },
                    },
                    "status": {"startTime": "2026-12-22T15:00:01Z"},
                }
            ]
        }

        # Case 1: pods_resp == 500 -> job_state == "PodsUnavailable", response_state is None
        stub_500 = _StubK8sClient(
            get_responses={
                jobs_path: [_FakeResponse(200, sample_jobs)],
                pods_path: [_FakeResponse(500, {"message": "apiserver unavailable"})],
            }
        )
        with patch.object(console_app, "k8s_client", return_value=stub_500):
            res_500 = await console_app.list_jobs()
        item_500 = res_500["items"][0]
        self.assertEqual(item_500["job_state"], "PodsUnavailable")
        self.assertEqual(item_500["state"], "PodsUnavailable")
        self.assertEqual(item_500["pod_phase"], "Unavailable")
        self.assertIsNone(item_500["response_state"])
        self.assertNotEqual(item_500["job_state"], "Quarantined")

        # Case 2: absent pod and no quarantine record -> job_state == "PodMissing", response_state is None
        stub_missing = _StubK8sClient(
            get_responses={
                jobs_path: [_FakeResponse(200, sample_jobs)],
                pods_path: [_FakeResponse(200, {"items": []})],
            }
        )
        with patch.object(console_app, "k8s_client", return_value=stub_missing):
            res_missing = await console_app.list_jobs()
        item_missing = res_missing["items"][0]
        self.assertEqual(item_missing["job_state"], "PodMissing")
        self.assertEqual(item_missing["state"], "PodMissing")
        self.assertEqual(item_missing["pod_phase"], "Missing")
        self.assertIsNone(item_missing["response_state"])

    async def test_quarantine_retry_exhausted_cooldown_reconcile_and_concurrent_duplicates(self) -> None:
        mono = [100.0]
        pod_path = "/api/v1/namespaces/ci-runners/pods/pod-cool"
        running_pod = {
            "metadata": {"name": "pod-cool", "uid": "uid-cool"},
            "status": {"phase": "Running"},
            "spec": {"containers": [{"name": "runner", "image": "ci-ids-lab:dev"}]},
        }
        # First call exhausts 1 initial + 2 retries = 3 deletes (all 503); next call after cooldown succeeds (202)
        stub = _StubK8sClient(
            get_responses={
                pod_path: [_FakeResponse(200, running_pod)],
                f"{pod_path}/log": [_FakeResponse(200, text="stdout")],
            },
            delete_responses=[
                _FakeResponse(503, {"message": "transient"}),
                _FakeResponse(503, {"message": "transient"}),
                _FakeResponse(503, {"message": "transient"}),
                _FakeResponse(202, {"status": {"phase": "Running"}}),
            ],
        )
        reg = console_app.PodRegistry(clock=lambda: 1000.0 + mono[0])

        async def _no_sleep(_: float) -> None:
            return None

        mgr = console_app.QuarantineManager(
            k8s_client_factory=lambda: stub,
            pod_registry=reg,
            clock=lambda: mono[0],
            sleep_fn=_no_sleep,
            max_retries=2,
            backoff_delays=(0.0, 0.0),
            retry_cooldown_seconds=30.0,
        )

        # Exhaust retries -> retry_exhausted
        ev1 = await mgr.quarantine_pod(
            pod_name="pod-cool",
            pod_uid="uid-cool",
            trigger_rule="CI Direct Outbound Proxy Bypass",
            received_mono=99.9,
        )
        self.assertEqual(ev1["state"], "retry_exhausted")
        self.assertEqual(len(stub.delete_calls), 3)

        # Before cooldown elapses (10s < 30s) -> duplicate suppressed, zero new deletes
        mono[0] = 110.0
        ev2 = await mgr.quarantine_pod(
            pod_name="pod-cool",
            pod_uid="uid-cool",
            trigger_rule="CI Direct Outbound Proxy Bypass",
            received_mono=109.9,
        )
        self.assertIs(ev2, ev1)
        self.assertEqual(len(stub.delete_calls), 3)

        # After cooldown elapses (35s >= 30s) -> reconciles via GET, retries DELETE, succeeds!
        mono[0] = 135.0
        gets_before = len(stub.get_calls)
        ev3 = await mgr.quarantine_pod(
            pod_name="pod-cool",
            pod_uid="uid-cool",
            trigger_rule="CI Direct Outbound Proxy Bypass",
            received_mono=134.9,
        )
        self.assertEqual(ev3["state"], "delete_accepted")
        self.assertEqual(len(stub.delete_calls), 4)
        self.assertGreater(len(stub.get_calls), gets_before)

        # Concurrent duplicate alerts for a fresh pod -> at most 1 delete
        gate = asyncio.Event()
        release = asyncio.Event()

        class _SlowDeleteClient(_StubK8sClient):
            async def request(self, method: str, path: str, **kwargs: Any) -> _FakeResponse:
                if method.upper() == "DELETE":
                    gate.set()
                    await release.wait()
                return await super().request(method, path, **kwargs)

        slow_stub = _SlowDeleteClient(
            delete_responses=[_FakeResponse(202, {"status": {"phase": "Running"}})]
        )
        mgr_conc = console_app.QuarantineManager(
            k8s_client_factory=lambda: slow_stub,
            pod_registry=reg,
            clock=lambda: mono[0],
            sleep_fn=_no_sleep,
        )
        t1 = asyncio.create_task(
            mgr_conc.quarantine_pod(
                pod_name="pod-conc",
                pod_uid="uid-conc",
                trigger_rule="Rule A",
                received_mono=135.0,
            )
        )
        await gate.wait()
        t2 = asyncio.create_task(
            mgr_conc.quarantine_pod(
                pod_name="pod-conc",
                pod_uid="uid-conc",
                trigger_rule="Rule B",
                received_mono=135.01,
            )
        )
        release.set()
        r1, r2 = await asyncio.gather(t1, t2)
        self.assertEqual(len(slow_stub.delete_calls), 1)
        self.assertIs(r1, r2)

    async def test_missing_finished_at_truthful_timestamps_and_ignores_sidecar(self) -> None:
        mono = [200.0]
        stub = _StubK8sClient(
            delete_responses=[_FakeResponse(202, {"status": {"phase": "Running"}})]
        )
        reg = console_app.PodRegistry(clock=lambda: 2000.0 + mono[0])

        async def _no_sleep(_: float) -> None:
            return None

        mgr = console_app.QuarantineManager(
            k8s_client_factory=lambda: stub,
            pod_registry=reg,
            clock=lambda: mono[0],
            utc_clock=lambda: "2026-12-22T15:10:00+00:00",
            sleep_fn=_no_sleep,
        )
        reg.register_record(pod_name="pod-ts", pod_uid="uid-ts", phase="Running")

        ev = await mgr.quarantine_pod(
            pod_name="pod-ts",
            pod_uid="uid-ts",
            trigger_rule="CI Direct Outbound Proxy Bypass",
            received_mono=199.9,
        )
        self.assertEqual(ev["state"], "delete_accepted")

        # Sidecar terminated status MUST be ignored while runner is still running
        mono[0] = 200.1
        reg.upsert_pod(
            {
                "metadata": {"name": "pod-ts", "uid": "uid-ts", "namespace": "ci-runners"},
                "status": {
                    "phase": "Running",
                    "containerStatuses": [
                        {
                            "name": "metrics-sidecar",
                            "state": {"terminated": {"exitCode": 0, "finishedAt": "2026-12-22T15:09:59Z"}},
                        },
                        {"name": "runner", "state": {"running": {"startedAt": "2026-12-22T15:09:00Z"}}},
                    ],
                },
            },
            event_type="MODIFIED",
        )
        self.assertEqual(ev["state"], "delete_accepted")
        self.assertIsNone(ev["runtime_finished_at"])
        self.assertIsNone(ev["observed_terminated_ts"])

        # Runner terminated with MISSING finishedAt -> runtime_finished_at MUST stay None (never console wall time!)
        mono[0] = 200.35
        reg.upsert_pod(
            {
                "metadata": {"name": "pod-ts", "uid": "uid-ts", "namespace": "ci-runners"},
                "status": {
                    "phase": "Failed",
                    "containerStatuses": [
                        {
                            "name": "runner",
                            "state": {"terminated": {"exitCode": 137}},
                        }
                    ],
                },
            },
            event_type="MODIFIED",
        )
        self.assertEqual(ev["state"], "terminated")
        self.assertIsNone(ev["runtime_finished_at"])
        self.assertIsNone(ev["runtime_exit_ts"])
        self.assertEqual(ev["observed_terminated_ts"], "2026-12-22T15:10:00+00:00")
        self.assertAlmostEqual(ev["observation_latency_ms"], 450.0, delta=1.0)

    async def test_bounded_retention_evicts_oldest_completed_without_evicting_in_flight(self) -> None:
        mono = [300.0]
        reg = console_app.PodRegistry(clock=lambda: 3000.0 + mono[0])

        async def _no_sleep(_: float) -> None:
            return None

        in_flight_started = asyncio.Event()
        in_flight_release = asyncio.Event()

        class _SelectiveSlowClient(_StubK8sClient):
            async def request(self, method: str, path: str, **kwargs: Any) -> _FakeResponse:
                if method.upper() == "DELETE" and path.endswith("/pod-inflight"):
                    in_flight_started.set()
                    await in_flight_release.wait()
                return await super().request(method, path, **kwargs)

        stub = _SelectiveSlowClient(
            delete_responses=[_FakeResponse(202, {"status": {"phase": "Running"}})]
        )
        mgr = console_app.QuarantineManager(
            k8s_client_factory=lambda: stub,
            pod_registry=reg,
            clock=lambda: mono[0],
            sleep_fn=_no_sleep,
            max_retained=3,
        )

        # Start an active in_flight UID first (oldest entry in events_by_uid!)
        inflight_task = asyncio.create_task(
            mgr.quarantine_pod(
                pod_name="pod-inflight",
                pod_uid="uid-inflight",
                trigger_rule="Test",
                received_mono=300.0,
            )
        )
        await in_flight_started.wait()
        self.assertIn("uid-inflight", mgr.in_flight_uids)

        # Complete 3 more UIDs (total 4 > max_retained=3) -> must evict oldest COMPLETED ("uid-c1"), NOT "uid-inflight"
        for idx in (1, 2, 3):
            mono[0] += 1.0
            await mgr.quarantine_pod(
                pod_name=f"pod-c{idx}",
                pod_uid=f"uid-c{idx}",
                trigger_rule="Test",
                received_mono=mono[0] - 0.1,
            )

        self.assertIn("uid-inflight", mgr.in_flight_uids)
        self.assertIn("uid-inflight", mgr.events_by_uid)
        self.assertIn("uid-inflight", mgr.forensic_snapshots)
        self.assertNotIn("uid-c1", mgr.events_by_uid)
        self.assertNotIn("uid-c1", mgr.completed_outcomes)
        self.assertNotIn("uid-c1", mgr.forensic_snapshots)
        self.assertEqual(len(mgr.events_by_uid), 3)
        self.assertEqual(len(mgr.forensic_snapshots), 3)
        self.assertEqual(len(mgr.events), 3)

        # Release the in-flight task cleanly
        in_flight_release.set()
        ev_inf = await inflight_task
        self.assertEqual(ev_inf["state"], "delete_accepted")
        self.assertNotIn("uid-inflight", mgr.in_flight_uids)
        self.assertLessEqual(len(mgr.events_by_uid), 3)
        self.assertLessEqual(len(mgr.forensic_snapshots), 3)


if __name__ == "__main__":
    unittest.main()
