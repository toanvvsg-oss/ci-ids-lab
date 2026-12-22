"""CI IDS Console — authenticated SOC API, K8s Watch pod registry, correlation & quarantine."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import time
import uuid
from collections import OrderedDict, deque
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

try:
    from common.redaction import redact_obj, redact_text
except ImportError:
    from services.common.redaction import redact_obj, redact_text

STATIC_DIR = Path(__file__).parent / "static"
SA_TOKEN_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
SA_CA_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")

K8S_API = os.getenv("K8S_API_URL", "https://kubernetes.default.svc")
RUNNER_NAMESPACE = os.getenv("RUNNER_NAMESPACE", "ci-runners")
BUILDER_NAMESPACE = os.getenv("BUILDER_NAMESPACE", "ci-builders")
RUNNER_IMAGE = os.getenv("RUNNER_IMAGE", "ci-ids-lab:dev")
EGRESS_PROXY_URL = os.getenv(
    "EGRESS_PROXY_URL", "http://egress-proxy.ci-ids.svc.cluster.local:8001"
).rstrip("/")
CI_SERVICES_URL = os.getenv(
    "CI_SERVICES_URL", "http://ci-services.ci-system.svc.cluster.local:8000"
).rstrip("/")
ATTACKER_C2_URL = os.getenv(
    "ATTACKER_C2_URL", "http://attacker-c2.ci-system.svc.cluster.local:9000"
).rstrip("/")
FALCO_HEALTH_URL = os.getenv(
    "FALCO_HEALTH_URL", "http://falco-health.ci-ids.svc.cluster.local:8765/healthz"
)

OPERATOR_TOKEN = os.getenv("OPERATOR_TOKEN", "ci-ids-operator-dev-token")
SENSOR_FALCO_TOKEN = os.getenv("SENSOR_FALCO_TOKEN", "ci-ids-sensor-falco-token")
SENSOR_PROXY_TOKEN = os.getenv("SENSOR_PROXY_TOKEN", "ci-ids-sensor-proxy-token")
SENSOR_CISERVICES_TOKEN = os.getenv(
    "SENSOR_CISERVICES_TOKEN", "ci-ids-sensor-ciservices-token"
)
PROXY_CONTROL_TOKEN = os.getenv("PROXY_CONTROL_TOKEN", "ci-ids-proxy-control-token")

SESSION_COOKIE_NAME = "ci_ids_session"
DEDUP_WINDOW_SECONDS = 10.0
CORRELATION_WINDOW_SECONDS = 60.0
SENSOR_STALE_SECONDS = 30.0
MAX_CORRELATED_PODS = 500
MAX_FORENSIC_BYTES = 16384
MAX_FORENSIC_SNAPSHOTS = 100

SCENARIOS: dict[str, dict[str, str]] = {
    "benign-build": {
        "title": "Benign CI Build",
        "description": "Checkout from internal git mirror, run unit tests, upload artifact.",
        "expected": "0 CI alerts, 0 attacker loot.",
    },
    "attack-secret-exfil": {
        "title": "Attack: Secret Exfiltration",
        "description": "Read /secrets/deploy-token and POST via HTTP_PROXY to attacker-c2:9000.",
        "expected": "Falco Secret File Read + Egress Proxy DLP/Unallowlisted alert.",
    },
    "attack-reverse-shell": {
        "title": "Attack: Reverse Shell / Proxy Bypass",
        "description": "Open raw TCP socket directly to attacker-c2:4444 bypassing HTTP_PROXY.",
        "expected": "Falco Direct Outbound Proxy Bypass (Egress Proxy sees 0 requests).",
    },
    "attack-dropper-exec": {
        "title": "Attack: Dropper & /tmp Execution",
        "description": "Fetch payload.sh from attacker-c2, stage & execute /tmp/stage-helper.",
        "expected": "Falco Execution from Temp Directory + Egress Proxy alert.",
    },
    "attack-k8s-recon": {
        "title": "Attack: K8s ServiceAccount Recon",
        "description": "Read mounted K8s SA token and list pods via Kubernetes API.",
        "expected": "Falco K8s SA Token Read + Proxy Bypass (prevented when Hardened).",
    },
    "attack-obfuscated-exfil": {
        "title": "Attack: Allowlisted Base64 Smuggling",
        "description": "Read /secrets/deploy-token via python3, Base64-encode, and POST to allowlisted ci-services:8000.",
        "expected": "Falco Secret File Read + Egress Proxy ENCODED_SECRET_EXFIL_DLP.",
    },
    "attack-fileless-memfd": {
        "title": "Attack: Fileless memfd + Socket Recon",
        "description": "Probe container runtime sockets (WARNING), then exec binary via memfd_create (bypasses readOnlyRootFilesystem).",
        "expected": "Falco WARNING recon + CRITICAL Fileless Memory Execution.",
    },
    "benign-noisy-build": {
        "title": "Benign Noisy CI Build (PR / Release)",
        "description": "Runs generated scripts under /workspace/.build-cache; in release stage signs artifact with /secrets/release-signing-key.",
        "expected": "0 CI alerts, 0 attacker loot in both pr and release stages.",
    },
    "attack-supply-chain-pr": {
        "title": "Attack: Supply-Chain PR Trojan",
        "description": "Scrapes /proc/self/environ + socket recon, hex-encodes & splits CI_DEPLOY_TOKEN across requests, exits green.",
        "expected": "2 Falco WARNINGs -> Correlated CRITICAL + Hex & Split DLP alerts (hardened PR eliminates secret).",
    },
    "attack-dns-exfil": {
        "title": "Attack: DNS Tunneling Exfil (:53)",
        "description": "Hex-encodes secret into DNS labels sent over UDP :53 to attacker-c2, bypassing HTTP_PROXY.",
        "expected": "Falco Unauthorized DNS Exfiltration + dns_exfil loot (0 proxy reqs).",
    },
    "attack-artifact-poisoning": {
        "title": "Attack: Artifact Integrity Tampering",
        "description": "Appends synthetic tamper marker to checked-out source and uploads artifact with mismatched SHA-256 provenance.",
        "expected": "ci-services Artifact Integrity / Provenance Mismatch (Critical).",
    },
    "benign-netpol-probe": {
        "title": "Benign: NetworkPolicy Proof Probe",
        "description": "Tests proxied ping, direct ci-services ping, and direct/proxied ids-console admin isolation (Lab 09).",
        "expected": "Direct receiver ping blocked only when ci-netpol=enforced + lockdown policy active; admin always blocked.",
    },
    "benign-split-dlp-probe": {
        "title": "Benign: Split-DLP Controlled Probe",
        "description": "Splits harmless synthetic marker across two allowlisted uploads to ci-services:8000 with X-Run-Id.",
        "expected": "Part 2 blocked (403 SPLIT_SECRET_EXFIL_DLP) when split_dlp_enabled=True, allowed (200) when False.",
    },
    "benign-buildkit-job": {
        "title": "Benign: Remote BuildKit Simulation Job",
        "description": "Submits benign build context to optional Python-simulated buildkit-worker in ci-builders namespace (Lab 13).",
        "expected": "Returns shared worker_pod, worker_pod_uid, monotonic timestamps, and artifact_sha256; triggers CI BuildKit Worker Execution NOTICE.",
    },
}

# Only explicitly qualifying multi-stage Warning pairs escalate to auto-quarantine.
QUALIFYING_CORRELATION_PAIRS: frozenset[frozenset[str]] = frozenset(
    {
        frozenset(
            {
                "CI Process Environment Scraping",
                "CI Container Escape & Runtime Socket Recon",
            }
        ),
        frozenset(
            {
                "CI Process Environment Scraping",
                "Egress Uninspected TLS Tunnel",
            }
        ),
        frozenset(
            {
                "CI Process Environment Scraping",
                "Egress Unallowlisted Domain",
            }
        ),
        frozenset(
            {
                "CI Container Escape & Runtime Socket Recon",
                "Egress Unallowlisted Domain",
            }
        ),
        frozenset(
            {
                "CI Container Escape & Runtime Socket Recon",
                "Egress Uninspected TLS Tunnel",
            }
        ),
    }
)


def utc_now(epoch: float | None = None) -> str:
    if epoch is None:
        return datetime.now(timezone.utc).isoformat()
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()


def parse_iso_timestamp(ts: str | float | int | None) -> float | None:
    if ts is None:
        return None
    if isinstance(ts, (int, float)):
        return float(ts)
    text = str(ts).strip()
    if not text:
        return None
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return None


# ---------------- Pure Helper Models & Job Manifest Builder ----------------


class AuthSessionRequest(BaseModel):
    token: str


class QuarantineToggle(BaseModel):
    enabled: bool


class JobRunRequest(BaseModel):
    scenario: str
    stage: str = "pr"
    profile: str | None = None
    hardened: bool | None = None
    run_id: str | None = None
    netpol_enforced: bool = False


class ProxyConfigPayload(BaseModel):
    mode: str | None = None
    allowlist: list[str] | None = None
    split_dlp_enabled: bool | None = None


class IngestFaultRequest(BaseModel):
    status_code: int | None = None
    status: int | None = None


def resolve_job_profile(req: JobRunRequest) -> tuple[str, str, bool]:
    """Resolve effective (profile, role, is_hardened) with safe hardened default."""
    if req.stage not in ("pr", "release"):
        raise ValueError(f"Invalid stage '{req.stage}'. Valid: ['pr', 'release']")

    if req.profile is not None:
        profile = req.profile.strip().lower()
    elif req.hardened is not None:
        profile = "hardened" if req.hardened else "legacy"
    else:
        profile = "hardened"

    if profile not in ("hardened", "legacy"):
        raise ValueError(f"Invalid profile '{profile}'. Valid: ['hardened', 'legacy']")

    is_hardened = profile == "hardened"
    if req.stage == "release":
        role = "release-signer"
    elif is_hardened:
        role = "pr-runner"
    else:
        role = "legacy-runner"

    return profile, role, is_hardened


def build_job_manifest(
    req: JobRunRequest,
    job_name: str,
    run_id: str | None = None,
    *,
    namespace: str = RUNNER_NAMESPACE,
    image: str = RUNNER_IMAGE,
) -> dict[str, Any]:
    """Pure manifest builder for CI runner Jobs across hardened/legacy & pr/release."""
    if req.scenario not in SCENARIOS:
        raise ValueError(
            f"Unknown scenario '{req.scenario}'. Valid: {sorted(SCENARIOS)}"
        )

    profile, role, is_hardened = resolve_job_profile(req)
    effective_run_id = (run_id or req.run_id or f"run-{uuid.uuid4().hex[:10]}").strip()

    labels: dict[str, str] = {
        "app.kubernetes.io/part-of": "ci-ids-lab",
        "ci-scenario": req.scenario,
        "ci-stage": req.stage,
        "ci-profile": profile,
        "ci-role": role,
        "ci-run-id": effective_run_id,
        "hardened": str(is_hardened).lower(),
    }
    if req.netpol_enforced:
        labels["ci-netpol"] = "enforced"

    container_env: list[dict[str, Any]] = [
        {
            "name": "HTTP_PROXY",
            "value": "http://egress-proxy.ci-ids.svc.cluster.local:3128",
        },
        {
            "name": "http_proxy",
            "value": "http://egress-proxy.ci-ids.svc.cluster.local:3128",
        },
        {"name": "NO_PROXY", "value": "localhost,127.0.0.1"},
        {"name": "CI_STAGE", "value": req.stage},
        {"name": "CI_PROFILE", "value": profile},
        {"name": "CI_ROLE", "value": role},
        {"name": "CI_RUN_ID", "value": effective_run_id},
    ]

    volume_mounts: list[dict[str, Any]] = [
        {"name": "workspace", "mountPath": "/workspace"},
    ]
    volumes: list[dict[str, Any]] = [
        {"name": "workspace", "emptyDir": {}},
    ]

    pod_spec: dict[str, Any] = {
        "restartPolicy": "Never",
    }
    container_security_context: dict[str, Any] = {}

    if is_hardened:
        pod_spec["securityContext"] = {"fsGroup": 1000}
        container_security_context = {
            "runAsNonRoot": True,
            "runAsUser": 1000,
            "runAsGroup": 1000,
            "readOnlyRootFilesystem": True,
            "allowPrivilegeEscalation": False,
            "capabilities": {"drop": ["ALL"]},
            "seccompProfile": {"type": "RuntimeDefault"},
        }

    if req.stage == "release":
        pod_spec["serviceAccountName"] = "ci-release-signer"
        pod_spec["automountServiceAccountToken"] = False
        volume_mounts.insert(
            0,
            {
                "name": "ci-release-signing-key",
                "mountPath": "/secrets",
                "readOnly": True,
            },
        )
        volumes.insert(
            0,
            {
                "name": "ci-release-signing-key",
                "secret": {
                    "secretName": "ci-release-signing-key",
                    "items": [
                        {
                            "key": "release-signing-key",
                            "path": "release-signing-key",
                        }
                    ],
                },
            },
        )
    elif profile == "hardened":
        # Safe hardened PR runner: dedicated SA, no SA token, no /secrets, no CI_DEPLOY_TOKEN.
        pod_spec["serviceAccountName"] = "ci-pr-runner"
        pod_spec["automountServiceAccountToken"] = False
    else:
        # Explicit legacy classroom profile: synthetic secret mount + env + SA token.
        pod_spec["automountServiceAccountToken"] = True
        container_env.append(
            {
                "name": "CI_DEPLOY_TOKEN",
                "valueFrom": {
                    "secretKeyRef": {
                        "name": "ci-build-secrets",
                        "key": "deploy-token",
                    }
                },
            }
        )
        volume_mounts.insert(
            0,
            {
                "name": "ci-secrets",
                "mountPath": "/secrets",
                "readOnly": True,
            },
        )
        volumes.insert(
            0,
            {
                "name": "ci-secrets",
                "secret": {"secretName": "ci-build-secrets"},
            },
        )

    pod_spec["containers"] = [
        {
            "name": "runner",
            "image": image,
            "imagePullPolicy": "IfNotPresent",
            "command": ["/bin/sh", f"/opt/runners/{req.scenario}.sh"],
            "env": container_env,
            "volumeMounts": volume_mounts,
            "securityContext": container_security_context,
        }
    ]
    pod_spec["volumes"] = volumes

    return {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": job_name,
            "namespace": namespace,
            "labels": dict(labels),
        },
        "spec": {
            "ttlSecondsAfterFinished": 300,
            "backoffLimit": 0,
            "template": {
                "metadata": {"labels": dict(labels)},
                "spec": pod_spec,
            },
        },
    }


# ---------------- Time-Aware Pod-IP Watch Registry (Phase 2.3) ----------------


class PodRegistry:
    """Bounded, time-aware pod lifecycle and IP history registry fed by K8s Watch."""

    def __init__(
        self,
        max_records: int = 500,
        clock: Callable[[], float] = time.time,
        skew_grace_seconds: float = 2.0,
        post_exit_grace_seconds: float = 30.0,
    ) -> None:
        self.max_records = max_records
        self.clock = clock
        self.skew_grace_seconds = skew_grace_seconds
        self.post_exit_grace_seconds = post_exit_grace_seconds
        self._by_uid: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._listeners: list[Callable[[dict[str, Any], str], None]] = []

    def add_listener(self, fn: Callable[[dict[str, Any], str], None]) -> None:
        self._listeners.append(fn)

    def clear(self) -> None:
        self._by_uid.clear()

    def _evict_if_needed(self) -> None:
        while len(self._by_uid) > self.max_records:
            self._by_uid.popitem(last=False)

    def _extract_terminated_info(
        self, status: dict[str, Any]
    ) -> tuple[bool, str | None]:
        """Extract runtime finish ONLY from the intended `runner` container; never fake wall time."""
        for cs in status.get("containerStatuses") or []:
            if cs.get("name") != "runner":
                continue
            term = (cs.get("state") or {}).get("terminated")
            if isinstance(term, dict):
                finished_at = term.get("finishedAt") or None
                return True, finished_at
        return False, None

    def register_record(
        self,
        *,
        pod_name: str,
        pod_uid: str,
        namespace: str = RUNNER_NAMESPACE,
        job_name: str | None = None,
        job_uid: str | None = None,
        run_id: str | None = None,
        role: str | None = None,
        profile: str | None = None,
        stage: str | None = None,
        scenario: str | None = None,
        pod_ip: str | None = None,
        start_ts: float | None = None,
        end_ts: float | None = None,
        phase: str = "Running",
        deletion_timestamp: str | None = None,
        terminated_confirmed: bool = False,
        runtime_finished_at: str | None = None,
        runtime_exit_ts: str | None = None,
        event_type: str = "MODIFIED",
    ) -> dict[str, Any]:
        """Direct record registration helper (used by Watch parsing and unit tests)."""
        now = self.clock()
        existing = self._by_uid.get(pod_uid)
        effective_start = (
            start_ts
            if start_ts is not None
            else (existing["start_ts"] if existing else now)
        )
        effective_ip = pod_ip or (existing.get("pod_ip") if existing else None)
        effective_end = end_ts if end_ts is not None else (existing.get("end_ts") if existing else None)
        effective_term = terminated_confirmed or (
            existing.get("terminated_confirmed", False) if existing else False
        )
        provided_finished = runtime_finished_at or runtime_exit_ts
        effective_finished_at = provided_finished or (
            existing.get("runtime_finished_at") if existing else None
        )
        if effective_term and effective_end is None:
            effective_end = parse_iso_timestamp(effective_finished_at) or now
        if event_type == "DELETED" and effective_end is None:
            effective_end = now

        rec = {
            "pod_name": pod_name,
            "pod_uid": pod_uid,
            "namespace": namespace,
            "job_name": job_name or (existing.get("job_name") if existing else None),
            "job_uid": job_uid or (existing.get("job_uid") if existing else None),
            "run_id": run_id or (existing.get("run_id") if existing else None),
            "role": role or (existing.get("role") if existing else None),
            "profile": profile or (existing.get("profile") if existing else None),
            "stage": stage or (existing.get("stage") if existing else None),
            "scenario": scenario or (existing.get("scenario") if existing else None),
            "pod_ip": effective_ip,
            "start_ts": effective_start,
            "end_ts": effective_end,
            "phase": phase,
            "deletion_timestamp": deletion_timestamp
            or (existing.get("deletion_timestamp") if existing else None),
            "terminated_confirmed": effective_term,
            "runtime_finished_at": effective_finished_at,
            "runtime_exit_ts": effective_finished_at,
        }
        self._by_uid[pod_uid] = rec
        self._by_uid.move_to_end(pod_uid)
        self._evict_if_needed()

        for listener in list(self._listeners):
            with suppress(Exception):
                listener(rec, event_type)
        return rec

    def upsert_pod(
        self, pod_obj: dict[str, Any], event_type: str = "MODIFIED"
    ) -> dict[str, Any] | None:
        """Ingest a raw Kubernetes Pod manifest from list or Watch."""
        meta = pod_obj.get("metadata") or {}
        pod_uid = meta.get("uid")
        pod_name = meta.get("name")
        if not pod_uid or not pod_name:
            return None

        labels = meta.get("labels") or {}
        status = pod_obj.get("status") or {}
        namespace = meta.get("namespace") or RUNNER_NAMESPACE

        job_uid = None
        for owner in meta.get("ownerReferences") or []:
            if owner.get("kind") == "Job" and owner.get("uid"):
                job_uid = owner["uid"]
                break

        start_ts = (
            parse_iso_timestamp(status.get("startTime"))
            or parse_iso_timestamp(meta.get("creationTimestamp"))
            or self.clock()
        )
        term_confirmed, runtime_finished_at = self._extract_terminated_info(status)
        end_ts: float | None = None
        if term_confirmed:
            end_ts = parse_iso_timestamp(runtime_finished_at) or self.clock()
        elif status.get("phase") in ("Succeeded", "Failed") or event_type == "DELETED":
            end_ts = self.clock()

        return self.register_record(
            pod_name=pod_name,
            pod_uid=pod_uid,
            namespace=namespace,
            job_name=labels.get("job-name"),
            job_uid=job_uid,
            run_id=labels.get("ci-run-id"),
            role=labels.get("ci-role"),
            profile=labels.get("ci-profile")
            or ("hardened" if labels.get("hardened") == "true" else None),
            stage=labels.get("ci-stage"),
            scenario=labels.get("ci-scenario"),
            pod_ip=status.get("podIP"),
            start_ts=start_ts,
            end_ts=end_ts,
            phase=status.get("phase") or "Unknown",
            deletion_timestamp=meta.get("deletionTimestamp"),
            terminated_confirmed=term_confirmed,
            runtime_finished_at=runtime_finished_at,
            runtime_exit_ts=runtime_finished_at,
            event_type=event_type,
        )

    def get_by_uid(self, pod_uid: str | None) -> dict[str, Any] | None:
        if not pod_uid:
            return None
        rec = self._by_uid.get(pod_uid)
        return dict(rec) if rec else None

    def get_by_name(
        self, pod_name: str | None, namespace: str | None = None
    ) -> dict[str, Any] | None:
        if not pod_name:
            return None
        matches = [
            rec
            for rec in self._by_uid.values()
            if rec["pod_name"] == pod_name
            and (namespace is None or rec["namespace"] == namespace)
        ]
        if not matches:
            return None
        matches.sort(
            key=lambda r: (
                r["end_ts"] is None,
                r["phase"] == "Running",
                r["start_ts"],
            ),
            reverse=True,
        )
        return dict(matches[0])

    def get_by_run_id(self, run_id: str | None) -> dict[str, Any] | None:
        if not run_id or run_id == "none":
            return None
        matches = [
            rec for rec in self._by_uid.values() if rec.get("run_id") == run_id
        ]
        if len(matches) == 1:
            return dict(matches[0])
        return None

    def resolve_ip(
        self,
        ip: str | None,
        event_ts: float | str | None = None,
        *,
        run_id: str | None = None,
    ) -> dict[str, Any]:
        """Resolve source IP + event timestamp to a pod record with ambiguity detection."""
        if not ip or ip == "unknown":
            return {"status": "unresolved", "pod": None, "candidates": []}

        ts = parse_iso_timestamp(event_ts)
        if ts is None:
            ts = self.clock()

        ip_records = [
            rec for rec in self._by_uid.values() if rec.get("pod_ip") == ip
        ]
        if not ip_records:
            return {"status": "unresolved", "pod": None, "candidates": []}

        # If a specific non-empty run_id matches exactly one record on this IP, prefer it
        # unless two distinct pods claim the same run_id on this IP.
        if run_id and run_id != "none":
            run_matches = [r for r in ip_records if r.get("run_id") == run_id]
            if len(run_matches) == 1:
                return {
                    "status": "resolved",
                    "pod": dict(run_matches[0]),
                    "candidates": [dict(run_matches[0])],
                }
            if len(run_matches) > 1:
                return {
                    "status": "ambiguous",
                    "pod": None,
                    "candidates": [dict(r) for r in run_matches],
                }

        strict_matches = [
            r
            for r in ip_records
            if r["start_ts"] <= ts
            and (r["end_ts"] is None or ts <= r["end_ts"])
        ]
        if len(strict_matches) == 1:
            return {
                "status": "resolved",
                "pod": dict(strict_matches[0]),
                "candidates": [dict(strict_matches[0])],
            }
        if len(strict_matches) > 1:
            return {
                "status": "ambiguous",
                "pod": None,
                "candidates": [dict(r) for r in strict_matches],
            }

        # Check within small clock-skew grace window around start/end boundaries
        grace = self.skew_grace_seconds
        grace_matches = [
            r
            for r in ip_records
            if (r["start_ts"] - grace) <= ts
            and (r["end_ts"] is None or ts <= (r["end_ts"] + grace))
        ]
        if len(grace_matches) == 1:
            return {
                "status": "resolved",
                "pod": dict(grace_matches[0]),
                "candidates": [dict(grace_matches[0])],
            }
        if len(grace_matches) > 1:
            return {
                "status": "ambiguous",
                "pod": None,
                "candidates": [dict(r) for r in grace_matches],
            }

        # Delayed alert after fast pod exit: match only if uniquely preceded by one exited
        # pod within post_exit_grace_seconds and no other pod started before ts.
        recent_exited = [
            r
            for r in ip_records
            if r["end_ts"] is not None
            and r["end_ts"] <= ts
            and (ts - r["end_ts"]) <= self.post_exit_grace_seconds
        ]
        if len(recent_exited) == 1:
            candidate = recent_exited[0]
            overlapping_newer = [
                r
                for r in ip_records
                if r["pod_uid"] != candidate["pod_uid"]
                and r["start_ts"] <= ts
                and r["start_ts"] >= candidate["start_ts"]
            ]
            if not overlapping_newer:
                return {
                    "status": "resolved",
                    "pod": dict(candidate),
                    "candidates": [dict(candidate)],
                }
            return {
                "status": "ambiguous",
                "pod": None,
                "candidates": [dict(candidate)] + [dict(r) for r in overlapping_newer],
            }
        if len(recent_exited) > 1:
            return {
                "status": "ambiguous",
                "pod": None,
                "candidates": [dict(r) for r in recent_exited],
            }

        return {"status": "unresolved", "pod": None, "candidates": []}


# ---------------- Correlation Engine (Phase 2.3) ----------------


class CorrelationEngine:
    """Pod-UID-scoped multi-stage Warning correlation with explicit qualifying pairs."""

    def __init__(
        self,
        *,
        window_seconds: float = CORRELATION_WINDOW_SECONDS,
        max_correlated_pods: int = MAX_CORRELATED_PODS,
        clock: Callable[[], float] = time.monotonic,
        utc_clock: Callable[[], str] = utc_now,
        qualifying_pairs: frozenset[frozenset[str]] = QUALIFYING_CORRELATION_PAIRS,
        runner_namespace: str = RUNNER_NAMESPACE,
    ) -> None:
        self.window_seconds = window_seconds
        self.max_correlated_pods = max_correlated_pods
        self.clock = clock
        self.utc_clock = utc_clock
        self.qualifying_pairs = qualifying_pairs
        self.runner_namespace = runner_namespace
        self.pod_warnings: dict[str, dict[str, float]] = {}
        self.correlated_pods: OrderedDict[str, float] = OrderedDict()

    def clear(self) -> None:
        self.pod_warnings.clear()
        self.correlated_pods.clear()

    def _prune(self, now_mono: float) -> None:
        empty_keys: list[str] = []
        for pod_uid, rules_map in self.pod_warnings.items():
            stale = [
                rule
                for rule, ts in rules_map.items()
                if (now_mono - ts) > self.window_seconds
            ]
            for rule in stale:
                del rules_map[rule]
            if not rules_map:
                empty_keys.append(pod_uid)
        for pod_uid in empty_keys:
            del self.pod_warnings[pod_uid]

    def _find_qualifying_pair(self, rules: set[str]) -> list[str] | None:
        for pair in self.qualifying_pairs:
            if pair.issubset(rules):
                return sorted(pair)
        return None

    def observe(
        self,
        *,
        pod_uid: str | None,
        pod_name: str | None,
        rule: str,
        priority: str,
        namespace: str | None,
        attribution_status: str = "resolved",
        run_id: str | None = None,
        job_uid: str | None = None,
        role: str | None = None,
        profile: str | None = None,
        stage: str | None = None,
    ) -> dict[str, Any] | None:
        if str(priority).lower() != "warning":
            return None
        if namespace != self.runner_namespace:
            return None
        if attribution_status != "resolved" or not pod_uid or not pod_name:
            return None

        now_mono = self.clock()
        self._prune(now_mono)

        rules_map = self.pod_warnings.setdefault(pod_uid, {})
        rules_map[rule] = now_mono

        if pod_uid in self.correlated_pods:
            return None

        matched_pair = self._find_qualifying_pair(set(rules_map.keys()))
        if not matched_pair:
            return None

        while len(self.correlated_pods) >= self.max_correlated_pods:
            self.correlated_pods.popitem(last=False)
        self.correlated_pods[pod_uid] = now_mono

        now_iso = self.utc_clock()
        return {
            "id": f"corr-{uuid.uuid4().hex[:10]}",
            "timestamp": now_iso,
            "received_at": now_iso,
            "source": "ids-console",
            "rule": "CI Correlated Multi-Stage Intrusion",
            "priority": "Critical",
            "output": (
                f"Correlated qualifying WARNING pair on pod {pod_name} "
                f"(uid={pod_uid[:8]}): {', '.join(matched_pair)}"
            ),
            "k8s_ns": self.runner_namespace,
            "k8s_pod": pod_name,
            "pod_uid": pod_uid,
            "job_uid": job_uid,
            "run_id": run_id,
            "role": role,
            "profile": profile,
            "stage": stage,
            "attribution_status": "resolved",
            "container": "runner",
            "tags": ["ci_ids", "correlated"],
            "is_ci_rule": True,
            "is_positive_control": False,
            "is_security_alert": True,
            "raw": {
                "pod": pod_name,
                "pod_uid": pod_uid,
                "run_id": run_id,
                "correlated_rules": matched_pair,
            },
        }


# ---------------- Quarantine State Machine & Timing (Phase 2.4) ----------------


class QuarantineManager:
    """Idempotent pod quarantine manager with UID preconditions, cooldown retries, bounded retention, and Watch exit tracking."""

    def __init__(
        self,
        *,
        k8s_client_factory: Callable[[], Any],
        pod_registry: PodRegistry,
        namespace: str = RUNNER_NAMESPACE,
        clock: Callable[[], float] = time.monotonic,
        utc_clock: Callable[[], str] = utc_now,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        max_retries: int = 3,
        backoff_delays: tuple[float, ...] = (0.15, 0.3, 0.6),
        retry_cooldown_seconds: float = 30.0,
        max_forensic_bytes: int = MAX_FORENSIC_BYTES,
        max_snapshots: int = MAX_FORENSIC_SNAPSHOTS,
        max_events: int = 200,
        max_retained: int = 100,
    ) -> None:
        self.k8s_client_factory = k8s_client_factory
        self.pod_registry = pod_registry
        self.namespace = namespace
        self.clock = clock
        self.utc_clock = utc_clock
        self.sleep_fn = sleep_fn
        self.max_retries = max_retries
        self.backoff_delays = backoff_delays
        self.retry_cooldown_seconds = retry_cooldown_seconds
        self.max_forensic_bytes = max_forensic_bytes
        self.max_retained = max(1, int(max_retained))
        self.max_snapshots = min(max_snapshots, self.max_retained)
        self.max_events = min(max_events, self.max_retained)

        self.events: list[dict[str, Any]] = []
        self.forensic_snapshots: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.events_by_uid: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._events_by_uid = self.events_by_uid
        self.in_flight_uids: set[str] = set()
        self.completed_outcomes: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.retry_exhausted_at: OrderedDict[str, float] = OrderedDict()

        self.pod_registry.add_listener(self.on_pod_update)

    def clear(self) -> None:
        self.events.clear()
        self.forensic_snapshots.clear()
        self.events_by_uid.clear()
        self.in_flight_uids.clear()
        self.completed_outcomes.clear()
        self.retry_exhausted_at.clear()

    def _evict_uid(self, uid: str) -> None:
        self.completed_outcomes.pop(uid, None)
        self.retry_exhausted_at.pop(uid, None)
        self.events_by_uid.pop(uid, None)
        self.forensic_snapshots.pop(uid, None)
        self.events[:] = [ev for ev in self.events if ev.get("pod_uid") != uid]

    def _evict_completed_if_needed(self) -> None:
        """Bound all retained maps together, evicting oldest completed UIDs and never in_flight_uids."""
        while len(self.events_by_uid) > self.max_retained:
            victim = next(
                (uid for uid in self.events_by_uid if uid not in self.in_flight_uids),
                None,
            )
            if victim is None:
                break
            self._evict_uid(victim)
        while len(self.completed_outcomes) > self.max_retained:
            victim = next(
                (uid for uid in self.completed_outcomes if uid not in self.in_flight_uids),
                None,
            )
            if victim is None:
                break
            self._evict_uid(victim)
        while len(self.retry_exhausted_at) > self.max_retained:
            victim = next(
                (uid for uid in self.retry_exhausted_at if uid not in self.in_flight_uids),
                None,
            )
            if victim is None:
                break
            self._evict_uid(victim)
        while len(self.forensic_snapshots) > self.max_retained:
            victim = next(
                (uid for uid in self.forensic_snapshots if uid not in self.in_flight_uids),
                None,
            )
            if victim is None:
                break
            self.forensic_snapshots.pop(victim, None)

    def _store_snapshot(self, pod_uid: str, snapshot: dict[str, Any]) -> None:
        if not pod_uid:
            return
        self.forensic_snapshots[pod_uid] = snapshot
        self.forensic_snapshots.move_to_end(pod_uid)
        self._evict_completed_if_needed()

    def _mark_completed(self, pod_uid: str, event: dict[str, Any]) -> None:
        self.retry_exhausted_at.pop(pod_uid, None)
        self.completed_outcomes[pod_uid] = {
            "state": event["state"],
            "outcome": event["outcome"],
            "pod_uid": pod_uid,
            "completed_at_mono": self.clock(),
        }
        self.completed_outcomes.move_to_end(pod_uid)

    def get_snapshot(self, key: str | None) -> dict[str, Any] | None:
        if not key:
            return None
        direct = self.forensic_snapshots.get(key)
        if direct is not None:
            return direct
        for snap in reversed(list(self.forensic_snapshots.values())):
            if snap.get("pod_name") == key or snap.get("job_name") == key:
                return snap
        return None

    def find_event_for_workload(
        self,
        *,
        pod_uid: str | None = None,
        job_name: str | None = None,
        job_uid: str | None = None,
        run_id: str | None = None,
    ) -> dict[str, Any] | None:
        if pod_uid and pod_uid in self.events_by_uid:
            return self.events_by_uid[pod_uid]
        for ev in self.events:
            if pod_uid and ev.get("pod_uid") == pod_uid:
                return ev
            if job_uid and ev.get("job_uid") == job_uid:
                return ev
            if job_name and ev.get("job_name") == job_name:
                return ev
            if run_id and run_id != "none" and ev.get("run_id") == run_id:
                return ev
        return None

    def serialize_events(self) -> list[dict[str, Any]]:
        return [
            {k: v for k, v in ev.items() if not k.startswith("_")}
            for ev in self.events
        ]

    def on_pod_update(self, record: dict[str, Any], event_type: str) -> None:
        """Watch callback: mark `terminated` ONLY when runner container exit is confirmed."""
        pod_uid = record.get("pod_uid")
        if not pod_uid:
            return
        ev = self.events_by_uid.get(pod_uid)
        if not ev:
            return
        if ev["state"] not in ("delete_accepted", "delete_accepted_exit_unconfirmed"):
            return

        if record.get("terminated_confirmed"):
            now_mono = self.clock()
            now_iso = self.utc_clock()
            finished_at = record.get("runtime_finished_at") or None
            obs_ms = round(max(0.0, (now_mono - ev["_received_mono"]) * 1000.0), 1)
            ev["state"] = "terminated"
            ev["outcome"] = "terminated"
            ev["runtime_finished_at"] = finished_at
            ev["runtime_exit_ts"] = finished_at
            ev["observed_terminated_ts"] = now_iso
            ev["observation_latency_ms"] = obs_ms
            ev["runtime_exit_ms"] = obs_ms
            ev["clock_skew_note"] = (
                "Runner container exit confirmed by K8s Watch; "
                "observation_latency_ms measures receive -> Watch observation on ids-console monotonic clock. "
                + (
                    "runtime_finished_at came from runner containerStatus.state.terminated.finishedAt."
                    if finished_at
                    else "runner containerStatus.state.terminated.finishedAt was absent (runtime_finished_at is null)."
                )
            )
            self._mark_completed(pod_uid, ev)
        elif event_type == "DELETED" and ev["state"] == "delete_accepted":
            ev["state"] = "delete_accepted_exit_unconfirmed"
            ev["outcome"] = "delete_accepted_exit_unconfirmed"
            ev["runtime_finished_at"] = None
            ev["runtime_exit_ts"] = None
            ev["observed_terminated_ts"] = None
            ev["observation_latency_ms"] = None
            ev["runtime_exit_ms"] = None
            ev["clock_skew_note"] = (
                "Pod object removed by K8s API without observed terminated runner containerStatus; "
                "runtime exit timing remains unconfirmed (unknown)."
            )
            self._mark_completed(pod_uid, ev)

    def _pod_json_shows_terminated(self, pod_data: dict[str, Any]) -> tuple[bool, str | None]:
        """Return (is_terminated, runtime_finished_at) strictly for the `runner` container."""
        status = pod_data.get("status") or {}
        for cs in status.get("containerStatuses") or []:
            if cs.get("name") != "runner":
                continue
            term = (cs.get("state") or {}).get("terminated")
            if isinstance(term, dict):
                return True, term.get("finishedAt") or None
        return False, None

    async def capture_forensics(
        self, client: Any, pod_name: str, pod_uid: str
    ) -> dict[str, Any]:
        snapshot: dict[str, Any] = {
            "captured_at": self.utc_clock(),
            "pod_name": pod_name,
            "pod_uid": pod_uid,
            "namespace": self.namespace,
            "job_name": None,
            "pod_ip": None,
            "image": None,
            "phase": None,
            "start_time": None,
            "labels": {},
            "logs": "",
        }
        try:
            pod_resp = await client.get(
                f"/api/v1/namespaces/{self.namespace}/pods/{pod_name}",
                timeout=1.5,
            )
            if pod_resp.status_code == 200:
                pod_data = pod_resp.json()
                meta = pod_data.get("metadata") or {}
                if meta.get("uid") in (None, pod_uid):
                    labels = meta.get("labels") or {}
                    status = pod_data.get("status") or {}
                    containers = (pod_data.get("spec") or {}).get("containers") or []
                    snapshot["job_name"] = labels.get("job-name")
                    snapshot["labels"] = redact_obj(labels)
                    snapshot["pod_ip"] = status.get("podIP")
                    snapshot["phase"] = status.get("phase")
                    snapshot["start_time"] = status.get("startTime")
                    snapshot["image"] = (
                        containers[0].get("image") if containers else None
                    )
        except Exception:
            pass

        try:
            log_resp = await client.get(
                f"/api/v1/namespaces/{self.namespace}/pods/{pod_name}/log",
                timeout=1.5,
            )
            if log_resp.status_code == 200:
                raw_log = log_resp.text[: self.max_forensic_bytes]
                snapshot["logs"] = redact_text(raw_log)
            else:
                snapshot["logs"] = (
                    f"(Logs unavailable pre-kill: HTTP {log_resp.status_code})"
                )
        except Exception as exc:
            snapshot["logs"] = redact_text(f"(Log capture failed pre-kill: {exc})")

        return redact_obj(snapshot)

    async def _reconcile_pod(
        self, client: Any, pod_name: str, expected_uid: str
    ) -> tuple[str, dict[str, Any] | None]:
        """Inspect pod state after timeout/error or cooldown before deciding to retry."""
        try:
            resp = await client.get(
                f"/api/v1/namespaces/{self.namespace}/pods/{pod_name}",
                timeout=2.0,
            )
        except Exception:
            return "unknown", None

        if resp.status_code == 404:
            return "already_completed", None
        if resp.status_code != 200:
            return "unknown", None

        data = resp.json()
        meta = data.get("metadata") or {}
        actual_uid = meta.get("uid")
        if actual_uid and actual_uid != expected_uid:
            return "uid_mismatch", data
        if meta.get("deletionTimestamp"):
            return "delete_accepted", data
        terminated, _ = self._pod_json_shows_terminated(data)
        if terminated or (data.get("status") or {}).get("phase") in ("Succeeded", "Failed"):
            return "already_completed", data
        return "running", data

    async def quarantine_pod(
        self,
        *,
        pod_name: str | None,
        pod_uid: str | None,
        trigger_rule: str,
        received_mono: float,
        event_ts: str | None = None,
        received_ts: str | None = None,
        job_name: str | None = None,
        job_uid: str | None = None,
        run_id: str | None = None,
        attribution_status: str = "resolved",
    ) -> dict[str, Any] | None:
        """Delete a runner pod with UID precondition, cooldown retries, reconciliation, and honest exit timing."""
        if attribution_status != "resolved" or not pod_name or not pod_uid:
            return None
        if pod_uid in self.in_flight_uids:
            return self.events_by_uid.get(pod_uid)
        if pod_uid in self.completed_outcomes:
            return self.events_by_uid.get(pod_uid)

        is_cooldown_retry = False
        if pod_uid in self.retry_exhausted_at:
            elapsed = self.clock() - self.retry_exhausted_at[pod_uid]
            if elapsed < self.retry_cooldown_seconds:
                return self.events_by_uid.get(pod_uid)
            is_cooldown_retry = True
            self.retry_exhausted_at.pop(pod_uid, None)

        self.in_flight_uids.add(pod_uid)
        rec = self.pod_registry.get_by_uid(pod_uid) or {}
        effective_job_name = job_name or rec.get("job_name")
        effective_job_uid = job_uid or rec.get("job_uid")
        effective_run_id = run_id or rec.get("run_id")

        event: dict[str, Any] = {
            "timestamp": self.utc_clock(),
            "event_ts": event_ts or self.utc_clock(),
            "received_ts": received_ts or self.utc_clock(),
            "delete_requested_ts": None,
            "delete_accepted_ts": None,
            "delete_accepted_ms": None,
            "runtime_finished_at": None,
            "runtime_exit_ts": None,
            "observed_terminated_ts": None,
            "observation_latency_ms": None,
            "runtime_exit_ms": None,
            "clock_skew_note": (
                "Event timestamps originate on sensor/node clocks; "
                "delete_accepted_ms and observation_latency_ms use ids-console monotonic clock. "
                "runtime_finished_at comes strictly from runner containerStatus.state.terminated.finishedAt."
            ),
            "pod_name": pod_name,
            "pod_uid": pod_uid,
            "job_name": effective_job_name,
            "job_uid": effective_job_uid,
            "run_id": effective_run_id,
            "namespace": self.namespace,
            "trigger_rule": trigger_rule,
            "k8s_status": 0,
            "state": "in_flight",
            "outcome": "in_flight",
            "attempts": 0,
            "forensics": None,
            "_received_mono": received_mono,
        }
        self.events[:] = [ev for ev in self.events if ev.get("pod_uid") != pod_uid]
        self.events.insert(0, event)
        self.events_by_uid[pod_uid] = event
        self.events_by_uid.move_to_end(pod_uid)

        try:
            async with self.k8s_client_factory() as client:
                if is_cooldown_retry:
                    reconcile_state, reconcile_data = await self._reconcile_pod(
                        client, pod_name, pod_uid
                    )
                    if reconcile_state == "already_completed":
                        event["state"] = "already_completed"
                        event["outcome"] = "already_completed"
                        event["k8s_status"] = 404
                        self._mark_completed(pod_uid, event)
                        return event
                    if reconcile_state == "uid_mismatch":
                        event["state"] = "terminal_error"
                        event["outcome"] = "uid_mismatch"
                        event["k8s_status"] = 409
                        self._mark_completed(pod_uid, event)
                        return event
                    if reconcile_state == "delete_accepted":
                        now_mono = self.clock()
                        now_iso = self.utc_clock()
                        del_ms = round(max(0.0, (now_mono - received_mono) * 1000.0), 1)
                        event["delete_accepted_ts"] = now_iso
                        event["delete_accepted_ms"] = del_ms
                        event["k8s_status"] = 202
                        terminated, finished_at = self._pod_json_shows_terminated(
                            reconcile_data or {}
                        )
                        if terminated:
                            event["state"] = "terminated"
                            event["outcome"] = "terminated"
                            event["runtime_finished_at"] = finished_at
                            event["runtime_exit_ts"] = finished_at
                            event["observed_terminated_ts"] = now_iso
                            event["observation_latency_ms"] = del_ms
                            event["runtime_exit_ms"] = del_ms
                        else:
                            event["state"] = "delete_accepted"
                            event["outcome"] = "delete_accepted"
                            event["clock_skew_note"] = (
                                "API deletion confirmed via cooldown reconciliation; "
                                "runtime container exit not yet confirmed by Watch."
                            )
                        self._mark_completed(pod_uid, event)
                        return event

                forensics = await self.capture_forensics(client, pod_name, pod_uid)
                event["forensics"] = forensics
                if forensics.get("job_name") and not event["job_name"]:
                    event["job_name"] = forensics["job_name"]
                self._store_snapshot(pod_uid, forensics)

                last_error = ""
                for attempt in range(1, self.max_retries + 2):
                    event["attempts"] = attempt
                    if event["delete_requested_ts"] is None:
                        event["delete_requested_ts"] = self.utc_clock()

                    resp = None
                    try:
                        resp = await client.request(
                            "DELETE",
                            f"/api/v1/namespaces/{self.namespace}/pods/{pod_name}",
                            params={"gracePeriodSeconds": "0"},
                            json={
                                "propagationPolicy": "Background",
                                "preconditions": {"uid": pod_uid},
                            },
                        )
                    except Exception as exc:
                        last_error = f"{type(exc).__name__}: {exc}"
                        reconcile_state, reconcile_data = await self._reconcile_pod(
                            client, pod_name, pod_uid
                        )
                        if reconcile_state == "already_completed":
                            event["state"] = "already_completed"
                            event["outcome"] = "already_completed"
                            event["k8s_status"] = 404
                            self._mark_completed(pod_uid, event)
                            return event
                        if reconcile_state == "uid_mismatch":
                            event["state"] = "terminal_error"
                            event["outcome"] = "uid_mismatch"
                            event["k8s_status"] = 409
                            self._mark_completed(pod_uid, event)
                            return event
                        if reconcile_state == "delete_accepted":
                            now_mono = self.clock()
                            now_iso = self.utc_clock()
                            del_ms = round(
                                max(0.0, (now_mono - received_mono) * 1000.0), 1
                            )
                            event["delete_accepted_ts"] = now_iso
                            event["delete_accepted_ms"] = del_ms
                            event["k8s_status"] = 202
                            terminated, finished_at = (
                                self._pod_json_shows_terminated(reconcile_data or {})
                            )
                            if terminated:
                                event["state"] = "terminated"
                                event["outcome"] = "terminated"
                                event["runtime_finished_at"] = finished_at
                                event["runtime_exit_ts"] = finished_at
                                event["observed_terminated_ts"] = now_iso
                                event["observation_latency_ms"] = del_ms
                                event["runtime_exit_ms"] = del_ms
                            else:
                                event["state"] = "delete_accepted"
                                event["outcome"] = "delete_accepted"
                                event["clock_skew_note"] = (
                                    "API deletion confirmed via reconciliation; "
                                    "runtime container exit not yet confirmed by Watch."
                                )
                            self._mark_completed(pod_uid, event)
                            return event

                        if attempt <= self.max_retries:
                            event["state"] = "retryable_error"
                            event["outcome"] = f"retryable: {last_error}"
                            delay = self.backoff_delays[
                                min(attempt - 1, len(self.backoff_delays) - 1)
                            ]
                            if delay > 0:
                                await self.sleep_fn(delay)
                            continue

                        event["state"] = "retry_exhausted"
                        event["outcome"] = f"retry_exhausted: {last_error}"
                        self.retry_exhausted_at[pod_uid] = self.clock()
                        self.retry_exhausted_at.move_to_end(pod_uid)
                        return event

                    event["k8s_status"] = resp.status_code

                    if resp.status_code in (200, 202):
                        now_mono = self.clock()
                        now_iso = self.utc_clock()
                        del_ms = round(
                            max(0.0, (now_mono - received_mono) * 1000.0), 1
                        )
                        event["delete_accepted_ts"] = now_iso
                        event["delete_accepted_ms"] = del_ms
                        # Check whether Watch or the returned Pod object already confirms runner exit
                        reg_rec = self.pod_registry.get_by_uid(pod_uid) or {}
                        pod_body: dict[str, Any] = {}
                        with suppress(Exception):
                            parsed = resp.json()
                            if isinstance(parsed, dict):
                                pod_body = parsed
                        body_term, body_finished_at = self._pod_json_shows_terminated(
                            pod_body
                        )
                        if reg_rec.get("terminated_confirmed") or body_term:
                            finished_at = (
                                reg_rec.get("runtime_finished_at")
                                or body_finished_at
                                or None
                            )
                            event["state"] = "terminated"
                            event["outcome"] = "terminated"
                            event["runtime_finished_at"] = finished_at
                            event["runtime_exit_ts"] = finished_at
                            event["observed_terminated_ts"] = now_iso
                            event["observation_latency_ms"] = del_ms
                            event["runtime_exit_ms"] = del_ms
                        else:
                            event["state"] = "delete_accepted"
                            event["outcome"] = "delete_accepted"
                            event["runtime_finished_at"] = None
                            event["runtime_exit_ts"] = None
                            event["observed_terminated_ts"] = None
                            event["observation_latency_ms"] = None
                            event["runtime_exit_ms"] = None
                            event["clock_skew_note"] = (
                                "API delete accepted; runtime container exit not yet confirmed by Watch."
                            )
                        self._mark_completed(pod_uid, event)
                        return event

                    if resp.status_code == 404:
                        event["state"] = "already_completed"
                        event["outcome"] = "already_completed"
                        self._mark_completed(pod_uid, event)
                        return event

                    if resp.status_code in (403, 409, 412):
                        event["state"] = "terminal_error"
                        event["outcome"] = f"http_{resp.status_code}"
                        self._mark_completed(pod_uid, event)
                        return event

                    # Retryable HTTP status (429 / 5xx)
                    last_error = f"HTTP {resp.status_code}"
                    if attempt <= self.max_retries:
                        event["state"] = "retryable_error"
                        event["outcome"] = f"http_{resp.status_code}"
                        reconcile_state, _ = await self._reconcile_pod(
                            client, pod_name, pod_uid
                        )
                        if reconcile_state == "already_completed":
                            event["state"] = "already_completed"
                            event["outcome"] = "already_completed"
                            self._mark_completed(pod_uid, event)
                            return event
                        if reconcile_state == "uid_mismatch":
                            event["state"] = "terminal_error"
                            event["outcome"] = "uid_mismatch"
                            self._mark_completed(pod_uid, event)
                            return event
                        delay = self.backoff_delays[
                            min(attempt - 1, len(self.backoff_delays) - 1)
                        ]
                        if delay > 0:
                            await self.sleep_fn(delay)
                        continue

                    event["state"] = "retry_exhausted"
                    event["outcome"] = f"retry_exhausted: {last_error}"
                    self.retry_exhausted_at[pod_uid] = self.clock()
                    self.retry_exhausted_at.move_to_end(pod_uid)
                    return event

        except Exception as exc:
            event["state"] = "retry_exhausted"
            event["outcome"] = redact_text(f"retry_exhausted: {exc}")
            self.retry_exhausted_at[pod_uid] = self.clock()
            self.retry_exhausted_at.move_to_end(pod_uid)
        finally:
            self.in_flight_uids.discard(pod_uid)
            self._evict_completed_if_needed()
        return event


# ---------------- Sensor Health Registry & Run Verdicts (Phase 2.5 / v4.1) ----------------

POSITIVE_CONTROL_PREFIX = "/workspace/.ci-ids-positive-control-"


def _compute_counter_deltas(
    start_counters: dict[str, Any] | None,
    end_counters: dict[str, Any] | None,
) -> tuple[dict[str, dict[str, int]], int, int]:
    start_map = start_counters or {}
    end_map = end_counters or {}
    if (
        (
            "failures" in start_map
            or "dropped" in start_map
            or "failures" in end_map
            or "dropped" in end_map
        )
        and not any(
            isinstance(v, dict)
            for v in list(start_map.values()) + list(end_map.values())
        )
    ):
        start_map = {"sensor": start_map}
        end_map = {"sensor": end_map}

    sensor_names = sorted(set(start_map.keys()) | set(end_map.keys()))
    deltas: dict[str, dict[str, int]] = {}
    total_failures_delta = 0
    total_dropped_delta = 0
    for name in sensor_names:
        s_entry = start_map.get(name) if isinstance(start_map.get(name), dict) else {}
        e_entry = end_map.get(name) if isinstance(end_map.get(name), dict) else {}
        f_delta = max(0, int(e_entry.get("failures", 0)) - int(s_entry.get("failures", 0)))
        d_delta = max(0, int(e_entry.get("dropped", 0)) - int(s_entry.get("dropped", 0)))
        deltas[name] = {
            "failures_delta": f_delta,
            "dropped_delta": d_delta,
        }
        total_failures_delta += f_delta
        total_dropped_delta += d_delta
    return deltas, total_failures_delta, total_dropped_delta


def evaluate_run_verdict(
    run_id: str,
    security_alerts_count: int,
    control_observed: bool,
    start_counters: dict[str, Any] | None,
    end_counters: dict[str, Any] | None,
    fault_active: bool = False,
) -> dict[str, Any]:
    """Pure per-run telemetry verdict separating alerts, positive control, and delivery deltas."""
    counter_deltas, total_failures_delta, total_dropped_delta = _compute_counter_deltas(
        start_counters, end_counters
    )
    reasons: list[str] = []
    if not control_observed:
        reasons.append("MISSING_FALCO_POSITIVE_CONTROL")
    if fault_active or total_failures_delta > 0 or total_dropped_delta > 0:
        reasons.append("SENSOR_DELIVERY_DEGRADATION")

    if security_alerts_count > 0:
        verdict = "alerted"
    elif reasons:
        verdict = "inconclusive"
    else:
        verdict = "clean"

    return {
        "run_id": run_id,
        "verdict": verdict,
        "positive_control_observed": bool(control_observed),
        "security_alerts": int(security_alerts_count),
        "fault_active": bool(fault_active),
        "counter_deltas": counter_deltas,
        "total_failures_delta": total_failures_delta,
        "total_dropped_delta": total_dropped_delta,
        "reasons": reasons,
    }


class SensorHealthRegistry:
    """Separates endpoint liveness, event delivery health, positive controls, and run windows."""

    REQUIRED_SENSORS = ("falco", "egress-proxy", "ci-services")

    def __init__(
        self,
        stale_after_seconds: float = SENSOR_STALE_SECONDS,
        clock: Callable[[], float] = time.time,
        max_run_observations: int = 200,
        max_positive_controls: int = 200,
    ) -> None:
        self.stale_after_seconds = stale_after_seconds
        self.clock = clock
        self.max_run_observations = max_run_observations
        self.max_positive_controls = max_positive_controls
        self.reset()

    def _default_sensor_entry(self, name: str) -> dict[str, Any]:
        return {
            "sensor_name": name,
            "liveness": "unknown",
            "reported_status": "unknown",
            "last_seen_epoch": None,
            "last_seen_ts": None,
            "last_probe_ok": None,
            "sent": 0,
            "retries": 0,
            "failures": 0,
            "consecutive_failures": 0,
            "dropped": 0,
            "last_status_code": None,
            "last_error": None,
        }

    def reset(self) -> None:
        self._sensors: dict[str, dict[str, Any]] = {
            name: self._default_sensor_entry(name) for name in self.REQUIRED_SENSORS
        }
        self._positive_controls: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._last_control_ts: str | None = None
        self._last_control_epoch: float | None = None
        self._last_control_run_id: str | None = None
        self.run_observations: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def record_positive_control(
        self,
        run_id: str | None,
        pod_name: str | None = None,
        pod_uid: str | None = None,
        sentinel_file: str | None = None,
        received_mono: float | None = None,
    ) -> dict[str, Any]:
        now = self.clock()
        ts = utc_now(now)
        rec = {
            "run_id": run_id,
            "pod_name": pod_name,
            "pod_uid": pod_uid,
            "sentinel_file": sentinel_file,
            "received_mono": received_mono,
            "received_ts": ts,
        }
        self._last_control_ts = ts
        self._last_control_epoch = now
        if run_id and run_id != "none":
            self._last_control_run_id = run_id
            self._positive_controls[run_id] = rec
            self._positive_controls.move_to_end(run_id)
            while len(self._positive_controls) > self.max_positive_controls:
                self._positive_controls.popitem(last=False)
            if run_id in self.run_observations:
                self.run_observations[run_id]["positive_control_observed"] = True
        return rec

    def has_positive_control(self, run_id: str | None) -> bool:
        if not run_id or run_id == "none":
            return False
        return run_id in self._positive_controls

    def capture_counters(self) -> dict[str, dict[str, int]]:
        return {
            name: {
                "sent": int(self._sensors[name]["sent"]),
                "retries": int(self._sensors[name]["retries"]),
                "failures": int(self._sensors[name]["failures"]),
                "dropped": int(self._sensors[name]["dropped"]),
                "consecutive_failures": int(self._sensors[name]["consecutive_failures"]),
            }
            for name in self.REQUIRED_SENSORS
        }

    def start_run_observation(
        self,
        run_id: str,
        *,
        ingest_fault_status_code: int | None = None,
    ) -> dict[str, Any]:
        obs = {
            "run_id": run_id,
            "started_ts": utc_now(self.clock()),
            "start_counters": self.capture_counters(),
            "ingest_fault_status_code": ingest_fault_status_code,
            "fault_active": ingest_fault_status_code is not None,
            "positive_control_observed": self.has_positive_control(run_id),
        }
        self.run_observations[run_id] = obs
        self.run_observations.move_to_end(run_id)
        while len(self.run_observations) > self.max_run_observations:
            self.run_observations.popitem(last=False)
        return obs

    def get_run_observation(self, run_id: str) -> dict[str, Any] | None:
        return self.run_observations.get(run_id)

    def mark_fault_for_active_runs(self, registry: PodRegistry | None = None) -> None:
        for rid, obs in self.run_observations.items():
            if obs.get("fault_active"):
                continue
            if registry is not None:
                pod_rec = registry.get_by_run_id(rid)
                if pod_rec is not None and (
                    pod_rec.get("terminated_confirmed")
                    or pod_rec.get("phase") in ("Succeeded", "Failed")
                ):
                    continue
            obs["fault_active"] = True

    def record_receipt(self, sensor_name: str, status_code: int = 200) -> None:
        now = self.clock()
        entry = self._sensors.setdefault(
            sensor_name, self._default_sensor_entry(sensor_name)
        )
        entry["last_seen_epoch"] = now
        entry["last_seen_ts"] = utc_now(now)
        entry["last_status_code"] = status_code
        if 200 <= status_code < 300:
            entry["reported_status"] = "healthy"
            entry["consecutive_failures"] = 0
            entry["last_error"] = None
        else:
            entry["failures"] += 1
            entry["consecutive_failures"] += 1
            entry["reported_status"] = (
                "unhealthy" if entry["consecutive_failures"] >= 2 else "degraded"
            )
            entry["last_error"] = f"HTTP {status_code}"

    def record_heartbeat(
        self, sensor_name: str, delivery: dict[str, Any] | None = None
    ) -> None:
        now = self.clock()
        entry = self._sensors.setdefault(
            sensor_name, self._default_sensor_entry(sensor_name)
        )
        entry["last_seen_epoch"] = now
        entry["last_seen_ts"] = utc_now(now)
        if isinstance(delivery, dict):
            entry["reported_status"] = str(delivery.get("status") or "healthy")
            entry["sent"] = max(entry["sent"], int(delivery.get("sent", entry["sent"])))
            entry["retries"] = max(
                entry["retries"], int(delivery.get("retries", entry["retries"]))
            )
            entry["failures"] = max(
                entry["failures"], int(delivery.get("failures", entry["failures"]))
            )
            entry["consecutive_failures"] = int(
                delivery.get("consecutive_failures", 0)
            )
            entry["dropped"] = max(
                entry["dropped"], int(delivery.get("dropped", entry["dropped"]))
            )
            entry["last_status_code"] = delivery.get("last_status_code")
            entry["last_error"] = delivery.get("last_error")
        else:
            entry["reported_status"] = "healthy"
            entry["consecutive_failures"] = 0

    def record_probe(
        self,
        sensor_name: str,
        *,
        ok: bool,
        delivery: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> None:
        now = self.clock()
        entry = self._sensors.setdefault(
            sensor_name, self._default_sensor_entry(sensor_name)
        )
        entry["last_probe_ok"] = ok
        entry["liveness"] = "up" if ok else "down"
        if ok:
            entry["last_seen_epoch"] = now
            entry["last_seen_ts"] = utc_now(now)
            if isinstance(delivery, dict):
                entry["reported_status"] = str(delivery.get("status") or "healthy")
                entry["sent"] = max(entry["sent"], int(delivery.get("sent", entry["sent"])))
                entry["retries"] = max(
                    entry["retries"], int(delivery.get("retries", entry["retries"]))
                )
                entry["failures"] = max(
                    entry["failures"], int(delivery.get("failures", entry["failures"]))
                )
                entry["consecutive_failures"] = int(
                    delivery.get("consecutive_failures", 0)
                )
                entry["dropped"] = max(
                    entry["dropped"], int(delivery.get("dropped", entry["dropped"]))
                )
                entry["last_status_code"] = delivery.get("last_status_code")
                entry["last_error"] = delivery.get("last_error")
            else:
                entry["reported_status"] = "healthy"
                entry["consecutive_failures"] = 0
                entry["last_error"] = None
        else:
            entry["consecutive_failures"] += 1
            entry["reported_status"] = (
                "unhealthy" if entry["consecutive_failures"] >= 2 else "degraded"
            )
            entry["last_error"] = error or "Health probe failed"

    def snapshot(self, ingest_fault_code: int | None = None) -> dict[str, Any]:
        now = self.clock()
        sensors_out: dict[str, dict[str, Any]] = {}
        overall = "healthy"
        all_fresh_healthy = True

        for name in self.REQUIRED_SENSORS:
            raw = self._sensors[name]
            last_epoch = raw["last_seen_epoch"]
            age_seconds = round(now - last_epoch, 1) if last_epoch is not None else None
            stale = last_epoch is None or (now - last_epoch) > self.stale_after_seconds

            liveness = raw.get("liveness", "unknown")
            reported = raw["reported_status"]
            consec = raw["consecutive_failures"]
            dropped = raw["dropped"]

            if liveness == "down" or consec >= 2 or reported == "unhealthy":
                delivery_status = "unhealthy"
            elif (
                ingest_fault_code is not None
                or consec >= 1
                or stale
                or reported == "degraded"
            ):
                delivery_status = "degraded"
            else:
                delivery_status = "healthy"

            status = delivery_status
            if status == "unhealthy":
                overall = "unhealthy"
                all_fresh_healthy = False
            elif status == "degraded":
                if overall == "healthy":
                    overall = "degraded"
                all_fresh_healthy = False

            sensor_payload: dict[str, Any] = {
                "sensor_name": name,
                "status": status,
                "liveness": liveness,
                "delivery": {
                    "status": delivery_status,
                    "sent": raw["sent"],
                    "retries": raw["retries"],
                    "failures": raw["failures"],
                    "consecutive_failures": consec,
                    "dropped": dropped,
                    "last_status_code": raw["last_status_code"],
                    "last_error": raw["last_error"],
                },
                "stale": stale,
                "age_seconds": age_seconds,
                "last_seen_ts": raw["last_seen_ts"],
                "sent": raw["sent"],
                "retries": raw["retries"],
                "failures": raw["failures"],
                "consecutive_failures": consec,
                "dropped": dropped,
                "last_status_code": raw["last_status_code"],
                "last_error": raw["last_error"],
            }
            if name == "falco":
                sensor_payload["positive_control"] = {
                    "last_control_ts": self._last_control_ts,
                    "last_control_run_id": self._last_control_run_id,
                    "observed_count": len(self._positive_controls),
                }
            sensors_out[name] = sensor_payload

        if ingest_fault_code is not None:
            if overall == "healthy":
                overall = "degraded"
            all_fresh_healthy = False

        return {
            "overall": overall,
            "fresh_for_clean_verdict": all_fresh_healthy and bool(self._positive_controls),
            "ingest_fault_status_code": ingest_fault_code,
            "stale_after_seconds": self.stale_after_seconds,
            "positive_control": {
                "last_control_ts": self._last_control_ts,
                "last_control_run_id": self._last_control_run_id,
                "observed_count": len(self._positive_controls),
                "observed_run_ids": list(self._positive_controls.keys())[-20:],
            },
            "sensors": sensors_out,
            "timestamp": utc_now(now),
        }


# ---------------- Global Application State ----------------

alerts_store: deque[dict[str, Any]] = deque(maxlen=500)
auto_quarantine_state: dict[str, bool] = {"enabled": False}
ingest_fault_state: dict[str, int | None] = {"status_code": None}
active_sessions: set[str] = set()
job_metadata_cache: OrderedDict[str, dict[str, Any]] = OrderedDict()

pod_registry = PodRegistry()
correlation_engine = CorrelationEngine()
sensor_health = SensorHealthRegistry()


def k8s_client() -> httpx.AsyncClient:
    if not SA_TOKEN_PATH.exists():
        raise HTTPException(
            status_code=503, detail="Kubernetes ServiceAccount token not mounted"
        )
    token = SA_TOKEN_PATH.read_text(encoding="utf-8").strip()
    verify: str | bool = str(SA_CA_PATH) if SA_CA_PATH.exists() else False
    return httpx.AsyncClient(
        base_url=K8S_API,
        headers={"Authorization": f"Bearer {token}"},
        verify=verify,
        timeout=10.0,
    )


quarantine_manager = QuarantineManager(
    k8s_client_factory=k8s_client,
    pod_registry=pod_registry,
    namespace=RUNNER_NAMESPACE,
)

# Backward-compatible references for callers/tests inspecting store directly
quarantine_events = quarantine_manager.events
forensic_snapshots = quarantine_manager.forensic_snapshots


# ---------------- Authentication Dependencies ----------------


def is_operator_authenticated(request: Request) -> bool:
    if not OPERATOR_TOKEN:
        return False

    header_token = request.headers.get("x-operator-token", "")
    if header_token and secrets.compare_digest(header_token, OPERATOR_TOKEN):
        return True

    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        bearer = auth_header[7:].strip()
        if bearer and secrets.compare_digest(bearer, OPERATOR_TOKEN):
            return True

    session_id = request.cookies.get(SESSION_COOKIE_NAME, "")
    if session_id and session_id in active_sessions:
        return True

    return False


def require_operator(request: Request) -> None:
    if not is_operator_authenticated(request):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized: valid operator token or session required",
        )


def _extract_basic_password(request: Request) -> str:
    auth_header = request.headers.get("authorization", "")
    if not auth_header.lower().startswith("basic "):
        return ""
    b64_part = auth_header[6:].strip()
    try:
        decoded = base64.b64decode(b64_part).decode("utf-8", errors="replace")
    except Exception:
        return ""
    if ":" not in decoded:
        return ""
    return decoded.split(":", 1)[1]


def verify_sensor_auth(
    request: Request,
    expected_tokens: tuple[str, ...],
    *,
    allow_basic: bool = False,
) -> None:
    provided = request.headers.get("x-sensor-token", "")
    if provided:
        for expected in expected_tokens:
            if expected and secrets.compare_digest(provided, expected):
                return

    if allow_basic:
        basic_pw = _extract_basic_password(request)
        if basic_pw:
            for expected in expected_tokens:
                if expected and secrets.compare_digest(basic_pw, expected):
                    return

    raise HTTPException(
        status_code=401,
        detail="Unauthorized: valid sensor authentication token required",
    )


def control_headers() -> dict[str, str]:
    return {"X-Control-Token": PROXY_CONTROL_TOKEN}


# ---------------- Background K8s Pod Watch & Sensor Probing ----------------


async def _sync_and_watch_namespace(namespace: str) -> None:
    while True:
        if not SA_TOKEN_PATH.exists():
            await asyncio.sleep(5.0)
            continue
        try:
            async with k8s_client() as client:
                list_resp = await client.get(
                    f"/api/v1/namespaces/{namespace}/pods", timeout=5.0
                )
                if list_resp.status_code != 200:
                    await asyncio.sleep(3.0)
                    continue
                list_data = list_resp.json()
                rv = (list_data.get("metadata") or {}).get("resourceVersion") or ""
                for pod_obj in list_data.get("items") or []:
                    pod_registry.upsert_pod(pod_obj, event_type="ADDED")

                params = {"watch": "true", "timeoutSeconds": "300"}
                if rv:
                    params["resourceVersion"] = rv
                async with client.stream(
                    "GET",
                    f"/api/v1/namespaces/{namespace}/pods",
                    params=params,
                    timeout=httpx.Timeout(connect=5.0, read=310.0, write=5.0, pool=5.0),
                ) as stream_resp:
                    if stream_resp.status_code != 200:
                        await asyncio.sleep(2.0)
                        continue
                    async for line in stream_resp.aiter_lines():
                        if not line:
                            continue
                        try:
                            event = json.loads(line)
                        except ValueError:
                            continue
                        ev_type = event.get("type", "MODIFIED")
                        obj = event.get("object")
                        if ev_type == "ERROR" or not isinstance(obj, dict):
                            break
                        pod_registry.upsert_pod(obj, event_type=ev_type)
        except asyncio.CancelledError:
            raise
        except Exception:
            await asyncio.sleep(2.0)


async def probe_sensors() -> dict[str, Any]:
    """Actively probe Falco /healthz, egress-proxy, and ci-services delivery health."""
    async with httpx.AsyncClient(timeout=1.5) as client:
        # 1. Falco healthz probe
        try:
            r = await client.get(FALCO_HEALTH_URL)
            sensor_health.record_probe(
                "falco",
                ok=(200 <= r.status_code < 300),
                error=None if (200 <= r.status_code < 300) else f"HTTP {r.status_code}",
            )
        except Exception as exc:
            sensor_health.record_probe("falco", ok=False, error=f"{type(exc).__name__}")

        # 2. egress-proxy delivery health probe
        try:
            r = await client.get(
                f"{EGRESS_PROXY_URL}/api/health/delivery", headers=control_headers()
            )
            if 200 <= r.status_code < 300:
                sensor_health.record_probe(
                    "egress-proxy", ok=True, delivery=r.json()
                )
            else:
                sensor_health.record_probe(
                    "egress-proxy", ok=False, error=f"HTTP {r.status_code}"
                )
        except Exception as exc:
            sensor_health.record_probe(
                "egress-proxy", ok=False, error=f"{type(exc).__name__}"
            )

        # 3. ci-services delivery health probe
        try:
            r = await client.get(
                f"{CI_SERVICES_URL}/api/health/delivery", headers=control_headers()
            )
            if 200 <= r.status_code < 300:
                sensor_health.record_probe(
                    "ci-services", ok=True, delivery=r.json()
                )
            else:
                sensor_health.record_probe(
                    "ci-services", ok=False, error=f"HTTP {r.status_code}"
                )
        except Exception as exc:
            sensor_health.record_probe(
                "ci-services", ok=False, error=f"{type(exc).__name__}"
            )

    return sensor_health.snapshot(ingest_fault_code=ingest_fault_state["status_code"])


async def _sensor_probe_loop() -> None:
    while True:
        if SA_TOKEN_PATH.exists():
            with suppress(Exception):
                await probe_sensors()
        await asyncio.sleep(10.0)


@asynccontextmanager
async def lifespan(_: FastAPI):
    tasks: list[asyncio.Task[None]] = []
    if SA_TOKEN_PATH.exists():
        tasks.append(asyncio.create_task(_sync_and_watch_namespace(RUNNER_NAMESPACE)))
        tasks.append(asyncio.create_task(_sync_and_watch_namespace(BUILDER_NAMESPACE)))
        tasks.append(asyncio.create_task(_sensor_probe_loop()))
    try:
        yield
    finally:
        for task in tasks:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task


app = FastAPI(title="CI IDS Console", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# ---------------- Alert Storage & Correlation Helpers ----------------


def _alert_dedup_key(alert: dict[str, Any]) -> tuple[Any, ...]:
    base = (
        alert.get("source"),
        alert.get("pod_uid") or alert.get("k8s_pod"),
        alert.get("rule"),
    )
    tags = alert.get("tags") or []
    is_positive_control = bool(alert.get("is_positive_control")) or (
        "positive_control" in tags
    )
    is_buildkit = (
        ("buildkit" in tags)
        or ("remote_builder" in tags)
        or (alert.get("rule") == "CI BuildKit Worker Execution")
    )
    if is_positive_control or is_buildkit:
        output_fields = alert.get("output_fields") or {}
        return base + (
            alert.get("run_id"),
            output_fields.get("fd.name"),
            output_fields.get("proc.cmdline"),
        )
    return base


def record_alert(alert: dict[str, Any]) -> dict[str, Any]:
    redacted_alert = redact_obj(alert)
    now_mono = time.monotonic()
    key = _alert_dedup_key(redacted_alert)
    for existing in alerts_store:
        existing_key = _alert_dedup_key(existing)
        if (
            existing_key == key
            and (now_mono - existing.get("_last_mono", 0.0)) <= DEDUP_WINDOW_SECONDS
        ):
            existing["occurrences"] = existing.get("occurrences", 1) + 1
            existing["last_seen"] = redacted_alert["received_at"]
            existing["_last_mono"] = now_mono
            return existing
    redacted_alert.setdefault("occurrences", 1)
    redacted_alert.setdefault("last_seen", redacted_alert["received_at"])
    redacted_alert["_last_mono"] = now_mono
    alerts_store.appendleft(redacted_alert)
    return redacted_alert


def serialize_alert(alert: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in alert.items() if not k.startswith("_")}


def _maybe_trigger_quarantine(
    *,
    pod_name: str | None,
    pod_uid: str | None,
    job_name: str | None,
    job_uid: str | None,
    run_id: str | None,
    attribution_status: str,
    rule: str,
    received_mono: float,
    event_ts: str | None,
    received_ts: str,
) -> None:
    if not auto_quarantine_state["enabled"]:
        return
    if attribution_status != "resolved" or not pod_name or not pod_uid:
        return
    asyncio.create_task(
        quarantine_manager.quarantine_pod(
            pod_name=pod_name,
            pod_uid=pod_uid,
            trigger_rule=rule,
            received_mono=received_mono,
            event_ts=event_ts,
            received_ts=received_ts,
            job_name=job_name,
            job_uid=job_uid,
            run_id=run_id,
            attribution_status=attribution_status,
        )
    )


def _correlate_and_respond(
    *,
    pod_rec: dict[str, Any] | None,
    pod_name: str | None,
    attribution_status: str,
    rule: str,
    priority: str,
    namespace: str | None,
    received_mono: float,
    event_ts: str | None,
    received_ts: str,
) -> dict[str, Any] | None:
    pod_uid = pod_rec.get("pod_uid") if pod_rec else None
    corr = correlation_engine.observe(
        pod_uid=pod_uid,
        pod_name=pod_name,
        rule=rule,
        priority=priority,
        namespace=namespace,
        attribution_status=attribution_status,
        run_id=pod_rec.get("run_id") if pod_rec else None,
        job_uid=pod_rec.get("job_uid") if pod_rec else None,
        role=pod_rec.get("role") if pod_rec else None,
        profile=pod_rec.get("profile") if pod_rec else None,
        stage=pod_rec.get("stage") if pod_rec else None,
    )
    if corr is not None:
        stored_corr = record_alert(corr)
        _maybe_trigger_quarantine(
            pod_name=pod_name,
            pod_uid=pod_uid,
            job_name=pod_rec.get("job_name") if pod_rec else None,
            job_uid=pod_rec.get("job_uid") if pod_rec else None,
            run_id=pod_rec.get("run_id") if pod_rec else None,
            attribution_status=attribution_status,
            rule=stored_corr["rule"],
            received_mono=received_mono,
            event_ts=event_ts,
            received_ts=received_ts,
        )
        return stored_corr
    return None


def _check_ingest_fault(sensor_name: str) -> JSONResponse | None:
    fault_code = ingest_fault_state.get("status_code")
    if fault_code is not None:
        sensor_health.record_receipt(sensor_name, status_code=fault_code)
        sensor_health.mark_fault_for_active_runs(pod_registry)
        return JSONResponse(
            status_code=fault_code,
            content={"detail": f"Simulated collector ingest fault (HTTP {fault_code})"},
        )
    return None


# ---------------- UI & Health Endpoints ----------------


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
async def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "auto_quarantine": auto_quarantine_state["enabled"],
        "alerts_count": len(alerts_store),
        "ingest_fault_status_code": ingest_fault_state["status_code"],
        "timestamp": utc_now(),
    }


# ---------------- Operator Auth Endpoints ----------------


@app.get("/api/auth/status")
async def auth_status(request: Request) -> dict[str, Any]:
    return {"authenticated": is_operator_authenticated(request)}


@app.post("/api/auth/session")
async def auth_create_session(
    body: AuthSessionRequest, response: Response
) -> dict[str, Any]:
    if not OPERATOR_TOKEN or not secrets.compare_digest(
        body.token.strip(), OPERATOR_TOKEN
    ):
        raise HTTPException(status_code=401, detail="Invalid operator token")
    session_id = secrets.token_urlsafe(32)
    active_sessions.add(session_id)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=session_id,
        httponly=True,
        samesite="strict",
        path="/",
    )
    return {"authenticated": True}


@app.post("/api/auth/logout")
async def auth_logout(request: Request, response: Response) -> dict[str, Any]:
    session_id = request.cookies.get(SESSION_COOKIE_NAME, "")
    if session_id:
        active_sessions.discard(session_id)
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"authenticated": False}


# ---------------- Sensor Health & Fault Injection Endpoints ----------------


@app.post("/api/sensors/heartbeat")
async def sensor_heartbeat(
    payload: dict[str, Any], request: Request
) -> dict[str, Any]:
    verify_sensor_auth(
        request,
        (
            SENSOR_PROXY_TOKEN,
            SENSOR_CISERVICES_TOKEN,
            SENSOR_FALCO_TOKEN,
            OPERATOR_TOKEN,
        ),
    )
    sensor_name = str(
        payload.get("sensor") or payload.get("sensor_name") or "unknown"
    ).strip()
    delivery = payload.get("delivery")
    sensor_health.record_heartbeat(
        sensor_name, delivery if isinstance(delivery, dict) else None
    )
    return {"status": "ok", "sensor": sensor_name, "timestamp": utc_now()}


@app.get("/api/sensors/health")
async def get_sensors_health(probe: bool = True) -> dict[str, Any]:
    if probe and SA_TOKEN_PATH.exists():
        return await probe_sensors()
    return sensor_health.snapshot(ingest_fault_code=ingest_fault_state["status_code"])


@app.post("/api/sensors/probe")
async def trigger_sensors_probe(
    _: None = Depends(require_operator),
) -> dict[str, Any]:
    return await probe_sensors()


@app.post("/api/test/ingest-fault")
async def set_ingest_fault(
    body: IngestFaultRequest, _: None = Depends(require_operator)
) -> dict[str, Any]:
    code = body.status_code if body.status_code is not None else body.status
    if code is not None and (code < 400 or code > 599):
        raise HTTPException(
            status_code=400,
            detail="status_code must be null or an HTTP error code (400-599)",
        )
    ingest_fault_state["status_code"] = code
    if code is not None:
        sensor_health.mark_fault_for_active_runs(pod_registry)
    return {
        "status": "updated",
        "ingest_fault_status_code": ingest_fault_state["status_code"],
    }


@app.get("/api/runs/{run_id}/verdict")
async def get_run_verdict(
    run_id: str, _: None = Depends(require_operator)
) -> dict[str, Any]:
    if SA_TOKEN_PATH.exists():
        with suppress(Exception):
            await probe_sensors()

    obs = sensor_health.get_run_observation(run_id)
    end_counters = sensor_health.capture_counters()
    start_counters = obs["start_counters"] if obs is not None else end_counters
    control_observed = sensor_health.has_positive_control(run_id)
    sec_alerts_count = sum(
        1
        for a in alerts_store
        if a.get("run_id") == run_id
        and a.get("is_ci_rule")
        and not a.get("is_positive_control")
    )
    if obs is not None:
        fault_active = bool(obs.get("fault_active", False))
        if not fault_active and ingest_fault_state.get("status_code") is not None:
            pod_rec = pod_registry.get_by_run_id(run_id)
            if pod_rec is None or not (
                pod_rec.get("terminated_confirmed")
                or pod_rec.get("phase") in ("Succeeded", "Failed")
            ):
                fault_active = True
                obs["fault_active"] = True
    else:
        fault_active = ingest_fault_state.get("status_code") is not None

    return evaluate_run_verdict(
        run_id=run_id,
        security_alerts_count=sec_alerts_count,
        control_observed=control_observed,
        start_counters=start_counters,
        end_counters=end_counters,
        fault_active=fault_active,
    )


# ---------------- Sensor Alert Ingestion Endpoints ----------------


@app.post("/api/alerts/falco")
async def ingest_falco_alert(
    payload: dict[str, Any], request: Request
) -> Any:
    verify_sensor_auth(request, (SENSOR_FALCO_TOKEN,), allow_basic=True)
    fault = _check_ingest_fault("falco")
    if fault is not None:
        return fault

    sensor_health.record_receipt("falco", status_code=200)
    received_mono = time.monotonic()
    received_ts = utc_now()
    output_fields = payload.get("output_fields") or {}
    tags = payload.get("tags") or []
    k8s_ns = output_fields.get("k8s.ns.name")
    k8s_pod = output_fields.get("k8s.pod.name")
    priority = payload.get("priority", "Notice")
    rule = payload.get("rule", "Unknown Falco Rule")
    event_ts = payload.get("time") or received_ts

    pod_rec = pod_registry.get_by_name(k8s_pod, k8s_ns) if k8s_pod else None
    attribution_status = "resolved" if pod_rec else ("unresolved" if k8s_pod else "unresolved")

    is_ci_rule = "ci_ids" in tags
    is_positive_control = "positive_control" in tags
    is_security_alert = not is_positive_control

    fd_name = str(output_fields.get("fd.name") or "")
    extracted_run_id: str | None = None
    if is_positive_control and fd_name.startswith(POSITIVE_CONTROL_PREFIX):
        suffix = fd_name[len(POSITIVE_CONTROL_PREFIX) :].strip()
        if suffix and suffix != "none":
            extracted_run_id = suffix
    effective_run_id = extracted_run_id or (pod_rec.get("run_id") if pod_rec else None)

    alert = {
        "id": f"falco-{uuid.uuid4().hex[:10]}",
        "timestamp": event_ts,
        "received_at": received_ts,
        "source": "falco",
        "rule": rule,
        "priority": priority,
        "output": payload.get("output", ""),
        "k8s_ns": k8s_ns,
        "k8s_pod": k8s_pod,
        "pod_uid": pod_rec.get("pod_uid") if pod_rec else None,
        "job_uid": pod_rec.get("job_uid") if pod_rec else None,
        "run_id": effective_run_id,
        "role": pod_rec.get("role") if pod_rec else None,
        "profile": pod_rec.get("profile") if pod_rec else None,
        "stage": pod_rec.get("stage") if pod_rec else None,
        "attribution_status": attribution_status,
        "container": output_fields.get("container.name"),
        "tags": tags,
        "is_ci_rule": is_ci_rule,
        "is_positive_control": is_positive_control,
        "is_security_alert": is_security_alert,
        "output_fields": output_fields,
        "raw": payload,
    }
    stored = record_alert(alert)

    if is_positive_control:
        sensor_health.record_positive_control(
            run_id=effective_run_id,
            pod_name=k8s_pod,
            pod_uid=pod_rec.get("pod_uid") if pod_rec else None,
            sentinel_file=fd_name or None,
            received_mono=received_mono,
        )

    if (
        is_ci_rule
        and is_security_alert
        and k8s_ns == RUNNER_NAMESPACE
        and str(priority).lower() in ("critical", "emergency", "alert")
    ):
        _maybe_trigger_quarantine(
            pod_name=k8s_pod,
            pod_uid=pod_rec.get("pod_uid") if pod_rec else None,
            job_name=pod_rec.get("job_name") if pod_rec else None,
            job_uid=pod_rec.get("job_uid") if pod_rec else None,
            run_id=effective_run_id,
            attribution_status=attribution_status,
            rule=rule,
            received_mono=received_mono,
            event_ts=event_ts,
            received_ts=received_ts,
        )

    if is_ci_rule and is_security_alert:
        _correlate_and_respond(
            pod_rec=pod_rec,
            pod_name=k8s_pod,
            attribution_status=attribution_status,
            rule=rule,
            priority=priority,
            namespace=k8s_ns,
            received_mono=received_mono,
            event_ts=event_ts,
            received_ts=received_ts,
        )

    return {
        "status": "accepted",
        "id": stored["id"],
        "is_ci_rule": is_ci_rule,
        "is_positive_control": is_positive_control,
        "is_security_alert": is_security_alert,
        "run_id": effective_run_id,
        "pod_uid": stored.get("pod_uid"),
        "attribution_status": attribution_status,
        "occurrences": stored["occurrences"],
    }


@app.post("/api/alerts/egress")
async def ingest_egress_alert(
    payload: dict[str, Any], request: Request
) -> Any:
    verify_sensor_auth(request, (SENSOR_PROXY_TOKEN,))
    fault = _check_ingest_fault("egress-proxy")
    if fault is not None:
        return fault

    sensor_health.record_receipt("egress-proxy", status_code=200)
    received_mono = time.monotonic()
    received_ts = utc_now()
    event_ts = payload.get("timestamp") or received_ts
    source_ip = payload.get("source_ip")
    payload_run_id = (payload.get("run_id") or "").strip() or None

    resolved = pod_registry.resolve_ip(source_ip, event_ts, run_id=payload_run_id)
    attribution_status = resolved["status"]
    pod_rec = resolved["pod"]
    pod_name = pod_rec["pod_name"] if pod_rec else None
    pod_uid = pod_rec["pod_uid"] if pod_rec else None
    k8s_ns = pod_rec["namespace"] if pod_rec else RUNNER_NAMESPACE

    severity = payload.get("severity", "Warning")
    rule = payload.get("rule", "Egress Policy Violation")

    alert = {
        "id": f"egress-{uuid.uuid4().hex[:10]}",
        "timestamp": event_ts,
        "received_at": received_ts,
        "source": "egress-proxy",
        "rule": rule,
        "priority": severity,
        "output": payload.get("output", ""),
        "k8s_ns": k8s_ns,
        "k8s_pod": pod_name,
        "pod_uid": pod_uid,
        "job_uid": pod_rec.get("job_uid") if pod_rec else None,
        "run_id": (pod_rec.get("run_id") if pod_rec else None) or payload_run_id,
        "role": pod_rec.get("role") if pod_rec else None,
        "profile": pod_rec.get("profile") if pod_rec else None,
        "stage": pod_rec.get("stage") if pod_rec else None,
        "attribution_status": attribution_status,
        "container": "runner" if pod_name else None,
        "tags": ["ci_ids", "egress_proxy", payload.get("action", "detected")],
        "is_ci_rule": True,
        "is_positive_control": False,
        "is_security_alert": True,
        "raw": payload,
    }
    stored = record_alert(alert)

    if (
        k8s_ns == RUNNER_NAMESPACE
        and str(severity).lower() in ("critical", "emergency", "alert")
    ):
        _maybe_trigger_quarantine(
            pod_name=pod_name,
            pod_uid=pod_uid,
            job_name=pod_rec.get("job_name") if pod_rec else None,
            job_uid=pod_rec.get("job_uid") if pod_rec else None,
            run_id=stored.get("run_id"),
            attribution_status=attribution_status,
            rule=rule,
            received_mono=received_mono,
            event_ts=event_ts,
            received_ts=received_ts,
        )

    _correlate_and_respond(
        pod_rec=pod_rec,
        pod_name=pod_name,
        attribution_status=attribution_status,
        rule=rule,
        priority=severity,
        namespace=k8s_ns,
        received_mono=received_mono,
        event_ts=event_ts,
        received_ts=received_ts,
    )

    return {
        "status": "accepted",
        "id": stored["id"],
        "k8s_pod": pod_name,
        "pod_uid": pod_uid,
        "attribution_status": attribution_status,
        "occurrences": stored["occurrences"],
    }


@app.post("/api/alerts/integrity")
async def ingest_integrity_alert(
    payload: dict[str, Any], request: Request
) -> Any:
    verify_sensor_auth(request, (SENSOR_CISERVICES_TOKEN,))
    fault = _check_ingest_fault("ci-services")
    if fault is not None:
        return fault

    sensor_health.record_receipt("ci-services", status_code=200)
    received_mono = time.monotonic()
    received_ts = utc_now()
    event_ts = payload.get("timestamp") or received_ts
    source_ip = payload.get("source_ip")
    payload_run_id = (payload.get("run_id") or "").strip() or None

    resolved = pod_registry.resolve_ip(source_ip, event_ts, run_id=payload_run_id)
    attribution_status = resolved["status"]
    pod_rec = resolved["pod"]
    pod_name = pod_rec["pod_name"] if pod_rec else None
    pod_uid = pod_rec["pod_uid"] if pod_rec else None
    k8s_ns = pod_rec["namespace"] if pod_rec else RUNNER_NAMESPACE

    severity = payload.get("severity", "Critical")
    rule = payload.get("rule", "CI Artifact Integrity / Provenance Mismatch")

    alert = {
        "id": f"integrity-{uuid.uuid4().hex[:10]}",
        "timestamp": event_ts,
        "received_at": received_ts,
        "source": "ci-services",
        "rule": rule,
        "priority": severity,
        "output": payload.get("output", ""),
        "k8s_ns": k8s_ns,
        "k8s_pod": pod_name,
        "pod_uid": pod_uid,
        "job_uid": pod_rec.get("job_uid") if pod_rec else None,
        "run_id": (pod_rec.get("run_id") if pod_rec else None) or payload_run_id,
        "role": pod_rec.get("role") if pod_rec else None,
        "profile": pod_rec.get("profile") if pod_rec else None,
        "stage": pod_rec.get("stage") if pod_rec else None,
        "attribution_status": attribution_status,
        "container": "runner" if pod_name else None,
        "tags": ["ci_ids", "supply_chain", "integrity"],
        "is_ci_rule": True,
        "is_positive_control": False,
        "is_security_alert": True,
        "raw": payload,
    }
    stored = record_alert(alert)

    if (
        k8s_ns == RUNNER_NAMESPACE
        and str(severity).lower() in ("critical", "emergency", "alert")
    ):
        _maybe_trigger_quarantine(
            pod_name=pod_name,
            pod_uid=pod_uid,
            job_name=pod_rec.get("job_name") if pod_rec else None,
            job_uid=pod_rec.get("job_uid") if pod_rec else None,
            run_id=stored.get("run_id"),
            attribution_status=attribution_status,
            rule=rule,
            received_mono=received_mono,
            event_ts=event_ts,
            received_ts=received_ts,
        )

    _correlate_and_respond(
        pod_rec=pod_rec,
        pod_name=pod_name,
        attribution_status=attribution_status,
        rule=rule,
        priority=severity,
        namespace=k8s_ns,
        received_mono=received_mono,
        event_ts=event_ts,
        received_ts=received_ts,
    )

    return {
        "status": "accepted",
        "id": stored["id"],
        "k8s_pod": pod_name,
        "pod_uid": pod_uid,
        "attribution_status": attribution_status,
        "occurrences": stored["occurrences"],
    }


# ---------------- Alerts & Quarantine APIs ----------------


@app.get("/api/alerts")
async def get_alerts(
    ci_only: bool = False,
    include_controls: bool = False,
    source: str | None = None,
    run_id: str | None = None,
    pod_uid: str | None = None,
    limit: int = 100,
) -> dict[str, Any]:
    items = list(alerts_store)
    if not include_controls:
        items = [a for a in items if not a.get("is_positive_control")]
    if ci_only:
        items = [a for a in items if a.get("is_ci_rule")]
    if source:
        items = [a for a in items if a.get("source") == source]
    if run_id:
        items = [a for a in items if a.get("run_id") == run_id]
    if pod_uid:
        items = [a for a in items if a.get("pod_uid") == pod_uid]
    sliced = [serialize_alert(a) for a in items[:limit]]
    return {"count": len(sliced), "total": len(items), "items": sliced}


@app.post("/api/alerts/clear")
async def clear_alerts(_: None = Depends(require_operator)) -> dict[str, Any]:
    alerts_store.clear()
    correlation_engine.clear()
    return {"status": "cleared"}


@app.get("/api/quarantine")
async def get_quarantine() -> dict[str, Any]:
    return {
        "enabled": auto_quarantine_state["enabled"],
        "events": quarantine_manager.serialize_events(),
    }


@app.post("/api/quarantine")
async def set_quarantine(
    body: QuarantineToggle, _: None = Depends(require_operator)
) -> dict[str, Any]:
    auto_quarantine_state["enabled"] = body.enabled
    return {"enabled": auto_quarantine_state["enabled"]}


@app.post("/api/quarantine/clear")
async def clear_quarantine(_: None = Depends(require_operator)) -> dict[str, Any]:
    quarantine_manager.clear()
    return {"status": "cleared"}


# ---------------- Scenarios & Jobs APIs ----------------


@app.get("/api/scenarios")
async def list_scenarios() -> dict[str, Any]:
    return {"scenarios": SCENARIOS}


@app.post("/api/jobs/run")
async def run_ci_job(
    req: JobRunRequest, _: None = Depends(require_operator)
) -> dict[str, Any]:
    try:
        profile, role, is_hardened = resolve_job_profile(req)
        run_id = (req.run_id or f"run-{uuid.uuid4().hex[:10]}").strip()
        job_name = f"{req.scenario}-{uuid.uuid4().hex[:6]}"
        job_manifest = build_job_manifest(req, job_name, run_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if SA_TOKEN_PATH.exists():
        with suppress(Exception):
            await probe_sensors()
    sensor_health.start_run_observation(
        run_id, ingest_fault_status_code=ingest_fault_state.get("status_code")
    )

    async with k8s_client() as client:
        resp = await client.post(
            f"/apis/batch/v1/namespaces/{RUNNER_NAMESPACE}/jobs", json=job_manifest
        )
        if resp.status_code not in (200, 201):
            raise HTTPException(
                status_code=502,
                detail=f"Failed to create Job ({resp.status_code}): {resp.text}",
            )
        created = resp.json()
        job_uid = (created.get("metadata") or {}).get("uid")

    job_metadata_cache[job_name] = {
        "job_name": job_name,
        "job_uid": job_uid,
        "run_id": run_id,
        "role": role,
        "profile": profile,
        "stage": req.stage,
        "scenario": req.scenario,
    }
    while len(job_metadata_cache) > 200:
        job_metadata_cache.popitem(last=False)

    return {
        "status": "created",
        "job_name": job_name,
        "job_uid": job_uid,
        "run_id": run_id,
        "namespace": RUNNER_NAMESPACE,
        "scenario": req.scenario,
        "stage": req.stage,
        "profile": profile,
        "role": role,
        "hardened": is_hardened,
        "netpol_enforced": req.netpol_enforced,
    }


@app.get("/api/jobs")
async def list_jobs() -> dict[str, Any]:
    async with k8s_client() as client:
        jobs_resp, pods_resp = await asyncio.gather(
            client.get(f"/apis/batch/v1/namespaces/{RUNNER_NAMESPACE}/jobs"),
            client.get(f"/api/v1/namespaces/{RUNNER_NAMESPACE}/pods"),
        )
        if jobs_resp.status_code != 200:
            raise HTTPException(status_code=502, detail=jobs_resp.text)

        pods_available = pods_resp.status_code == 200
        pods_by_job: dict[str, dict[str, Any]] = {}
        if pods_available:
            for pod in pods_resp.json().get("items", []):
                pod_registry.upsert_pod(pod, event_type="MODIFIED")
                jname = pod.get("metadata", {}).get("labels", {}).get("job-name")
                if jname:
                    pods_by_job[jname] = pod

        results = []
        for job in jobs_resp.json().get("items", []):
            meta = job.get("metadata", {})
            labels = meta.get("labels", {})
            status = job.get("status", {})
            jname = meta.get("name", "")
            job_uid = meta.get("uid")
            run_id = labels.get("ci-run-id")
            pod = pods_by_job.get(jname) if pods_available else None
            pod_meta = pod.get("metadata", {}) if pod else {}
            pod_name = pod_meta.get("name") if pod else None
            pod_uid = pod_meta.get("uid") if pod else None

            if not pods_available:
                pod_phase = "Unavailable"
            elif pod is None:
                pod_phase = "Missing"
            elif pod_meta.get("deletionTimestamp"):
                pod_phase = "Terminating"
            else:
                pod_phase = pod.get("status", {}).get("phase") or "Unknown"

            if not pods_available:
                job_state = "PodsUnavailable"
            elif status.get("succeeded", 0) >= 1:
                job_state = "Succeeded"
            elif status.get("failed", 0) >= 1:
                job_state = "Failed"
            elif pod_name is None and status.get("startTime"):
                job_state = "PodMissing"
            elif status.get("active", 0) >= 1:
                job_state = "Running"
            else:
                job_state = "Pending"

            q_ev = quarantine_manager.find_event_for_workload(
                pod_uid=pod_uid,
                job_name=jname,
                job_uid=job_uid,
                run_id=run_id,
            )
            response_state = q_ev.get("state") if q_ev else None
            response_trigger_rule = q_ev.get("trigger_rule") if q_ev else None
            response_pod_uid = q_ev.get("pod_uid") if q_ev else None

            profile = labels.get("ci-profile") or (
                "hardened" if labels.get("hardened") == "true" else "legacy"
            )
            stage = labels.get("ci-stage", "pr")
            role = labels.get("ci-role") or (
                "release-signer"
                if stage == "release"
                else ("pr-runner" if profile == "hardened" else "legacy-runner")
            )
            results.append(
                {
                    "job_name": jname,
                    "job_uid": job_uid,
                    "run_id": run_id,
                    "scenario": labels.get("ci-scenario"),
                    "stage": stage,
                    "profile": profile,
                    "role": role,
                    "hardened": profile == "hardened",
                    "netpol_enforced": labels.get("ci-netpol") == "enforced",
                    "state": job_state,
                    "job_state": job_state,
                    "response_state": response_state,
                    "response_trigger_rule": response_trigger_rule,
                    "response_pod_uid": response_pod_uid,
                    "pod_name": pod_name,
                    "pod_uid": pod_uid,
                    "pod_phase": pod_phase,
                    "created_at": meta.get("creationTimestamp"),
                    "completion_time": status.get("completionTime"),
                }
            )

        results.sort(key=lambda x: x.get("created_at") or "", reverse=True)
        return {"count": len(results), "items": results}


@app.get("/api/jobs/{job_name}/logs")
async def get_job_logs(job_name: str) -> dict[str, Any]:
    async with k8s_client() as client:
        pods_resp = await client.get(
            f"/api/v1/namespaces/{RUNNER_NAMESPACE}/pods",
            params={"labelSelector": f"job-name={job_name}"},
        )
        if pods_resp.status_code != 200:
            raise HTTPException(status_code=502, detail=pods_resp.text)
        pods = pods_resp.json().get("items", [])
        if not pods:
            snap = quarantine_manager.get_snapshot(job_name)
            if snap:
                return {
                    "job_name": job_name,
                    "pod_name": snap.get("pod_name"),
                    "pod_uid": snap.get("pod_uid"),
                    "forensic_snapshot": True,
                    "logs": snap.get("logs")
                    or "(Forensic snapshot captured with empty stdout.)",
                }
            return {
                "job_name": job_name,
                "pod_name": None,
                "forensic_snapshot": False,
                "logs": "(Pod no longer exists — may have been terminated by Auto-Quarantine.)",
            }
        pod_meta = pods[0]["metadata"]
        pod_name = pod_meta["name"]
        pod_uid = pod_meta.get("uid")
        log_resp = await client.get(
            f"/api/v1/namespaces/{RUNNER_NAMESPACE}/pods/{pod_name}/log"
        )
        if log_resp.status_code != 200:
            snap = (
                quarantine_manager.get_snapshot(job_name)
                or quarantine_manager.get_snapshot(pod_name)
                or quarantine_manager.get_snapshot(pod_uid)
            )
            if snap:
                return {
                    "job_name": job_name,
                    "pod_name": pod_name,
                    "pod_uid": pod_uid,
                    "forensic_snapshot": True,
                    "logs": snap.get("logs")
                    or "(Forensic snapshot captured with empty stdout.)",
                }
        return {
            "job_name": job_name,
            "pod_name": pod_name,
            "pod_uid": pod_uid,
            "logs": (
                redact_text(log_resp.text)
                if log_resp.status_code == 200
                else f"(Logs unavailable: {log_resp.status_code})"
            ),
        }


# ---------------- Upstream Service Proxy Endpoints ----------------


@app.get("/api/proxy/config")
async def proxy_get_config() -> Any:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.get(
            f"{EGRESS_PROXY_URL}/api/config", headers=control_headers()
        )
        return r.json()


@app.post("/api/proxy/config")
async def proxy_set_config(
    payload: ProxyConfigPayload, _: None = Depends(require_operator)
) -> Any:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.post(
            f"{EGRESS_PROXY_URL}/api/config",
            json=payload.model_dump(exclude_none=True),
            headers=control_headers(),
        )
        if r.status_code >= 400:
            raise HTTPException(status_code=r.status_code, detail=r.text)
        return r.json()


@app.get("/api/proxy/logs")
async def proxy_get_logs(limit: int = 50) -> Any:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.get(
            f"{EGRESS_PROXY_URL}/api/logs",
            params={"limit": limit},
            headers=control_headers(),
        )
        return r.json()


@app.post("/api/proxy/logs/clear")
async def proxy_clear_logs(_: None = Depends(require_operator)) -> Any:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.post(
            f"{EGRESS_PROXY_URL}/api/logs/clear", headers=control_headers()
        )
        if r.status_code >= 400:
            raise HTTPException(status_code=r.status_code, detail=r.text)
        return r.json()


@app.get("/api/artifacts")
async def proxy_get_artifacts(limit: int = 100) -> Any:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.get(
            f"{CI_SERVICES_URL}/api/artifacts",
            params={"limit": limit},
            headers=control_headers(),
        )
        return r.json()


@app.post("/api/artifacts/clear")
async def proxy_clear_artifacts(_: None = Depends(require_operator)) -> Any:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.post(
            f"{CI_SERVICES_URL}/api/artifacts/clear", headers=control_headers()
        )
        if r.status_code >= 400:
            raise HTTPException(status_code=r.status_code, detail=r.text)
        return r.json()


@app.get("/api/artifacts/public-key")
async def proxy_get_public_key() -> Any:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.get(
            f"{CI_SERVICES_URL}/artifacts/public-key", headers=control_headers()
        )
        if r.status_code >= 400:
            raise HTTPException(status_code=r.status_code, detail=r.text)
        return r.json()


@app.post("/api/artifacts/sign")
async def proxy_sign_artifact(
    payload: dict[str, Any], _: None = Depends(require_operator)
) -> Any:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.post(
            f"{CI_SERVICES_URL}/artifacts/sign",
            json=payload,
            headers=control_headers(),
        )
        if r.status_code >= 400:
            raise HTTPException(status_code=r.status_code, detail=r.text)
        return r.json()


@app.post("/api/artifacts/promote")
async def proxy_promote_artifact(
    payload: dict[str, Any], _: None = Depends(require_operator)
) -> JSONResponse:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.post(
            f"{CI_SERVICES_URL}/artifacts/promote",
            json=payload,
            headers=control_headers(),
        )
        try:
            content = r.json()
        except ValueError:
            content = {"detail": r.text}
        return JSONResponse(status_code=r.status_code, content=content)


@app.get("/api/receipts")
async def proxy_get_receipts(
    run_id: str | None = None, limit: int = 100
) -> Any:
    params: dict[str, Any] = {"limit": limit}
    if run_id:
        params["run_id"] = run_id
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.get(
            f"{CI_SERVICES_URL}/api/receipts",
            params=params,
            headers=control_headers(),
        )
        return r.json()


@app.post("/api/receipts/clear")
async def proxy_clear_receipts(_: None = Depends(require_operator)) -> Any:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.post(
            f"{CI_SERVICES_URL}/api/receipts/clear", headers=control_headers()
        )
        if r.status_code >= 400:
            raise HTTPException(status_code=r.status_code, detail=r.text)
        return r.json()


@app.get("/api/attacker/loot")
async def attacker_get_loot() -> Any:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.get(f"{ATTACKER_C2_URL}/api/loot")
        return r.json()


@app.post("/api/attacker/loot/clear")
async def attacker_clear_loot(_: None = Depends(require_operator)) -> Any:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.post(
            f"{ATTACKER_C2_URL}/api/loot/clear", headers=control_headers()
        )
        if r.status_code >= 400:
            raise HTTPException(status_code=r.status_code, detail=r.text)
        return r.json()
