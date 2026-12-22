import asyncio
import os
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

STATIC_DIR = Path(__file__).parent / "static"
SA_TOKEN_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
SA_CA_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
K8S_API = os.getenv("K8S_API_URL", "https://kubernetes.default.svc")
RUNNER_NAMESPACE = os.getenv("RUNNER_NAMESPACE", "ci-runners")
RUNNER_IMAGE = os.getenv("RUNNER_IMAGE", "ci-ids-lab:dev")
EGRESS_PROXY_URL = os.getenv(
    "EGRESS_PROXY_URL", "http://egress-proxy.ci-ids.svc.cluster.local:8001"
)
ATTACKER_C2_URL = os.getenv(
    "ATTACKER_C2_URL", "http://attacker-c2.ci-system.svc.cluster.local:9000"
)

SCENARIOS = {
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
        "description": "Runs generated scripts under /workspace/.build-cache; in release stage signs artifact with /secrets/deploy-token.",
        "expected": "0 CI alerts, 0 attacker loot in both pr and release stages.",
    },
    "attack-supply-chain-pr": {
        "title": "Attack: Supply-Chain PR Trojan",
        "description": "Scrapes /proc/self/environ + socket recon, hex-encodes & splits CI_DEPLOY_TOKEN across requests, exits green.",
        "expected": "2 Falco WARNINGs -> Correlated CRITICAL + Hex & Split DLP alerts.",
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
}

DEDUP_WINDOW_SECONDS = 10.0
CORRELATION_WINDOW_SECONDS = 60.0
MAX_CORRELATED_PODS = 500

alerts_store: deque[dict[str, Any]] = deque(maxlen=500)
quarantine_events: deque[dict[str, Any]] = deque(maxlen=200)
quarantined_pods: set[str] = set()
forensic_snapshots: dict[str, dict[str, Any]] = {}  # keyed by job_name and pod_name
auto_quarantine_state: dict[str, bool] = {"enabled": False}
pod_warnings: dict[str, dict[str, float]] = {}  # k8s_pod -> {rule: last_mono}
correlated_pods: dict[str, float] = {}  # k8s_pod -> escalated_mono (insertion-ordered, capped)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def k8s_client() -> httpx.AsyncClient:
    if not SA_TOKEN_PATH.exists():
        raise HTTPException(
            status_code=503, detail="Kubernetes ServiceAccount token not mounted"
        )
    token = SA_TOKEN_PATH.read_text().strip()
    verify: str | bool = str(SA_CA_PATH) if SA_CA_PATH.exists() else False
    return httpx.AsyncClient(
        base_url=K8S_API,
        headers={"Authorization": f"Bearer {token}"},
        verify=verify,
        timeout=10.0,
    )


async def resolve_pod_by_ip(source_ip: str | None) -> tuple[str | None, str | None]:
    if not source_ip or source_ip == "unknown":
        return None, None
    try:
        async with k8s_client() as client:
            resp = await client.get(f"/api/v1/namespaces/{RUNNER_NAMESPACE}/pods", timeout=2.0)
            if resp.status_code != 200:
                return None, None
            matches = [
                pod
                for pod in resp.json().get("items", [])
                if pod.get("status", {}).get("podIP") == source_ip
            ]
            if not matches:
                return None, None
            best = max(
                matches,
                key=lambda p: (
                    p.get("status", {}).get("phase") == "Running",
                    p.get("metadata", {}).get("creationTimestamp") or "",
                ),
            )
            meta = best.get("metadata", {})
            return meta.get("name"), meta.get("labels", {}).get("job-name")
    except Exception:
        return None, None
    return None, None


def record_alert(alert: dict[str, Any]) -> dict[str, Any]:
    now_mono = time.monotonic()
    key = (alert.get("source"), alert.get("k8s_pod"), alert.get("rule"))
    for existing in alerts_store:
        if (
            (existing.get("source"), existing.get("k8s_pod"), existing.get("rule")) == key
            and (now_mono - existing.get("_last_mono", 0.0)) <= DEDUP_WINDOW_SECONDS
        ):
            existing["occurrences"] = existing.get("occurrences", 1) + 1
            existing["last_seen"] = alert["received_at"]
            existing["_last_mono"] = now_mono
            return existing
    alert.setdefault("occurrences", 1)
    alert.setdefault("last_seen", alert["received_at"])
    alert["_last_mono"] = now_mono
    alerts_store.appendleft(alert)
    return alert


def serialize_alert(alert: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in alert.items() if not k.startswith("_")}


def maybe_correlate_warning(
    k8s_pod: str | None,
    rule: str,
    priority: str,
    received_mono: float,
    k8s_ns: str | None = RUNNER_NAMESPACE,
) -> dict[str, Any] | None:
    if not k8s_pod or str(priority).lower() != "warning":
        return None
    if k8s_ns != RUNNER_NAMESPACE:
        return None

    now_mono = time.monotonic()

    # Periodically prune stale warning rules and finished pod keys
    empty_pods: list[str] = []
    for pod_key, p_rules in pod_warnings.items():
        stale = [
            r for r, ts in p_rules.items() if (now_mono - ts) > CORRELATION_WINDOW_SECONDS
        ]
        for r in stale:
            del p_rules[r]
        if not p_rules:
            empty_pods.append(pod_key)
    for pod_key in empty_pods:
        del pod_warnings[pod_key]

    rules_map = pod_warnings.setdefault(k8s_pod, {})
    rules_map[rule] = now_mono

    distinct_rules = sorted(rules_map.keys())
    if len(distinct_rules) >= 2 and k8s_pod not in correlated_pods:
        while len(correlated_pods) >= MAX_CORRELATED_PODS:
            oldest_pod = next(iter(correlated_pods))
            del correlated_pods[oldest_pod]
        correlated_pods[k8s_pod] = now_mono
        corr_rule = "CI Correlated Multi-Stage Intrusion"
        corr_alert = {
            "id": f"corr-{uuid.uuid4().hex[:10]}",
            "timestamp": utc_now(),
            "received_at": utc_now(),
            "source": "ids-console",
            "rule": corr_rule,
            "priority": "Critical",
            "output": (
                f"Correlated {len(distinct_rules)} WARNING signals on pod "
                f"{k8s_pod}: {', '.join(distinct_rules)}"
            ),
            "k8s_ns": RUNNER_NAMESPACE,
            "k8s_pod": k8s_pod,
            "container": "runner",
            "tags": ["ci_ids", "correlated"],
            "is_ci_rule": True,
            "raw": {"pod": k8s_pod, "correlated_rules": distinct_rules},
        }
        stored = record_alert(corr_alert)
        if auto_quarantine_state["enabled"]:
            asyncio.create_task(quarantine_pod(k8s_pod, corr_rule, received_mono))
        return stored
    return None


async def capture_forensics(client: httpx.AsyncClient, pod_name: str) -> dict[str, Any]:
    snapshot: dict[str, Any] = {
        "captured_at": utc_now(),
        "pod_name": pod_name,
        "namespace": RUNNER_NAMESPACE,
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
            f"/api/v1/namespaces/{RUNNER_NAMESPACE}/pods/{pod_name}",
            timeout=1.5,
        )
        if pod_resp.status_code == 200:
            pod_data = pod_resp.json()
            meta = pod_data.get("metadata", {})
            labels = meta.get("labels", {})
            status = pod_data.get("status", {})
            containers = pod_data.get("spec", {}).get("containers", [])
            snapshot["job_name"] = labels.get("job-name")
            snapshot["labels"] = labels
            snapshot["pod_ip"] = status.get("podIP")
            snapshot["phase"] = status.get("phase")
            snapshot["start_time"] = status.get("startTime")
            snapshot["image"] = containers[0].get("image") if containers else None
    except Exception:
        pass
    try:
        log_resp = await client.get(
            f"/api/v1/namespaces/{RUNNER_NAMESPACE}/pods/{pod_name}/log",
            timeout=1.5,
        )
        if log_resp.status_code == 200:
            snapshot["logs"] = log_resp.text[:16384]
        else:
            snapshot["logs"] = f"(Logs unavailable pre-kill: HTTP {log_resp.status_code})"
    except Exception as exc:
        snapshot["logs"] = f"(Log capture failed pre-kill: {exc})"
    return snapshot


async def quarantine_pod(pod_name: str, trigger_rule: str, received_mono: float) -> None:
    if pod_name in quarantined_pods:
        return
    quarantined_pods.add(pod_name)
    try:
        async with k8s_client() as client:
            forensics = await capture_forensics(client, pod_name)
            resp = await client.delete(
                f"/api/v1/namespaces/{RUNNER_NAMESPACE}/pods/{pod_name}",
                params={"gracePeriodSeconds": "0"},
            )
            latency_ms = round((time.monotonic() - received_mono) * 1000, 1)
            forensic_snapshots[pod_name] = forensics
            if forensics.get("job_name"):
                forensic_snapshots[forensics["job_name"]] = forensics
            quarantine_events.appendleft(
                {
                    "timestamp": utc_now(),
                    "pod_name": pod_name,
                    "job_name": forensics.get("job_name"),
                    "namespace": RUNNER_NAMESPACE,
                    "trigger_rule": trigger_rule,
                    "k8s_status": resp.status_code,
                    "containment_ms": latency_ms,
                    "outcome": "terminated" if resp.status_code in (200, 202) else f"http_{resp.status_code}",
                    "forensics": forensics,
                }
            )
    except Exception as exc:
        quarantine_events.appendleft(
            {
                "timestamp": utc_now(),
                "pod_name": pod_name,
                "namespace": RUNNER_NAMESPACE,
                "trigger_rule": trigger_rule,
                "k8s_status": 0,
                "containment_ms": round((time.monotonic() - received_mono) * 1000, 1),
                "outcome": f"error: {exc}",
            }
        )


app = FastAPI(title="CI IDS Console")
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class QuarantineToggle(BaseModel):
    enabled: bool


class JobRunRequest(BaseModel):
    scenario: str
    hardened: bool = False
    stage: str = "pr"


class ProxyConfigPayload(BaseModel):
    mode: str | None = None
    allowlist: list[str] | None = None


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
async def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "auto_quarantine": auto_quarantine_state["enabled"],
        "alerts_count": len(alerts_store),
        "timestamp": utc_now(),
    }


@app.post("/api/alerts/falco")
async def ingest_falco_alert(payload: dict[str, Any]) -> dict[str, Any]:
    received_mono = time.monotonic()
    output_fields = payload.get("output_fields") or {}
    tags = payload.get("tags") or []
    k8s_ns = output_fields.get("k8s.ns.name")
    k8s_pod = output_fields.get("k8s.pod.name")
    priority = payload.get("priority", "Notice")
    rule = payload.get("rule", "Unknown Falco Rule")

    is_ci_rule = "ci_ids" in tags
    alert = {
        "id": f"falco-{uuid.uuid4().hex[:10]}",
        "timestamp": payload.get("time") or utc_now(),
        "received_at": utc_now(),
        "source": "falco",
        "rule": rule,
        "priority": priority,
        "output": payload.get("output", ""),
        "k8s_ns": k8s_ns,
        "k8s_pod": k8s_pod,
        "container": output_fields.get("container.name"),
        "tags": tags,
        "is_ci_rule": is_ci_rule,
        "output_fields": output_fields,
        "raw": payload,
    }
    stored = record_alert(alert)

    if (
        auto_quarantine_state["enabled"]
        and is_ci_rule
        and k8s_ns == RUNNER_NAMESPACE
        and k8s_pod
        and priority in ("Critical", "Emergency", "Alert")
    ):
        asyncio.create_task(quarantine_pod(k8s_pod, rule, received_mono))

    if is_ci_rule:
        maybe_correlate_warning(k8s_pod, rule, priority, received_mono, k8s_ns)

    return {
        "status": "accepted",
        "id": stored["id"],
        "is_ci_rule": is_ci_rule,
        "occurrences": stored["occurrences"],
    }


@app.post("/api/alerts/egress")
async def ingest_egress_alert(payload: dict[str, Any]) -> dict[str, Any]:
    received_mono = time.monotonic()
    source_ip = payload.get("source_ip")
    pod_name, _job_name = await resolve_pod_by_ip(source_ip)
    severity = payload.get("severity", "Warning")
    rule = payload.get("rule", "Egress Policy Violation")
    alert = {
        "id": f"egress-{uuid.uuid4().hex[:10]}",
        "timestamp": payload.get("timestamp") or utc_now(),
        "received_at": utc_now(),
        "source": "egress-proxy",
        "rule": rule,
        "priority": severity,
        "output": payload.get("output", ""),
        "k8s_ns": RUNNER_NAMESPACE,
        "k8s_pod": pod_name,
        "container": "runner" if pod_name else None,
        "tags": ["ci_ids", "egress_proxy", payload.get("action", "detected")],
        "is_ci_rule": True,
        "raw": payload,
    }
    stored = record_alert(alert)

    if (
        auto_quarantine_state["enabled"]
        and pod_name
        and severity in ("Critical", "Emergency", "Alert")
    ):
        asyncio.create_task(quarantine_pod(pod_name, rule, received_mono))

    maybe_correlate_warning(pod_name, rule, severity, received_mono, RUNNER_NAMESPACE)

    return {"status": "accepted", "id": stored["id"], "k8s_pod": pod_name, "occurrences": stored["occurrences"]}


@app.post("/api/alerts/integrity")
async def ingest_integrity_alert(payload: dict[str, Any]) -> dict[str, Any]:
    received_mono = time.monotonic()
    source_ip = payload.get("source_ip")
    pod_name, _job_name = await resolve_pod_by_ip(source_ip)
    severity = payload.get("severity", "Critical")
    rule = payload.get("rule", "CI Artifact Integrity / Provenance Mismatch")
    alert = {
        "id": f"integrity-{uuid.uuid4().hex[:10]}",
        "timestamp": payload.get("timestamp") or utc_now(),
        "received_at": utc_now(),
        "source": "ci-services",
        "rule": rule,
        "priority": severity,
        "output": payload.get("output", ""),
        "k8s_ns": RUNNER_NAMESPACE,
        "k8s_pod": pod_name,
        "container": "runner" if pod_name else None,
        "tags": ["ci_ids", "supply_chain", "integrity"],
        "is_ci_rule": True,
        "raw": payload,
    }
    stored = record_alert(alert)

    if (
        auto_quarantine_state["enabled"]
        and pod_name
        and severity in ("Critical", "Emergency", "Alert")
    ):
        asyncio.create_task(quarantine_pod(pod_name, rule, received_mono))

    maybe_correlate_warning(pod_name, rule, severity, received_mono, RUNNER_NAMESPACE)

    return {
        "status": "accepted",
        "id": stored["id"],
        "k8s_pod": pod_name,
        "occurrences": stored["occurrences"],
    }


@app.get("/api/alerts")
async def get_alerts(
    ci_only: bool = False, source: str | None = None, limit: int = 100
) -> dict[str, Any]:
    items = list(alerts_store)
    if ci_only:
        items = [a for a in items if a.get("is_ci_rule")]
    if source:
        items = [a for a in items if a.get("source") == source]
    sliced = [serialize_alert(a) for a in items[:limit]]
    return {"count": len(sliced), "total": len(items), "items": sliced}


@app.post("/api/alerts/clear")
async def clear_alerts() -> dict[str, Any]:
    alerts_store.clear()
    pod_warnings.clear()
    correlated_pods.clear()
    return {"status": "cleared"}


@app.get("/api/quarantine")
async def get_quarantine() -> dict[str, Any]:
    return {
        "enabled": auto_quarantine_state["enabled"],
        "events": list(quarantine_events),
    }


@app.post("/api/quarantine")
async def set_quarantine(body: QuarantineToggle) -> dict[str, Any]:
    auto_quarantine_state["enabled"] = body.enabled
    return {"enabled": auto_quarantine_state["enabled"]}


@app.post("/api/quarantine/clear")
async def clear_quarantine() -> dict[str, Any]:
    quarantine_events.clear()
    quarantined_pods.clear()
    forensic_snapshots.clear()
    return {"status": "cleared"}


@app.get("/api/scenarios")
async def list_scenarios() -> dict[str, Any]:
    return {"scenarios": SCENARIOS}


@app.post("/api/jobs/run")
async def run_ci_job(req: JobRunRequest) -> dict[str, Any]:
    if req.scenario not in SCENARIOS:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown scenario '{req.scenario}'. Valid: {sorted(SCENARIOS)}",
        )
    if req.stage not in ("pr", "release"):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid stage '{req.stage}'. Valid: ['pr', 'release']",
        )

    job_name = f"{req.scenario}-{uuid.uuid4().hex[:6]}"
    security_context: dict[str, Any] = {}
    if req.hardened:
        security_context = {
            "readOnlyRootFilesystem": True,
            "allowPrivilegeEscalation": False,
            "capabilities": {"drop": ["ALL"]},
        }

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
    ]
    if not (req.hardened and req.stage == "pr"):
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

    job_manifest: dict[str, Any] = {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": job_name,
            "namespace": RUNNER_NAMESPACE,
            "labels": {
                "app.kubernetes.io/part-of": "ci-ids-lab",
                "ci-scenario": req.scenario,
                "ci-stage": req.stage,
                "hardened": str(req.hardened).lower(),
            },
        },
        "spec": {
            "ttlSecondsAfterFinished": 300,
            "backoffLimit": 0,
            "template": {
                "metadata": {
                    "labels": {
                        "app.kubernetes.io/part-of": "ci-ids-lab",
                        "ci-scenario": req.scenario,
                        "ci-stage": req.stage,
                        "hardened": str(req.hardened).lower(),
                    }
                },
                "spec": {
                    "restartPolicy": "Never",
                    "automountServiceAccountToken": not req.hardened,
                    "containers": [
                        {
                            "name": "runner",
                            "image": RUNNER_IMAGE,
                            "imagePullPolicy": "IfNotPresent",
                            "command": ["/bin/sh", f"/opt/runners/{req.scenario}.sh"],
                            "env": container_env,
                            "volumeMounts": [
                                {
                                    "name": "ci-secrets",
                                    "mountPath": "/secrets",
                                    "readOnly": True,
                                },
                                {"name": "workspace", "mountPath": "/workspace"},
                            ],
                            "securityContext": security_context,
                        }
                    ],
                    "volumes": [
                        {
                            "name": "ci-secrets",
                            "secret": {"secretName": "ci-build-secrets"},
                        },
                        {"name": "workspace", "emptyDir": {}},
                    ],
                },
            },
        },
    }

    async with k8s_client() as client:
        resp = await client.post(
            f"/apis/batch/v1/namespaces/{RUNNER_NAMESPACE}/jobs", json=job_manifest
        )
        if resp.status_code not in (200, 201):
            raise HTTPException(
                status_code=502,
                detail=f"Failed to create Job ({resp.status_code}): {resp.text}",
            )

    return {
        "status": "created",
        "job_name": job_name,
        "namespace": RUNNER_NAMESPACE,
        "scenario": req.scenario,
        "stage": req.stage,
        "hardened": req.hardened,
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

        pods_by_job: dict[str, dict[str, Any]] = {}
        if pods_resp.status_code == 200:
            for pod in pods_resp.json().get("items", []):
                jname = pod.get("metadata", {}).get("labels", {}).get("job-name")
                if jname:
                    pods_by_job[jname] = pod

        results = []
        for job in jobs_resp.json().get("items", []):
            meta = job.get("metadata", {})
            status = job.get("status", {})
            jname = meta.get("name", "")
            pod = pods_by_job.get(jname)
            pod_name = pod.get("metadata", {}).get("name") if pod else None
            pod_phase = pod.get("status", {}).get("phase") if pod else "Deleted/Quarantined"
            if pod and pod.get("metadata", {}).get("deletionTimestamp"):
                pod_phase = "Terminating"

            if status.get("succeeded", 0) >= 1:
                job_state = "Succeeded"
            elif status.get("failed", 0) >= 1:
                job_state = "Failed"
            elif pod_name is None and status.get("startTime"):
                job_state = "Quarantined"
            elif status.get("active", 0) >= 1:
                job_state = "Running"
            else:
                job_state = "Pending"

            results.append(
                {
                    "job_name": jname,
                    "scenario": meta.get("labels", {}).get("ci-scenario"),
                    "stage": meta.get("labels", {}).get("ci-stage", "pr"),
                    "hardened": meta.get("labels", {}).get("hardened") == "true",
                    "state": job_state,
                    "pod_name": pod_name,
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
            snap = forensic_snapshots.get(job_name)
            if snap:
                return {
                    "job_name": job_name,
                    "pod_name": snap.get("pod_name"),
                    "forensic_snapshot": True,
                    "logs": snap.get("logs") or "(Forensic snapshot captured with empty stdout.)",
                }
            return {
                "job_name": job_name,
                "pod_name": None,
                "forensic_snapshot": False,
                "logs": "(Pod no longer exists — may have been terminated by Auto-Quarantine.)",
            }
        pod_name = pods[0]["metadata"]["name"]
        log_resp = await client.get(
            f"/api/v1/namespaces/{RUNNER_NAMESPACE}/pods/{pod_name}/log"
        )
        if log_resp.status_code != 200:
            snap = forensic_snapshots.get(job_name) or forensic_snapshots.get(pod_name)
            if snap:
                return {
                    "job_name": job_name,
                    "pod_name": pod_name,
                    "forensic_snapshot": True,
                    "logs": snap.get("logs") or "(Forensic snapshot captured with empty stdout.)",
                }
        return {
            "job_name": job_name,
            "pod_name": pod_name,
            "logs": log_resp.text if log_resp.status_code == 200 else f"(Logs unavailable: {log_resp.status_code})",
        }


@app.get("/api/proxy/config")
async def proxy_get_config() -> Any:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.get(f"{EGRESS_PROXY_URL}/api/config")
        return r.json()


@app.post("/api/proxy/config")
async def proxy_set_config(payload: ProxyConfigPayload) -> Any:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.post(
            f"{EGRESS_PROXY_URL}/api/config", json=payload.model_dump(exclude_none=True)
        )
        if r.status_code >= 400:
            raise HTTPException(status_code=r.status_code, detail=r.text)
        return r.json()


@app.get("/api/proxy/logs")
async def proxy_get_logs(limit: int = 50) -> Any:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.get(f"{EGRESS_PROXY_URL}/api/logs", params={"limit": limit})
        return r.json()


@app.post("/api/proxy/logs/clear")
async def proxy_clear_logs() -> Any:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.post(f"{EGRESS_PROXY_URL}/api/logs/clear")
        return r.json()


@app.get("/api/attacker/loot")
async def attacker_get_loot() -> Any:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.get(f"{ATTACKER_C2_URL}/api/loot")
        return r.json()


@app.post("/api/attacker/loot/clear")
async def attacker_clear_loot() -> Any:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.post(f"{ATTACKER_C2_URL}/api/loot/clear")
        return r.json()
