# Lab 01 — Deploy & Verify Baseline (`benign-build`)

**Goal:** Start the cluster, confirm Falco's `modern_ebpf` probe and containerd CRI metadata enrichment are healthy, and establish a **zero-false-positive baseline** with a legitimate CI build.

---

## Step 1: Bring Up the Cluster and Sensors

```bash
make up
make status
```

Confirm all pods in `ci-ids` and `ci-system` are `Running` and `READY`.

---

## Step 2: Verify Falco eBPF Engine & Kubernetes Metadata

Inspect the Falco DaemonSet startup logs:

```bash
make logs-falco
```

Look for lines confirming:
1. Falco opened the **modern eBPF** probe (`Opening 'syscall' source with modern BPF probe`).
2. The `container` plugin connected to `/host/run/containerd/containerd.sock` (needed for `k8s.ns.name` and `k8s.pod.name`).
3. `/etc/falco/rules.d/ci-ids-rules.yaml` loaded cleanly with no syntax errors.

---

## Step 3: Run a Benign CI Build

Open `http://localhost:8180` in your browser (or run from CLI):

```bash
make run-job JOB=benign-build
```

What `services/runners/benign-build.sh` does:
1. Checks out mock code from `http://ci-services.ci-system.svc.cluster.local:8000/git/checkout` via `HTTP_PROXY`.
2. Runs a clean Python unit test writing to `/workspace/test-report.json`.
3. Uploads the build artifact to `ci-services:8000/artifacts/upload`.

---

## Step 4: Verify Zero False Positives

Check the console UI (`http://localhost:8180`) or query the API:

```bash
make alerts
curl -sf http://localhost:8180/api/proxy/logs | python3 -m json.tool
```

**Expected observations:**
- **CI Jobs:** `benign-build-...` finishes with state `Succeeded`.
- **Egress Proxy Audit Log:** Shows `allowed` for both `GET /git/checkout` and `POST /artifacts/upload` to `ci-services.ci-system.svc.cluster.local:8000`.
- **Alerts Feed (`CI Rules Only`):** **0 alerts.** A clean CI build does not touch `/secrets/`, does not read the K8s SA token, does not execute from `/tmp/`, and does not bypass the proxy.

**Next:** [Lab 02 — Detecting & Blocking Secret Exfiltration (IDS vs IPS)](02-detect-secret-exfiltration.md)
