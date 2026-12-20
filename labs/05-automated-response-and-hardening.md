# Lab 05 — Automated Quarantine & Runner Hardening

**Goal:** Enable **active automated response** (killing compromised runner pods within milliseconds of a `Critical` Falco alert), then combine IDS with **preventive Kubernetes pod hardening**.

---

## Part A: Automated Pod Quarantine

1. In `http://localhost:8180`:
   - Click **Clear Telemetry**.
   - Click the **Auto-Quarantine** button so it turns red: **ON (Kill Critical Pods)**.
2. Launch the long-lived reverse shell beacon:

```bash
make run-job JOB=attack-reverse-shell
```

3. Watch **Auto-Quarantine Actions** (panel 5) and **CI Jobs** (panel 2).

**What happened:**
- `attack-reverse-shell.sh` normally holds its C2 TCP socket open for 12 seconds.
- Within milliseconds of receiving Falco's `CRITICAL` `CI Direct Outbound Proxy Bypass` webhook, `ids-console` called the Kubernetes API (`DELETE /api/v1/namespaces/ci-runners/pods/<pod>?gracePeriodSeconds=0`) and terminated the pod mid-attack!
- Notice the **containment latency (`containment_ms`)** recorded in the Quarantine Log.

4. Turn **Auto-Quarantine** back **OFF** when finished testing.

---

## Part B: Preventive Hardening (`Hardened Pod`)

Detection + response is great, but **preventing the attack surface altogether** is even better.

1. Check the **Hardened Pod** checkbox in panel 1 (or pass `HARDENED=1` in the CLI).
2. Run both `attack-k8s-recon` and `attack-dropper-exec` in hardened mode:

```bash
make run-job JOB=attack-k8s-recon HARDENED=1
make run-job JOB=attack-dropper-exec HARDENED=1
```

Inspect the **Pod stdout** for each job:
- **`attack-k8s-recon` (`HARDENED=1`):** Sets `automountServiceAccountToken: false`. The ServiceAccount token file does not even exist inside the container — recon fails before making a single request, and `0` K8s API recon alerts occur.
- **`attack-dropper-exec` (`HARDENED=1`):** Sets `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, and `capabilities.drop: ["ALL"]`. Writing `/tmp/payload.sh` or `/tmp/stage-helper` fails at the VFS layer (`Read-only file system`).
- **`benign-build` (`HARDENED=1`):** Still succeeds cleanly because legitimate builds only write to the mounted `/workspace` `emptyDir`!

---

## Part C: Closing the L3/L4 Network Bypass in Production

Review [k8s/hardening/ci-runner-networkpolicy.yaml](../k8s/hardening/ci-runner-networkpolicy.yaml).

In `kind`'s default CNI (`kindnet`), `NetworkPolicy` objects are accepted by the API server but **not enforced** by the dataplane. In production clusters running **Cilium** or **Calico**, applying that `NetworkPolicy` restricts `ci-runners` egress to DNS (`53`) and `egress-proxy` (`3128`) only — so `attack-reverse-shell` (`:4444`) and direct K8s API access (`:443`) are dropped by the kernel/eBPF CNI before a TCP handshake ever completes.
