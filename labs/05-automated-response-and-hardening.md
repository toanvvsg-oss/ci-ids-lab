# Lab 05 — Automated Quarantine & Runner Hardening

**Goal:** Enable **active automated response** (deleting compromised runner pods within milliseconds of a `Critical` Falco alert), then combine IDS with **preventive Kubernetes pod hardening**.

> **v4 Defaults & API Migration:**
> - **Safe Default Profile (`PROFILE=hardened`):** New jobs run as **non-root UID `1000`** with `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, and `automountServiceAccountToken: false`. Hardened PR pods receive **zero** `CI_DEPLOY_TOKEN` env var and **zero** `/secrets` mount. Use **`PROFILE=legacy`** only for classroom exercises that explicitly need synthetic secrets (`ci-build-secrets`) or a mounted ServiceAccount token.
> - **Release Context:** `STAGE=release` uses ServiceAccount `ci-release-signer` and mounts only `/secrets/release-signing-key` (never `/secrets/deploy-token`).
> - **Timing API Migration:** The old single `containment_ms` metric has been replaced by separate fields: **`delete_accepted_ms`** (when the Kubernetes API accepted the `DELETE`), **`runtime_exit_ms`** (when Watch/Pod status confirmed the container actually stopped — `null`/`unknown` until observed), and **`state`** (reserving **`terminated`** strictly for confirmed runtime exit). See [Lab 10](10-response-timing-and-retries.md).

---

## Part A: Automated Pod Quarantine

1. In `http://localhost:8180`, sign in with your local operator token (`make operator-token`).
   - Click **Clear Telemetry**.
   - Click the **Auto-Quarantine** button so it turns red: **ON (Kill Critical Pods)**.
2. Launch the long-lived reverse shell beacon (using `PROFILE=legacy` only if needed for synthetic secrets, though raw TCP bypass works under both profiles):

```bash
make run-job JOB=attack-reverse-shell PROFILE=legacy
```

3. Watch **Auto-Quarantine Actions** (panel 5) and **CI Jobs** (panel 2).

**What happened:**
- `attack-reverse-shell.sh` normally holds its C2 TCP socket open for 12 seconds.
- Within milliseconds of receiving Falco's `CRITICAL` `CI Direct Outbound Proxy Bypass` webhook, `ids-console` called the Kubernetes API (`DELETE /api/v1/namespaces/ci-runners/pods/<pod>?gracePeriodSeconds=0`) with a **`preconditions.uid`** guard and requested termination mid-attack.
- In Panel 5, compare **`delete_accepted_ms`** with **`runtime_exit_ms`** and verify `state` moves to **`terminated`** only after the runtime confirms exit.

4. Turn **Auto-Quarantine** back **OFF** when finished testing.

---

## Part B: Preventive Hardening (`PROFILE=hardened`, Default)

Detection + response is great, but **preventing the attack surface altogether** is even better.

1. In panel 1, keep **Profile** set to **Hardened (Safe Default)** (or omit `PROFILE` in the CLI, since `PROFILE=hardened` is now the default; legacy `HARDENED=1` still maps to `PROFILE=hardened`).
2. Run both `attack-k8s-recon` and `attack-dropper-exec` under the hardened default, and compare with `PROFILE=legacy`:

```bash
# Hardened default (non-root UID 1000, readOnlyRootFilesystem, no SA token, no /secrets)
make run-job JOB=attack-k8s-recon PROFILE=hardened
make run-job JOB=attack-dropper-exec PROFILE=hardened

# Legacy classroom comparison (mounts synthetic /secrets + SA token)
make run-job JOB=attack-k8s-recon PROFILE=legacy
```

Inspect the **Pod stdout** for each job:
- **`attack-k8s-recon` (`PROFILE=hardened`):** Sets `automountServiceAccountToken: false` and runs as non-root UID `1000` (`ci-pr-runner`). The ServiceAccount token file does not exist — recon fails before making a single request, and `0` K8s API recon alerts occur.
- **`attack-dropper-exec` (`PROFILE=hardened`):** Sets `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, and `runAsUser: 1000`. Writing `/tmp/payload.sh` or `/tmp/stage-helper` fails at the VFS layer (`Read-only file system`).
- **`benign-build` (`PROFILE=hardened`):** Still succeeds cleanly because legitimate builds run as UID `1000` and only write to the mounted `/workspace` `emptyDir`.

---

## Part C: Closing the L3/L4 Network Bypass

Review [k8s/hardening/ci-runner-networkpolicy.yaml](../k8s/hardening/ci-runner-networkpolicy.yaml).

**Correction for `kind v0.24+`:** Older versions of `kind` shipped a `kindnet` CNI that ignored `NetworkPolicy` objects. Starting in **`kind v0.24.0`**, `kindnet` enforces standard Kubernetes `NetworkPolicy` by default (via `sigs.k8s.io/kube-network-policies` first-packet inspection).

- On **`kind v0.24+`**, applying `ci-runner-networkpolicy.yaml` actually restricts `ci-runners` egress to DNS (`53`) and `egress-proxy` (`3128`) — you will prove this directly across a Baseline → Enforced → After Cleanup experiment in [Lab 09](09-networkpolicy-proof.md) (`make test-netpol`).
- On **older `kind` (< v0.24)**, `NetworkPolicy` objects are accepted by the API server without enforcement.
- In production clusters running **Cilium** (e.g., GKE Dataplane V2) or **Calico**, the same policy — plus L7/FQDN controls — is enforced synchronously in the kernel/eBPF dataplane so `attack-reverse-shell` (`:4444`) and direct K8s API access (`:443`) are dropped before a TCP handshake completes.
