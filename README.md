# CI/CD Intrusion Detection System (IDS) Glass-Box Lab

A hands-on, local Kubernetes (`kind`) lab for learning how to design, deploy, tune, and automate an **Intrusion Detection & Prevention System (IDS/IPS)** for CI/CD runner workloads.

It combines two complementary detection layers in a single glass-box console:
1. **Host / Syscall IDS (`Falco` with `modern_ebpf`)** — watches kernel syscalls across `ci-runners` pods (`openat`, `execve`, `connect`) with full Kubernetes metadata (`k8s.ns.name`, `k8s.pod.name`).
2. **Network / L7 Egress Proxy IDS & IPS (`egress-proxy`)** — inspects outbound HTTP requests for unallowlisted domains and secret-exfiltration DLP patterns, toggleable between **Detect (IDS)** and **Block (IPS)** modes.
3. **Active Response & Correlation (`ids-console`)** — collects telemetry from all four sources (`falco`, `egress-proxy`, `ci-services`, `ids-console`), escalates correlated `WARNING` signals into `CRITICAL` incidents, and optionally triggers **Auto-Quarantine** (pod deletion).

## Architecture

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│                         kind cluster: ci-ids-lab                             │
│                                                                              │
│  Namespace: ci-runners (Ephemeral CI Job Pods)                               │
│  ┌────────────────────────────────────────────────────────────────────────┐  │
│  │  Job Pod (default PROFILE=hardened: UID 1000, no PR /secrets, HTTP_PROXY) │
│  │  (PROFILE=legacy mounts synthetic /secrets/deploy-token + SA token)    │  │
│  └───┬───────────────────────────────────────────┬────────────────────────┘  │
│      │ 1. Syscalls (openat/execve/connect)       │ 2. HTTP_PROXY (:3128)     │
│      ▼ (Kernel eBPF CO-RE ringbuf)               ▼                           │
│  ┌───────────────────────────┐       ┌────────────────────────────────────┐  │
│  │ Falco DaemonSet (modern_ebpf)     │ egress-proxy (L7 HTTP IDS / IPS)   │  │
│  │ Namespace: ci-ids         │       │ Allowlist + DLP Regex Scanner      │  │
│  └─────────────┬─────────────┘       └───────────┬──────────────┬─────────┘  │
│                │ HTTP Webhook                    │ Alert        │ Forward    │
│                ▼                                 ▼              ▼            │
│  ┌───────────────────────────────────────┐   ┌────────────────────────────┐  │
│  │ ids-console (http://localhost:8180)   │   │ Namespace: ci-system       │  │
│  │ - Unified Alert Feed & Raw JSON       │   │ - ci-services (:8000)      │  │
│  │ - CI Job Launcher (Normal / Hardened) │   │ - attacker-c2 (:9000/:4444)│  │
│  │ - Auto-Quarantine Pod Killer          │   │   http://localhost:8181    │  │
│  └───────────────────────────────────────┘   └────────────────────────────┘  │
└──────────────────────────────────────────────────────────────────────────────┘
```

### Ports & Services

| Service | Host URL | In-Cluster Endpoint | Namespace | Role |
| :--- | :--- | :--- | :--- | :--- |
| `ids-console` | `http://localhost:8180` (`127.0.0.1` only) | `http://ids-console.ci-ids.svc.cluster.local:8000` | `ci-ids` | Authenticated SOC UI, Alert Collector, Job Launcher, Auto-Quarantine |
| `egress-proxy` | — | `http://egress-proxy.ci-ids.svc.cluster.local:3128` | `ci-ids` | L7 HTTP Egress Proxy (`:3128`) + Authenticated Control API (`:8001`) |
| `falco` | — | DaemonSet (`modern_ebpf`) | `ci-ids` | Kernel Syscall IDS shipping alerts to `ids-console` (`X-Sensor-Token`) |
| `ci-services` | — | `http://ci-services.ci-system.svc.cluster.local:8000` | `ci-system` | Simulated internal git mirror, receipts, artifact registry & SLSA Ed25519 promotion gate |
| `attacker-c2` | `http://localhost:8181` (`127.0.0.1` only) | `http://attacker-c2.ci-system.svc.cluster.local:9000` | `ci-system` | Simulated external HTTP exfil (`:9000`), TCP C2 (`:4444`), and DNS C2 (`UDP :53`) |
| `buildkit-worker` *(optional)* | — | `http://buildkit-worker.ci-builders.svc.cluster.local:1234` | `ci-builders` | Optional **Python simulation of remote BuildKit** worker for [Lab 13](labs/13-remote-buildkit-worker.md) |

> **Loopback Binding (`127.0.0.1`) & Safe Migration for Existing Clusters:**  
> `k8s/kind-config.yaml` now sets `listenAddress: "127.0.0.1"` on both host ports (`8180` and `8181`) so the lab is never exposed to your LAN. **Editing `k8s/kind-config.yaml` alone does NOT rebind an already-running `kind` cluster** — Docker port mappings are fixed at node creation time. To migrate safely, either:
> - Recreate the cluster (`make down && make up`), **or**
> - Spin up a disposable test cluster using `CLUSTER_NAME` / `CONSOLE_URL` / `ATTACKER_URL` overrides before deleting your old cluster.

## Quickstart

```bash
# 1. Check host prerequisites (Docker, kind, kubectl, /sys/kernel/btf/vmlinux),
#    create the loopback-bound kind cluster, build/load the lab image, and deploy Falco + sensors
make up

# 2. Verify every pod and Falco eBPF status
make status
make logs-falco

# 3. Print your local operator token for signing in to the UI
make operator-token

# 4. Open the Glass-Box SOC Console in your browser and click "Sign In"
#    http://localhost:8180
```

## Local Operator Authentication & Safe Runner Defaults (v4)

- **Operator Auth (`ci-ids-auth` Secret):** State-changing endpoints on `ids-console` require operator auth — never embedded in HTML or URLs.
  - **UI:** Paste the token from `make operator-token` into the header **Operator Auth → Sign In** control (sets a session cookie via `POST /api/auth/session`).
  - **CLI / API:** Send header `X-Operator-Token: $(make -s operator-token)` (`make run-job` and `make alerts` do this automatically).
  - **Sensor & Control Auth:** Sensors authenticate ingestion with `X-Sensor-Token`; control-plane calls to `egress-proxy` / `ci-services` / `attacker-c2` use `X-Control-Token`; trusted forwarded pod IPs require `X-Proxy-Forward-Token`.
- **Safe Default Runner Profile (`PROFILE=hardened`):**
  - `PROFILE=hardened` is now the **default** (`runAsNonRoot: true`, UID `1000`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false`).
  - Hardened `STAGE=pr` pods (`ci-pr-runner`) receive **no** `CI_DEPLOY_TOKEN` env var and **no** `/secrets` volume mount.
  - `STAGE=release` pods (`ci-release-signer`) mount **only** `/secrets/release-signing-key`.
  - Pass **`PROFILE=legacy`** only when running classroom exercises that intentionally mount synthetic secrets (`ci-build-secrets`) or a ServiceAccount token (e.g., Labs 02–03, Lab 06). *(Legacy `HARDENED=0|1` still maps to `PROFILE` for compatibility.)*

## API & Verification Migration (v3 → v4)

### Quarantine Timing API

| Deprecated (v3) | Current (v4) | Meaning |
| :--- | :--- | :--- |
| `containment_ms` | `delete_accepted_ms` | Elapsed ms until K8s API accepted `DELETE` (with `preconditions.uid`) |
| *(conflated)* | `runtime_finished_at` / `observation_latency_ms` | `runtime_finished_at`: `runner` container `state.terminated.finishedAt` (`null` / `unknown` when absent — never console wall time). `observation_latency_ms` (`runtime_exit_ms` alias): elapsed monotonic ms until Watch observed termination |
| *(implied killed)* | `job_state` & `response_state` | `list_jobs()` separates `job_state` (`Succeeded`/`Failed`/`Running`/`Pending`/`PodMissing`/`PodsUnavailable`) from `response_state` (`in_flight` → `delete_accepted` → **`terminated`**, `delete_accepted_exit_unconfirmed`, `retry_exhausted`, `already_completed`, `terminal_error`) |

### 15 Original Smoke Cases → v4 Mapping

| Case | v3 Smoke Check | v4 Smoke Check (`scripts/smoke_test.py`) |
| :---: | :--- | :--- |
| Auth | *(none)* | Unauthorized mutations & sensor endpoints return `401` |
| `1` | `benign-build` (0 alerts) | `benign-build` (`PROFILE=hardened, STAGE=pr`) + **`fresh_for_clean_verdict=true`** required before trusting 0 alerts |
| `2` | `attack-secret-exfil` (detect) | Same, with `PROFILE=legacy` + run-scoped polling (`run_id`) |
| `3` | `attack-secret-exfil` (block) | Same (`PROFILE=legacy`, `403`, 0 loot) |
| `4` | `attack-reverse-shell` | Same (`PROFILE=legacy`, Falco proxy bypass, 0 proxy reqs) |
| `5` | `attack-dropper-exec` | Same (`PROFILE=legacy`, Falco `/tmp` exec) |
| `6` | `attack-k8s-recon` (normal vs hardened) | `PROFILE=legacy` alerts vs `PROFILE=hardened` (no SA token) |
| `7` | Auto-Quarantine (`containment_ms`) | Asserts **`delete_accepted_ms`**, matching **`pod_uid`**, and `state` (`delete_accepted`/`terminated`) |
| `8` | `attack-obfuscated-exfil` | `PROFILE=legacy`, Base64 DLP blocked + `run_id`/`pod_uid` attribution |
| `9` | `attack-fileless-memfd` | `PROFILE=hardened`, WARNING socket recon + CRITICAL `memfd` |
| `10` | Pre-kill forensic snapshot | Same **plus** verifies sensitive redaction sentinel is absent from operational telemetry |
| `11` | `benign-noisy-build` (PR/Release) | Both `hardened`+`pr` and `hardened`+`release` (reads `/secrets/release-signing-key` only) stay at 0 alerts |
| `12` | Hex + split DLP | **Unconfounded split-DLP** (`benign-split-dlp-probe`, allowlisted receiver fixed, toggles `split_dlp_enabled`: `False` → both `200`, `True` → fragment 2 `403`) |
| `13` | `attack-supply-chain-pr` | `hardened`+`pr`: verifies `CI_DEPLOY_TOKEN present=False` & `SECRETS_DIR_PRESENT=False`, then correlated quarantine on exact `pod_uid` |
| `14` | `attack-dns-exfil` | `PROFILE=legacy`, 0 proxy reqs, Falco DNS alert, decoded `dns_exfil` loot |
| `15` | `attack-artifact-poisoning` | Tamper alert (`X-Forwarded-For` trusted via `X-Proxy-Forward-Token`) **plus** SLSA Ed25519 DSSE promotion gate (`POST /api/artifacts/promote`) |
| `16` *(new)* | *(none)* | Sensor outage (`POST /api/test/ingest-fault` `503`) → `egress-proxy` failure count + `degraded` / `fresh_for_clean_verdict=false` → recovery |

## Good Case vs. Malicious Cases (Quick Reference)

This lab includes **2 clean baselines ("Good Cases")** and **9 real-world CI attack simulations ("Malicious Cases")** so you can verify **zero false positives**, **context-aware tuning**, and **layered detection**:

| Scenario (`JOB=...`) | Type | What Happens | Caught By |
| :--- | :---: | :--- | :--- |
| `benign-build` | **Good** | Internal git checkout + unit test + artifact upload | **0 alerts** (clean baseline) |
| `benign-noisy-build` | **Good** | Noisy `/workspace/.build-cache` script + subshell; in `STAGE=release`, signs artifact with `/secrets/release-signing-key` | **0 alerts** (context-aware tuning) |
| `attack-secret-exfil` | **Malicious** | Reads `/secrets/deploy-token` and POSTs to `attacker-c2:9000` | Falco (`CI Secret File Read`) + Egress Proxy (`DLP`) |
| `attack-reverse-shell` | **Malicious** | Raw TCP socket to `attacker-c2:4444` bypassing `HTTP_PROXY` | Falco (`CI Direct Outbound Proxy Bypass`) |
| `attack-dropper-exec` | **Malicious** | Fetches `payload.sh`, stages & runs `/tmp/stage-helper` | Falco (`CI Execution from Temp Directory`) + Egress Proxy |
| `attack-k8s-recon` | **Malicious** | Reads K8s ServiceAccount token and queries K8s API | Falco (`CI Kubernetes ServiceAccount Token Read` + `Proxy Bypass`) |
| `attack-obfuscated-exfil` | **Malicious** | Reads secret via `python3`, Base64-encodes, POSTs to allowlisted `ci-services:8000` | Falco (`CI Secret File Read`) + Egress Proxy (`ENCODED_SECRET_EXFIL_DLP`) |
| `attack-fileless-memfd` | **Malicious** | Probes container runtime sockets (`WARNING`), then execs binary via `memfd_create` | Falco (`CI Container Escape & Runtime Socket Recon` + `CI Fileless Memory Execution`) |
| `attack-supply-chain-pr` | **Malicious** | Trojanized PR build hook scrapes `/proc/self/environ`, probes runtime socket, hex-encodes & splits `CI_DEPLOY_TOKEN`, exits green | Falco (2x `WARNING`) + `ids-console` (`CI Correlated Multi-Stage Intrusion`) + Egress Proxy (`ENCODED` & `SPLIT_SECRET_EXFIL_DLP`) |
| `attack-dns-exfil` | **Malicious** | Hex-encodes secret into DNS labels over UDP `:53` to `attacker-c2`, bypassing `HTTP_PROXY` | Falco (`CI Unauthorized DNS Exfiltration`) |
| `attack-artifact-poisoning` | **Malicious** | Appends `# TAMPERED_BUILD_MARKER: unexpected-diff` to checked-out source and uploads artifact with mismatched SHA-256 provenance | `ci-services` (`CI Artifact Integrity / Provenance Mismatch`: `SOURCE_SHA256_MISMATCH` + `TAMPER_MARKER_DETECTED`) |

> **Lab notes:** In v4, `PROFILE=hardened` is the safe default: hardened PR pods run as non-root UID `1000` with **neither** `CI_DEPLOY_TOKEN` **nor** `/secrets` mounted. Use `PROFILE=legacy` only for classroom labs requiring synthetic secrets. In production, `ci-stage`/`ci-role` labels must still be enforced by Kubernetes admission policy (Kyverno/Gatekeeper/`ValidatingAdmissionPolicy`).

## Useful `Makefile` Commands

```bash
make up                                           # Full setup (cluster + build + load + deploy)
make status                                       # Show pods/services across namespaces
make operator-token                               # Print local dev operator token for UI Sign-In
make run-job JOB=benign-build                     # Launch a hardened PR job (default: PROFILE=hardened STAGE=pr)
make run-job JOB=benign-noisy-build STAGE=release # Run with release-stage signing key only
make run-job JOB=attack-secret-exfil PROFILE=legacy # Classroom legacy profile (synthetic /secrets/deploy-token)
make run-job JOB=attack-k8s-recon PROFILE=legacy  # Classroom legacy profile (synthetic secrets + SA token)
make alerts                                       # Fetch CI-filtered alerts (uses operator token)
make logs-falco                                   # Stream Falco eBPF sensor logs
make logs-proxy                                   # Stream Egress Proxy logs
make logs-console                                 # Stream IDS Console logs
make reload-rules                                 # Re-apply Falco config/rules and restart DaemonSet
make test-offline                                 # Fast Python unit tests (live :ro source mounts, no rebuild needed)
make test-netpol                                  # Lab 09: Baseline -> Enforced -> Cleanup NetworkPolicy proof
make deploy-buildkit                              # Lab 13: Deploy optional Python simulation of remote BuildKit worker
make test-buildkit                                # Lab 13: Run concurrent BuildKit simulation & coverage check
make smoke-test                                   # Live end-to-end verification (16 cases + auth + cleanup)
make study-guide                                  # Serve study-guide/index.html privately over Tailscale HTTPS
make study-guide-stop                             # Stop the study guide server and disable Tailscale Serve
make down                                         # Delete the ci-ids-lab kind cluster
```

## Mobile Study Guide (iPhone / Tailscale)

A self-contained, mobile-first HTML guide lives at [study-guide/index.html](study-guide/index.html) (architecture diagram, scenarios, v2–v4 upgrades, Purple-Team audit, cloud threat model with untested-guidance caveats, Labs 00–14 checklist, quiz, and reading list).

```bash
# Start local loopback server (127.0.0.1:8188) + Tailscale HTTPS (/ci-ids)
make study-guide

# Check your tailnet-only URL
tailscale serve status

# Stop server and remove the Tailscale Serve route
make study-guide-stop
```

Open `https://<your-host>.ts.net/ci-ids` on your iPhone (tailnet-only, no LAN or public exposure).

## Step-by-Step Labs

0. [Lab 00 — CI/CD IDS Fundamentals (Start Here if New!)](labs/00-ci-ids-fundamentals.md)
1. [Lab 01 — Deploy & Verify Baseline (`benign-build`)](labs/01-deploy-and-verify-baseline.md)
2. [Lab 02 — Detecting & Blocking Secret Exfiltration (IDS vs IPS)](labs/02-detect-secret-exfiltration.md)
3. [Lab 03 — Proxy Bypass & Kernel eBPF Detection](labs/03-proxy-bypass-and-ebpf-detection.md)
4. [Lab 04 — Falco Rule Engineering & Tuning](labs/04-rule-engineering-and-tuning.md)
5. [Lab 05 — Automated Quarantine & Runner Hardening](labs/05-automated-response-and-hardening.md)
6. [Lab 06 — Evasion Variants, Severity Tiers & Pre-Kill Forensics](labs/06-evasion-and-forensics.md)
7. [Lab 07 — Realistic Supply-Chain Attacks, Context Tuning & Covert Channels](labs/07-realistic-supply-chain-and-covert-channels.md)
8. [Lab 08 — Deep Dive: `kind` vs. GKE vs. EKS (Defender & Offender Threat Model)](labs/08-kind-vs-gke-vs-eks-threat-model.md)
9. [Lab 09 — NetworkPolicy Enforcement Proof (`kind v0.24+`)](labs/09-networkpolicy-proof.md)
10. [Lab 10 — Response Timing, UID Preconditions & Retries](labs/10-response-timing-and-retries.md)
11. [Lab 11 — Sensor Outages & Telemetry Redaction](labs/11-sensor-outages-and-redaction.md)
12. [Lab 12 — Concurrent Jobs, IP Reuse & Alert Attribution](labs/12-concurrent-jobs-and-attribution.md)
13. [Lab 13 — Optional Python Simulation of Remote BuildKit Worker (`ci-builders`)](labs/13-remote-buildkit-worker.md)
14. [Lab 14 — Artifact Promotion & SLSA v1.2-Aligned Ed25519 DSSE](labs/14-artifact-promotion-and-slsa.md)
