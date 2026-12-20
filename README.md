# CI/CD Intrusion Detection System (IDS) Glass-Box Lab

A hands-on, local Kubernetes (`kind`) lab for learning how to design, deploy, tune, and automate an **Intrusion Detection & Prevention System (IDS/IPS)** for CI/CD runner workloads.

It combines two complementary detection layers in a single glass-box console:
1. **Host / Syscall IDS (`Falco` with `modern_ebpf`)** — watches kernel syscalls across `ci-runners` pods (`openat`, `execve`, `connect`) with full Kubernetes metadata (`k8s.ns.name`, `k8s.pod.name`).
2. **Network / L7 Egress Proxy IDS & IPS (`egress-proxy`)** — inspects outbound HTTP requests for unallowlisted domains and secret-exfiltration DLP patterns, toggleable between **Detect (IDS)** and **Block (IPS)** modes.
3. **Active Response (`ids-console`)** — collects telemetry from both sensors and optionally triggers **Auto-Quarantine** (pod deletion) on `Critical` alerts.

## Architecture

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│                         kind cluster: ci-ids-lab                             │
│                                                                              │
│  Namespace: ci-runners (Ephemeral CI Job Pods)                               │
│  ┌────────────────────────────────────────────────────────────────────────┐  │
│  │  Job Pod (/secrets/deploy-token, SA token, HTTP_PROXY -> :3128)        │  │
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
| `ids-console` | `http://localhost:8180` | `http://ids-console.ci-ids.svc.cluster.local:8000` | `ci-ids` | SOC UI, Alert Collector, Job Launcher, Auto-Quarantine |
| `egress-proxy` | — | `http://egress-proxy.ci-ids.svc.cluster.local:3128` | `ci-ids` | L7 HTTP Egress Proxy (`:3128`) + Control API (`:8001`) |
| `falco` | — | DaemonSet (`modern_ebpf`) | `ci-ids` | Kernel Syscall IDS shipping alerts to `ids-console` |
| `ci-services` | — | `http://ci-services.ci-system.svc.cluster.local:8000` | `ci-system` | Simulated internal git mirror + artifact registry |
| `attacker-c2` | `http://localhost:8181` | `http://attacker-c2.ci-system.svc.cluster.local:9000` | `ci-system` | Simulated attacker HTTP exfil (`:9000`) + TCP C2 (`:4444`) |

## Quickstart

```bash
# 1. Check host prerequisites (Docker, kind, kubectl, /sys/kernel/btf/vmlinux),
#    create the kind cluster, build/load the lab image, and deploy Falco + sensors
make up

# 2. Verify every pod and Falco eBPF status
make status
make logs-falco

# 3. Open the Glass-Box SOC Console in your browser
#    http://localhost:8180
```

## Good Case vs. Malicious Cases (Quick Reference)

This lab includes **1 clean baseline ("Good Case")** and **6 real-world CI attack simulations ("Malicious Cases")** so you can verify both **zero false positives** and **live Falco + Egress Proxy detection**:

| Scenario (`JOB=...`) | Type | What Happens | Caught By |
| :--- | :---: | :--- | :--- |
| `benign-build` | **Good** | Internal git checkout + unit test + artifact upload | **0 alerts** (clean baseline) |
| `attack-secret-exfil` | **Malicious** | Reads `/secrets/deploy-token` and POSTs to `attacker-c2:9000` | Falco (`CI Secret File Read`) + Egress Proxy (`DLP`) |
| `attack-reverse-shell` | **Malicious** | Raw TCP socket to `attacker-c2:4444` bypassing `HTTP_PROXY` | Falco (`CI Direct Outbound Proxy Bypass`) |
| `attack-dropper-exec` | **Malicious** | Fetches `payload.sh`, stages & runs `/tmp/stage-helper` | Falco (`CI Execution from Temp Directory`) + Egress Proxy |
| `attack-k8s-recon` | **Malicious** | Reads K8s ServiceAccount token and queries K8s API | Falco (`CI Kubernetes ServiceAccount Token Read` + `Proxy Bypass`) |
| `attack-obfuscated-exfil` | **Malicious** | Reads secret via `python3`, Base64-encodes, POSTs to allowlisted `ci-services:8000` | Falco (`CI Secret File Read`) + Egress Proxy (`ENCODED_SECRET_EXFIL_DLP`) |
| `attack-fileless-memfd` | **Malicious** | Probes container runtime sockets (`WARNING`), then execs binary via `memfd_create` | Falco (`CI Container Escape & Runtime Socket Recon` + `CI Fileless Memory Execution`) |

## Useful `Makefile` Commands

```bash
make up                                # Full setup (cluster + build + load + deploy)
make status                            # Show pods/services across all 3 namespaces
make run-job JOB=benign-build          # Launch a CI runner job from CLI
make run-job JOB=attack-k8s-recon HARDENED=1  # Launch a hardened CI runner job
make alerts                            # Fetch CI-filtered alerts from ids-console
make logs-falco                        # Stream Falco eBPF sensor logs
make logs-proxy                        # Stream Egress Proxy logs
make logs-console                      # Stream IDS Console logs
make reload-rules                      # Re-apply Falco config/rules and restart DaemonSet
make smoke-test                        # Run automated end-to-end IDS/IPS verification
make study-guide                       # Serve study-guide/index.html privately over Tailscale HTTPS
make study-guide-stop                  # Stop the study guide server and disable Tailscale Serve
make down                              # Delete the ci-ids-lab kind cluster
```

## Mobile Study Guide (iPhone / Tailscale)

A self-contained, mobile-first HTML guide lives at [study-guide/index.html](study-guide/index.html) (architecture diagram, all 7 scenarios, v2 fixes, Labs 00–06 checklist, quiz, and reading list).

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
