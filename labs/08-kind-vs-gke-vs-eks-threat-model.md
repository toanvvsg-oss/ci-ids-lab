# Lab 08 — Deep Dive: `kind` vs. GKE vs. EKS (Defender & Offender Threat Model)

Labs 00–07 run on a local `kind` cluster so you can inspect every syscall, HTTP request, and alert in a glass box. Moving CI/CD runners to **Google Kubernetes Engine (GKE)** or **Amazon EKS** dramatically changes the security landscape—for **both defenders and attackers**.

This reference guide compares **`kind`**, **GKE (Standard & Autopilot)**, and **EKS (EC2/Karpenter & Fargate)** across networking, identity, runtime eBPF sensors, DNS, supply-chain provenance, and cloud-specific threat models.

---

## 1. Side-by-Side Architecture Matrix

| Control Layer | Local `kind` (`ci-ids-lab`) | GKE (Standard & Autopilot) | EKS (EC2 / Karpenter & Fargate) |
| :--- | :--- | :--- | :--- |
| **CNI & NetworkPolicy** | `kindnet` (does **not** enforce `NetworkPolicy`) | **GKE Dataplane V2** (Cilium eBPF): enforces `NetworkPolicy` + `FQDNNetworkPolicy` synchronously in kernel | **AWS VPC CNI** (pod gets real VPC ENI IP) + native eBPF Network Policy (or Cilium/Calico) + **Security Groups for Pods (SGP)** |
| **DNS & Covert Channels** | CoreDNS (`10.96.0.10`), no query logs, forwards externally | `kube-dns` / **Cloud DNS for GKE** (VPC-allocated IP or NodeLocal `169.254.20.10`) + **Cloud DNS Logging** + **Response Policies** | CoreDNS (`10.100.0.10` / `172.20.0.10`) + **Route 53 Resolver Query Logging** + **Route 53 DNS Firewall** |
| **Identity & Secrets** | Static K8s `Secret` (`/secrets/`, `CI_DEPLOY_TOKEN`) | **Workload Identity Federation for GKE** (intercepts `169.254.169.254`, mints short-lived SA-scoped IAM tokens) | **EKS Pod Identity** (`169.254.170.23`) or **IRSA** (projected OIDC JWT exchanged via `sts:AssumeRoleWithWebIdentity`) |
| **Node Metadata Target** | None (only K8s API + mounted SA token) | `169.254.169.254` (`Metadata-Flavor: Google`) — exposes node GCE SA if Workload Identity is OFF | `169.254.169.254` (**IMDSv1 / IMDSv2**) — exposes node EC2 IAM Role if IMDSv1 is ON or **IMDSv2 hop limit = 2** |
| **L7 Egress & "Living Off Cloud"** | Single Python `egress-proxy` (`:3128`) | **Cloud NAT + GCP Secure Web Proxy (SWP)** + **VPC Service Controls (VPC-SC)** (blocks exfil to attacker GCS buckets) | **AWS Network Firewall** (FQDN/TLS inspection) + **S3/ECR VPC Endpoint Policies** (`aws:ResourceOrgID`) |
| **Runtime eBPF Sensor** | Privileged Falco `modern_ebpf` DaemonSet | **Standard (COS):** Falco `modern_ebpf` / Tetragon. **Autopilot:** blocks arbitrary privileged DaemonSets → use **GKE Security Posture** / allowlisted partner agents | **EC2/AL2023/Bottlerocket:** Falco `modern_ebpf`, **Cilium Tetragon**, or **Amazon GuardDuty EKS Runtime Monitoring**. **Fargate:** GuardDuty Fargate runtime monitoring (no DaemonSets) |
| **Untrusted PR Sandboxing** | Standard Linux containers (runc) | **GKE Sandbox (gVisor)** (`runtimeClassName: gvisor`) + dedicated tainted PR node pools | Dedicated **Karpenter** tainted/spot PR NodePools + Bottlerocket/SELinux (or Kata/Firecracker on bare-metal) |
| **Admission & Provenance** | None applied (labels self-asserted) | Native `ValidatingAdmissionPolicy` / Kyverno + **Binary Authorization** (signed images & SLSA attestations) | Native `ValidatingAdmissionPolicy` / Kyverno + **Sigstore Cosign / AWS Signer** verification |

---

## 2. The Offender / Threat-Model Perspective (How Attack Paths Shift)

Understanding how a compromised CI job adapts across `kind`, GKE, and EKS helps you prioritize real defenses instead of chasing low-impact signatures.

### A. Credential & Identity Pivoting
* **On `kind`:** The main prizes are static mounted secrets (`/secrets/deploy-token`), `os.environ` (`CI_DEPLOY_TOKEN`), and the K8s ServiceAccount token (`/var/run/secrets/kubernetes.io/serviceaccount/token`).
* **On GKE:**
  * If **Workload Identity is disabled** on a GKE Standard node pool, a compromised runner queries `http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token` (with header `Metadata-Flavor: Google`) to inherit the **node's GCE Service Account** (which frequently has Artifact Registry push, GCS read/write, or Cloud Logging/Monitoring scopes).
  * If legacy metadata endpoints weren't disabled, instance metadata attributes (`kube-env`) historically leaked bootstrap material.
  * When **Workload Identity IS enabled**, the metadata server returns only the pod's own short-lived K8s-bound IAM identity—so attackers shift to **scope abuse** (can a PR runner assume a release builder role, write to a shared GCS build cache, or push to Artifact Registry?).
* **On EKS:**
  * The #1 cloud misconfiguration on EKS is leaving **EC2 IMDSv1 enabled** or setting **IMDSv2 `HttpPutResponseHopLimit: 2`** (the default in many Terraform/node-group templates so containers can reach IMDS!). Because a pod-to-node packet traverses 1 extra virtual hop (veth/bridge), `hop_limit=2` allows **any pod** to fetch the **EC2 worker node IAM Role** from `169.254.169.254`.
  * Even with `hop_limit=1`, attackers inspect **IRSA** projected tokens (`/var/run/secrets/eks.amazonaws.com/serviceaccount/token`) or **EKS Pod Identity** (`AWS_CONTAINER_CREDENTIALS_FULL_URI` on `169.254.170.23`) to see if an overly broad IAM role (e.g., `s3:*`, `ecr:*`, `secretsmanager:GetSecretValue`) was attached to the CI runner ServiceAccount.

### B. Egress Bypass & "Living Off Cloud"
* **On `kind`:** Direct TCP (`attack-reverse-shell`) and rogue UDP `:53` (`attack-dns-exfil`) succeed at the network layer because `kindnet` ignores `NetworkPolicy`; only Falco observes them asynchronously.
* **On GKE & EKS:**
  * Once Dataplane V2 (GKE) or VPC CNI Network Policy / Cilium (EKS) enforces default-deny egress, raw TCP/UDP proxy bypasses fail synchronously in the kernel.
  * Attackers adapt to **allowed cloud control planes ("Living Off Cloud")**:
    * **DNS tunneling through managed DNS:** Querying `<encoded>.attacker.tld` through `kube-dns` / CoreDNS so **Cloud DNS** or **Route 53 Resolver** recurses it out to the attacker's authoritative nameserver.
    * **Allowlisted cloud APIs over HTTPS:** Because CI builds legitimately talk to `storage.googleapis.com`, `s3.amazonaws.com`, `github.com`, or `pypi.org`, an attacker uses HTTPS to upload stolen tokens to *their own* external GCS bucket, S3 bucket, or GitHub Gist—completely bypassing domain-only allowlists and non-MITM proxies (`H2`).
    * **Build log & artifact exfiltration:** Printing encoded tokens to CI stdout (`tj-actions/changed-files` style) or smuggling them inside a legitimate artifact upload to Artifact Registry / ECR.

### C. Container Escape, Node Pivoting & Lateral Movement
* **On `kind`:** Single control-plane node; runtime socket probes (`/var/run/docker.sock`) or `memfd_create` test host-sensor visibility.
* **On GKE & EKS:**
  * **Shared runner nodes (noisy neighbors):** If untrusted PR jobs and trusted Release jobs run on the same worker node, a container escape (via kernel CVE, privileged Docker-in-Docker `dind`, or mounted `/var/run/docker.sock` / `containerd.sock`) compromises **every pod on that node**—including release builds and their credentials!
  * **VPC flat networking (EKS VPC CNI / GKE VPC-native Alias IPs):** Pods have routable VPC IPs. Without strict egress NetworkPolicy / Security Groups for Pods, a compromised runner can probe **internal VPC databases (RDS/Cloud SQL), Redis, Vault, Jenkins, or private GitLab instances** across the VPC!
  * **Async detection race (`H3`):** Short-lived exfiltration or credential-read commands finish in `<10ms`, beating async Falco → webhook → pod-delete quarantine (`~500ms+`).

### D. Supply-Chain & Persistence (No Secret Theft Needed)
* Instead of stealing secrets at all, attackers poison:
  1. **Shared CI build caches** (GCS / S3 / GitHub Actions cache) written by a PR job and later consumed by a Release build.
  2. **Container registries** (pushing a tagged image to Artifact Registry / ECR if PR runners share write credentials).
  3. **Build outputs** (`attack-artifact-poisoning`) when registries accept unsigned artifacts without verifiable SLSA provenance.

---

## 3. The Defender / Platform Engineer Playbook

What changes when you take the lessons from `ci-ids-lab` into production GKE or EKS?

### Why Lab Assumptions Must Change in Production
1. **Never hardcode `10.96.0.10` for DNS rules:** GKE and EKS assign cluster DNS IPs from VPC service CIDRs (or NodeLocal DNSCache `169.254.20.10`). Parameterize or enforce at CNI/DNS-firewall layer.
2. **Replace single-pod Python proxy:** Use **GCP Secure Web Proxy (SWP)**, **AWS Network Firewall**, or **Cilium Envoy L7**—and beware URL parser differentials (`H8a` `userinfo@`) and port-stripping in custom proxies.
3. **Replace live `resolve_pod_by_ip()` API polling:** High pod churn in CI causes K8s API throttling and misses fast-exiting pods (`None` attribution). Use a **Kubernetes Informer/Watch cache** or kernel eBPF cgroup metadata directly.
4. **Never trust self-asserted pod labels (`H7`):** Enforce `ci-stage` via `ValidatingAdmissionPolicy` / Kyverno—and better yet, split PR and Release into **separate namespaces AND separate node pools**.

---

### Production Hardening Checklist — GKE

* [ ] **Cluster & Networking:**
  * Enable **GKE Dataplane V2** (Cilium eBPF) and apply default-deny egress `NetworkPolicy` + `FQDNNetworkPolicy` to `ci-runners-pr`.
  * Route external runner egress through **Cloud NAT + GCP Secure Web Proxy (SWP)** (explicit allowlist with TLS/SNI inspection where needed).
  * Enable **Cloud DNS Logging** + **Cloud DNS Response Policies**; restrict external DNS forwarding for PR runners.
  * Wrap sensitive GCP APIs (GCS, Artifact Registry, Secret Manager) in **VPC Service Controls (VPC-SC)** so a runner cannot write to an attacker's external GCP project even over `storage.googleapis.com`.
* [ ] **Identity & Isolation:**
  * Enable **Workload Identity Federation for GKE** on every node pool (blocks GCE node metadata theft).
  * Separate `ci-runners-pr` (zero prod IAM bindings, zero prod K8s Secrets) from `ci-runners-release` (short-lived release-scoped IAM).
  * Run untrusted PR jobs in **GKE Sandbox (`runtimeClassName: gvisor`)** on dedicated tainted node pools (`ci-stage=pr:NoSchedule`).
* [ ] **Runtime & Supply Chain:**
  * On GKE Standard (COS), run Falco `modern_ebpf` + **Cilium Tetragon** (synchronous `Sigkill` on forbidden exec/writes). On Autopilot, enable **GKE Security Posture / Workload Threat Detection**.
  * Enforce **Pod Security Admission (`restricted`)** + `ValidatingAdmissionPolicy` (`runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `automountServiceAccountToken: false`, no `hostPath`).
  * Require **Binary Authorization** + signed **SLSA provenance** (Cloud Build / Sigstore Cosign) before deploying built images.

---

### Production Hardening Checklist — EKS

* [ ] **Node Metadata & Identity (Critical First Step):**
  * Enforce **IMDSv2 (`HttpTokens: required`)** AND **`HttpPutResponseHopLimit: 1`** on every EKS worker node / Karpenter `EC2NodeClass` so pods cannot reach the EC2 node IAM role.
  * Use **EKS Pod Identity** (or **IRSA**) with least-privilege IAM roles scoped strictly per namespace (`ci-runners-pr` vs `ci-runners-release`) and `StringEquals` OIDC subject/audience conditions.
* [ ] **Networking & DNS:**
  * Enable **Amazon VPC CNI Network Policy** (or **Cilium** in ENI mode) with default-deny egress + **Security Groups for Pods (SGP)** to block lateral movement to internal RDS/Redis/Vault subnets.
  * Enable **Route 53 Resolver Query Logging** + **Route 53 Resolver DNS Firewall** (fail-closed allowlist of permitted FQDNs for CI runner subnets).
  * Deploy **S3 & ECR VPC Endpoints** with **Endpoint Policies** enforcing `aws:ResourceOrgID` / `aws:PrincipalOrgID` so runners can only reach *your* AWS Organization's buckets and registries—closing the "Living Off AWS" `s3.amazonaws.com` bypass!
  * Route external HTTPS egress through **AWS Network Firewall** (or Squid/Envoy proxy cluster) with strict domain/SNI rules.
* [ ] **Compute Isolation, Runtime & Supply Chain:**
  * Use **Karpenter** with separate `NodePool`s + taints for untrusted PR runners vs. Release runners (never co-locate PR and Release on the same EC2 instance; use Bottlerocket or AL2023 + rootless Kaniko/BuildKit instead of privileged `dind`).
  * Enable **Amazon GuardDuty EKS Runtime Monitoring** (managed eBPF sensor across EC2 & Fargate) and optionally pair with **Falco (`modern_ebpf`)** + **Cilium Tetragon** (synchronous eBPF `Sigkill`) on EC2 nodes.
  * Enforce **Pod Security Admission (`restricted`)** + **Kyverno / `ValidatingAdmissionPolicy`** to verify signed **Sigstore Cosign / AWS Signer** attestations and reject unsigned or tampered build artifacts.

---

## 4. Key Mental Model: What Transfers 1:1 vs. What Changes

| Concept Learned in `ci-ids-lab` (`kind`) | How It Maps to GKE / EKS |
| :--- | :--- |
| Falco `modern_ebpf` catches raw TCP/DNS bypasses | Still vital for runtime visibility, paired with **Tetragon / GuardDuty / GKE Security Posture** for synchronous blocking |
| `egress-proxy` allowlist + DLP | Scales out to **GCP SWP / AWS Network Firewall + VPC-SC / VPC Endpoint Org Policies** (eliminating "Living Off Cloud") |
| `ci-stage=pr` vs `release` Falco exemption | Upgraded to **separate namespaces + separate NodePools + Workload Identity / EKS Pod Identity** (never rely on labels alone) |
| `attack-k8s-recon` (K8s SA token) | Expands to **Cloud Metadata (`169.254.169.254`)** — lock down with Workload Identity (GKE) and IMDSv2 `HopLimit=1` (EKS) |
| `attack-dns-exfil` (UDP `:53`) | Expands to **managed DNS recursion** — lock down with **Cloud DNS Response Policies** (GKE) and **Route 53 DNS Firewall** (EKS) |
| `attack-artifact-poisoning` (SHA-256 check) | Upgraded to **fail-closed signed SLSA provenance** via **Binary Authorization** (GKE) or **Kyverno + Cosign / AWS Signer** (EKS) |
