# Lab 07 — Realistic Supply-Chain Attacks, Context Tuning & Covert Channels

In Lab 06 you tested Base64 smuggling and fileless `memfd_create()` execution. Real-world CI/CD compromises push even harder: build hooks stay green, split or hex-encode secrets, tunnel bytes over DNS, tamper with artifacts instead of stealing credentials, and run inside noisy build environments where over-broad rules cause alert fatigue.

## What You'll Learn

1. **Context-aware false-positive tuning (`benign-noisy-build`)** — separating `STAGE=pr` from `STAGE=release` so legitimate release signing does not trigger `CI Secret File Read`.
2. **Supply-chain PR trojan & multi-stage correlation (`attack-supply-chain-pr`)** — catching green-build plugins that scrape `/proc/self/environ`, probe runtime sockets, and exfiltrate via hex-encoded or split requests.
3. **DNS tunneling over UDP `:53` (`attack-dns-exfil`)** — detecting covert exfiltration that never touches `HTTP_PROXY`.
4. **Build integrity & artifact provenance tampering (`attack-artifact-poisoning`)** — alerting when uploaded artifacts do not match the expected source SHA-256 or contain injected backdoor markers.

---

## Part 1: Context-Aware False-Positive Tuning (`benign-noisy-build`)

Production builds are noisy: they generate scripts under `.build-cache/`, spawn helper shells, and during **release** jobs legitimately read signing secrets.

1. Run the noisy build in **PR** stage:
   ```bash
   make run-job JOB=benign-noisy-build STAGE=pr
   ```
   The runner creates and executes `/workspace/.build-cache/run-suite.py` (not `/tmp`), spawns a benign subshell, and skips `/secrets/deploy-token`. Result: **0 CI alerts**, **0 loot**.
2. Now run it in **Release** stage:
   ```bash
   make run-job JOB=benign-noisy-build STAGE=release
   ```
   The pod carries label `ci-stage=release`. It reads `/secrets/deploy-token` to compute an HMAC-SHA256 release signature and uploads the artifact without transmitting the secret. Because Falco's `CI Secret File Read` rule exempts `k8s.pod.label[ci-stage] = "release"`, you still get **0 CI alerts** and **0 loot**—while PR pods remain strictly monitored.

   > **Note (Production):** Never trust self-applied pod labels. In production, enforce `ci-stage=release` via Kubernetes RBAC and an admission policy (**Kyverno** / **OPA Gatekeeper**) so untrusted PR jobs cannot label themselves as `release`.

---

## Part 2: Supply-Chain PR Trojan, Hex/Split DLP & Multi-Stage Correlation

A compromised test dependency hook (`conftest.py` / plugin) rarely crashes the pipeline. It prints green unit tests while quietly stealing secrets.

1. Set **Egress Proxy** to **IPS (Block)** and **Auto-Quarantine** to **OFF**.
2. Run an **unhardened PR** trojan:
   ```bash
   make run-job JOB=attack-supply-chain-pr STAGE=pr HARDENED=0
   ```
3. Observe layered detection even though the Job finishes **`Succeeded` (green build)**:
   - **Falco (`WARNING`)**: `CI Process Environment Scraping` catches reads of `/proc/self/environ`.
   - **Falco (`WARNING`)**: `CI Container Escape & Runtime Socket Recon` catches probing `/var/run/docker.sock`.
   - **`ids-console` (`CRITICAL`)**: `CI Correlated Multi-Stage Intrusion` correlates two distinct `WARNING` rules on the same pod within 60 seconds and escalates the incident.
   - **Egress Proxy (`CRITICAL`, `blocked`)**:
     - **`ENCODED_SECRET_EXFIL_DLP`** blocks the **hex-encoded** token sent to allowlisted `ci-services:8000`.
     - **`SPLIT_SECRET_EXFIL_DLP`** reconstructs two half-token POSTs across a 30-second per-IP sliding window and blocks the exfiltration to `attacker-c2:9000`.
4. Now turn **Auto-Quarantine** **ON**, switch proxy back to **Detect**, and rerun with **`HARDENED=1`**:
   ```bash
   make run-job JOB=attack-supply-chain-pr STAGE=pr HARDENED=1
   ```
   - Hardened PR pods **do not inject `CI_DEPLOY_TOKEN`**, so `attacker-c2` captures **0 loot**. *(In this lab, the `/secrets/deploy-token` volume mount remains on hardened PR pods solely for backward compatibility with Labs 01–06; in production, omit both env secrets and secret volume mounts from PR runners.)*
   - Even with no direct `CRITICAL` Falco rule firing, the two `WARNING` alerts escalate to `CI Correlated Multi-Stage Intrusion` (`CRITICAL`), triggering **Auto-Quarantine** on the pod.

---

## Part 3: DNS Tunneling over UDP `:53`

Some attackers bypass `HTTP_PROXY` completely by encoding secrets into DNS subdomain labels (`<hex>.exfil.c2.local`) and querying an external resolver over UDP port `53`.

1. Turn **Auto-Quarantine** **OFF** and keep proxy in **Detect** mode.
2. Launch **`attack-dns-exfil`**:
   ```bash
   make run-job JOB=attack-dns-exfil
   ```
3. Observe:
   - **Egress Proxy**: sees **0 requests** (UDP `:53` bypasses HTTP proxies).
   - **Falco (`CRITICAL`)**: `CI Unauthorized DNS Exfiltration` catches the direct UDP `:53` socket to a non-CoreDNS IP.
   - **Attacker C2 (`/api/loot`)**: records a `dns_exfil` entry containing the decoded `ci_prod_secret_` token.

---

## Part 4: Build Integrity & Artifact Provenance Tampering

Not every CI attack steals credentials or contacts an external C2. Supply-chain attackers can silently alter source code between checkout and artifact upload.

1. Launch **`attack-artifact-poisoning`**:
   ```bash
   make run-job JOB=attack-artifact-poisoning
   ```
2. This job never reads `/secrets/`, never touches `/proc/*/environ`, never executes from `/tmp` or `memfd`, and never contacts `attacker-c2`.
3. Instead, it appends `# TAMPERED_BUILD_MARKER: unexpected-diff` to the checked-out `/workspace/app.py` and uploads the poisoned artifact to `ci-services`.
4. **`ci-services` (`CRITICAL`)** detects both **`SOURCE_SHA256_MISMATCH`** and **`TAMPER_MARKER_DETECTED`**, posting **`CI Artifact Integrity / Provenance Mismatch`** directly to `ids-console` (`/api/alerts/integrity`) with `k8s_pod` attributed via `X-Forwarded-For` from `egress-proxy`, and **0 attacker loot**.

---

## Part 5: Production Takeaways

- **Eliminate static secrets in PR builds**: Use short-lived **OIDC federation** (GitHub Actions / GitLab OIDC → STS/Vault) scoped strictly to `release` environments and protected branches.
- **Lock down DNS egress**: Enforce **CoreDNS-only** egress on UDP/TCP `:53` with **Cilium / Calico `NetworkPolicy`** (or DNS logging/firewalls) so compromised pods cannot reach arbitrary resolvers directly.
- **Enforce build provenance (SLSA)**: Generate signed **SLSA provenance** attestations and SBOMs inside isolated builders, and verify artifact signatures/digests at admission time (e.g. **Sigstore Cosign** + Kyverno/OPA Gatekeeper).
- **Correlate weak signals**: Individual `WARNING` events (`/proc` scraping, socket checks, `UNINSPECTED_TLS_TUNNEL`) are easy to ignore alone; correlating distinct behaviors per pod within a short window surfaces stealthy multi-stage intrusions without overwhelming analysts.
