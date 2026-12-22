# Lab 07 — Realistic Supply-Chain Attacks, Context Tuning & Covert Channels

In Lab 06 you tested Base64 smuggling and fileless `memfd_create()` execution. Real-world CI/CD compromises push even harder: build hooks stay green, split or hex-encode secrets, tunnel bytes over DNS, tamper with artifacts instead of stealing credentials, and run inside noisy build environments where over-broad rules cause alert fatigue.

> **v4 Default Profile Note:** `make run-job` defaults to **`PROFILE=hardened`** (non-root UID `1000`, `readOnlyRootFilesystem: true`, `automountServiceAccountToken=false`, **no** PR `/secrets` mount, and **no** `CI_DEPLOY_TOKEN`). Classroom exercises that need synthetic `/secrets/deploy-token` or `CI_DEPLOY_TOKEN` explicitly pass **`PROFILE=legacy`** below. *(Legacy `HARDENED=0|1` still maps to `PROFILE=legacy|hardened` for backward compatibility.)*

## What You'll Learn

1. **Context-aware false-positive tuning (`benign-noisy-build`)** — separating `STAGE=pr` from `STAGE=release` so legitimate release signing (`/secrets/release-signing-key` only) does not trigger `CI Secret File Read`.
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
   The runner creates and executes `/workspace/.build-cache/run-suite.py` (not `/tmp`), spawns a benign subshell, and skips `/secrets/`. Result: **0 CI alerts**, **0 loot**.
2. Now run it in **Release** stage (`PROFILE=hardened`, default):
   ```bash
   make run-job JOB=benign-noisy-build STAGE=release
   ```
   The pod runs as ServiceAccount `ci-release-signer` with label `ci-role=release-signer` and mounts **only** `/secrets/release-signing-key` (never `/secrets/deploy-token`). It computes an HMAC-SHA256 release signature and uploads the artifact without transmitting the key. Because Falco's `CI Secret File Read` rule strictly exempts only `k8s.pod.label[ci-role] = "release-signer" and fd.name = "/secrets/release-signing-key"`, you still get **0 CI alerts** and **0 loot**—while reading `/secrets/deploy-token` or `/etc/shadow` still alerts `CRITICAL` even inside a release-signer pod.

   > **Historical v3 vs. v4:** In historical v3, release pods used `ci-stage=release` and read `/secrets/deploy-token`, and the rule exempted all `/secrets/` reads for that label. In v4, release signing is narrowed to `/secrets/release-signing-key` under `ci-role=release-signer`.
   >
   > **Note (Production):** Never trust self-applied pod labels. In production, enforce `ci-role=release-signer` / `ci-stage=release` via Kubernetes RBAC and an admission policy (**Kyverno** / **OPA Gatekeeper** / `ValidatingAdmissionPolicy`) so untrusted PR jobs cannot label themselves as `release-signer`.

---

## Part 2: Supply-Chain PR Trojan, Hex/Split DLP & Multi-Stage Correlation

A compromised test dependency hook (`conftest.py` / plugin) rarely crashes the pipeline. It prints green unit tests while quietly stealing secrets.

1. Set **Egress Proxy** to **IPS (Block)** and **Auto-Quarantine** to **OFF**.
2. Run a **legacy PR** trojan (`PROFILE=legacy` mounts synthetic secrets and injects `CI_DEPLOY_TOKEN`):
   ```bash
   make run-job JOB=attack-supply-chain-pr STAGE=pr PROFILE=legacy
   ```
3. Observe layered detection even though the Job finishes **`Succeeded` (green build)**:
   - **Falco (`WARNING`)**: `CI Process Environment Scraping` catches reads of `/proc/self/environ`.
   - **Falco (`WARNING`)**: `CI Container Escape & Runtime Socket Recon` catches probing `/var/run/docker.sock`.
   - **`ids-console` (`CRITICAL`)**: `CI Correlated Multi-Stage Intrusion` correlates two distinct `WARNING` rules on the same resolved `pod_uid` within 60 seconds and escalates the incident.
   - **Egress Proxy (`CRITICAL`, `blocked`)**:
     - **`ENCODED_SECRET_EXFIL_DLP`** blocks the **hex-encoded** token sent to allowlisted `ci-services:8000`.
     - **`SPLIT_SECRET_EXFIL_DLP`** reconstructs two half-token POSTs across a 30-second sliding window and blocks the exfiltration to `attacker-c2:9000`.
4. Now turn **Auto-Quarantine** **ON**, switch proxy back to **Detect**, and rerun with the default **`PROFILE=hardened`**:
   ```bash
   make run-job JOB=attack-supply-chain-pr STAGE=pr PROFILE=hardened
   ```
   - In **v4** (unlike historical v3, which left `/secrets` mounted on hardened PR pods for Labs 01–06 compatibility), hardened PR pods inject **no** `CI_DEPLOY_TOKEN` and mount **no** `/secrets` directory (`SECRETS_DIR_PRESENT=False`, `CI_DEPLOY_TOKEN present=False`), so `attacker-c2` captures **0 loot** and hex/split transmission is skipped.
   - Even with no direct `CRITICAL` Falco rule firing, the two `WARNING` alerts escalate to `CI Correlated Multi-Stage Intrusion` (`CRITICAL`), triggering **Auto-Quarantine** on the exact `pod_uid`.

---

## Part 3: DNS Tunneling over UDP `:53`

Some attackers bypass `HTTP_PROXY` completely by encoding secrets into DNS subdomain labels (`<hex>.exfil.c2.local`) and querying an external resolver over UDP port `53`.

1. Turn **Auto-Quarantine** **OFF** and keep proxy in **Detect** mode.
2. Launch **`attack-dns-exfil`** with **`PROFILE=legacy`**:
   ```bash
   make run-job JOB=attack-dns-exfil PROFILE=legacy
   ```
   *(What happens under default `PROFILE=hardened`? Because neither `/secrets/deploy-token` nor `CI_DEPLOY_TOKEN` exists on hardened PR pods, the script prints `[attack-dns-exfil] No test token found.` and exits `0` without sending any DNS query.)*
3. Observe:
   - **Egress Proxy**: sees **0 requests** (UDP `:53` bypasses HTTP proxies).
   - **Falco (`CRITICAL`)**: `CI Unauthorized DNS Exfiltration` catches the direct UDP `:53` socket to a non-CoreDNS IP.
   - **Attacker C2 (`/api/loot`)**: records a `dns_exfil` entry containing the decoded `ci_prod_secret_` token.

---

## Part 4: Build Integrity & Artifact Provenance Tampering

Not every CI attack steals credentials or contacts an external C2. Supply-chain attackers can silently alter source code between checkout and artifact upload.

1. Launch **`attack-artifact-poisoning`** (runs under default `PROFILE=hardened` — requires no `/secrets` or SA token):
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
