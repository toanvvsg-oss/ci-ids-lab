# Lab 06 — Evasion Variants, Severity Tiers & Pre-Kill Forensics

In Labs 01–05, you blocked plaintext secret exfiltration, `/tmp` droppers, and ServiceAccount recon. Real attackers adapt. This lab tests two realistic evasion techniques and shows how layered IDS + pre-kill forensics close the gaps.

> **v4 Default Profile Note:** `make run-job` defaults to **`PROFILE=hardened`** (non-root UID `1000`, `readOnlyRootFilesystem: true`, `automountServiceAccountToken=false`, **no** PR `/secrets` mount, and **no** `CI_DEPLOY_TOKEN`). Part 1 below uses **`PROFILE=legacy`** to mount synthetic `/secrets/deploy-token`; Parts 2 and 3 run cleanly under the hardened default.

## What You'll Learn

1. **Allowlisted-domain & Base64 smuggling (`attack-obfuscated-exfil`)** — why domain allowlists and plaintext DLP regex are not enough.
2. **Fileless in-memory execution (`attack-fileless-memfd`)** — how `memfd_create()` bypasses *both* `readOnlyRootFilesystem: true` and `/tmp/*` path-based Falco rules.
3. **Severity tiering & alert deduplication** — distinguishing `WARNING` recon from `CRITICAL` execution/exfiltration and collapsing burst duplicates (`xN` badge).
4. **Pre-kill forensic snapshots** — preserving pod metadata and stdout logs *before* Auto-Quarantine deletes the pod.

---

## Part 1: Allowlisted Base64 Smuggling

Even when `egress-proxy` runs in **IPS (`block`)** mode, `ci-services.ci-system.svc.cluster.local:8000` is **allowlisted** for normal builds.

1. In the console (`http://localhost:8180`), switch **Egress Proxy** to **IPS (Block)** and turn **Auto-Quarantine** **OFF**.
2. Launch **`Attack: Allowlisted Base64 Smuggling`** (`attack-obfuscated-exfil`) with **`PROFILE=legacy`**:
   ```bash
   make run-job JOB=attack-obfuscated-exfil PROFILE=legacy
   ```
   *(Under the hardened default `PROFILE=hardened`, `/secrets/deploy-token` is not mounted on PR pods, so Python fails with `FileNotFoundError` before making the egress request.)*
3. Observe:
   - **Falco (`CRITICAL`)**: `CI Secret File Read` catches Python's native `open("/secrets/deploy-token")` — proving syscall monitoring beats matching only `cat`.
   - **Egress Proxy (`CRITICAL`, `blocked`)**: `scan_dlp()` decodes candidate Base64 / URL-encoded tokens inside the JSON payload and tags **`ENCODED_SECRET_EXFIL_DLP`**, returning **HTTP 403** even though the destination host is allowlisted.
   - **Pod attribution**: Egress Proxy alerts now resolve `source_ip` → `k8s_pod`, tying the network alert directly to the runner job.

---

## Part 2: Fileless `memfd_create()` & Runtime Socket Recon

In Lab 05, `PROFILE=hardened` (now the v4 default; legacy alias `HARDENED=1`) enabled `readOnlyRootFilesystem: true`, blocking `attack-dropper-exec` (`/tmp/stage-helper`). Watch what happens with `memfd_create()`:

1. Leave **Profile** set to **`hardened`** (default).
2. Launch **`Attack: Fileless memfd + Socket Recon`**:
   ```bash
   make run-job JOB=attack-fileless-memfd PROFILE=hardened
   ```
3. Observe two distinct severity tiers:
   - **`WARNING` (`CI Container Escape & Runtime Socket Recon`)**: probing `/var/run/docker.sock` and `/run/containerd/containerd.sock` alerts without terminating the pod.
   - **`CRITICAL` (`CI Fileless Memory Execution`)**: Python copies `/usr/bin/id` into an anonymous in-memory fd (`os.memfd_create("ci_worker", 0)`) and executes it via `/proc/self/fd/<fd>`. It **succeeds despite `readOnlyRootFilesystem: true`**, and is caught by Falco matching `proc.is_exe_from_memfd = true` / `memfd:`.

---

## Part 3: Pre-Kill Forensic Snapshot on Auto-Quarantine

Previously, deleting a pod immediately (`gracePeriodSeconds=0`) wiped its stdout logs and metadata before an analyst could inspect them.

1. Turn **Auto-Quarantine** **ON**.
2. Launch `attack-reverse-shell`:
   ```bash
   make run-job JOB=attack-reverse-shell
   ```
3. In Panel **5 (Auto-Quarantine Actions)**, expand **`Forensic snapshot (pre-kill)`**.
4. In Panel **2 (CI Jobs & Pod Logs)**, expand **`Pod stdout`** for the quarantined job — `ids-console` serves the cached pre-kill snapshot even after the pod is deleted from Kubernetes.

---

## Notes on What Still Evades Simple Proxies

- **Closed `:8000` bypass loophole**: Earlier, `CI Direct Outbound Proxy Bypass` excluded `fd.sport != 8000`, allowing a pod using `--noproxy '*'` to talk straight to `ci-services:8000` or `ids-console:8000` undetected. That exemption is now removed.
- **Chunked Transfer-Encoding**: `egress-proxy` now decodes `Transfer-Encoding: chunked` bodies before running `scan_dlp()`, closing the chunked DLP bypass.
- **Encrypted HTTPS (`CONNECT`)**: `egress-proxy` enforces domain allowlists on `CONNECT host:port`, but cannot inspect encrypted payload bytes without TLS interception—which is why combining L7 proxy controls with eBPF host sensors (Falco) is essential.
