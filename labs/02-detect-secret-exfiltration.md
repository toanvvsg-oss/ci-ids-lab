# Lab 02 — Detecting & Blocking Secret Exfiltration (IDS vs IPS)

**Goal:** Observe **dual-layer detection** when a compromised build script steals a CI deploy token, then flip the Egress Proxy from **IDS (Detect)** mode to **IPS (Block)** mode to stop exfiltration before data leaves the cluster.

> **v4 Default Profile Note:** `make run-job` defaults to **`PROFILE=hardened`** (non-root UID `1000`, `readOnlyRootFilesystem: true`, `automountServiceAccountToken=false`, **no** PR `/secrets` mount, and **no** `CI_DEPLOY_TOKEN`). If you run `attack-secret-exfil` under the hardened default, the script prints `[attack-secret-exfil] Secret /secrets/deploy-token not readable!` and exits `1` because the secret is absent. Pass **`PROFILE=legacy`** below to mount the classroom synthetic `/secrets/deploy-token`.

---

## Part A: Run in IDS (`detect`) Mode

1. Ensure the header toggle in `http://localhost:8180` shows **IDS (Detect)** active, and click **Clear Telemetry**.
2. Launch **Attack: Secret Exfiltration** from the UI (**Profile: legacy**) or CLI:

```bash
make run-job JOB=attack-secret-exfil PROFILE=legacy
```

3. Watch the **Unified Security Alerts** panel and **Attacker C2 Loot** panel (or check `http://localhost:8181/api/loot`).

**What happened:**
- **Falco (Kernel Syscall Layer)** fired `CI Secret File Read` (`CRITICAL`) because the runner process opened `/secrets/deploy-token` via `openat`.
- **Egress Proxy (Network L7 Layer)** fired `Egress Secret Exfiltration (DLP)` (`CRITICAL`) with reasons `UNALLOWLISTED_DOMAIN` (`attacker-c2.ci-system.svc.cluster.local:9000` is not in the allowlist) and `SECRET_EXFIL_DLP` (`ci_prod_secret_...` matched in headers and body).
- **Important IDS lesson:** Because the proxy was in **IDS (`detect`)** mode, it **alerted AND forwarded** the request — so `attacker-c2` still captured the stolen secret!

---

## Part B: Switch to IPS (`block`) Mode

1. In `http://localhost:8180`, click **IPS (Block)** on the Egress Proxy toggle (and **Clear Telemetry**).
   *(Or via API with operator auth: `curl -s -X POST http://localhost:8180/api/proxy/config -H "X-Operator-Token: $(make -s operator-token)" -H 'Content-Type: application/json' -d '{"mode":"block"}'`)*
2. Re-run the exact same attack using `PROFILE=legacy`:

```bash
make run-job JOB=attack-secret-exfil PROFILE=legacy
```

3. Expand the new job's **Pod stdout** in panel 2 and check **Attacker C2 Loot**.

**Expected result:**
- The runner prints `Egress HTTP response code: 403` and `Blocked by CI Egress IPS`.
- Both Falco and Egress Proxy still emit `CRITICAL` alerts (`action: blocked`).
- **Attacker C2 Loot remains empty (`0 loot`)** — the secret never reached `attacker-c2`.

4. Flip Egress Proxy back to **IDS (Detect)** before moving to Lab 03.

**Next:** [Lab 03 — Proxy Bypass & Kernel eBPF Detection](03-proxy-bypass-and-ebpf-detection.md)
