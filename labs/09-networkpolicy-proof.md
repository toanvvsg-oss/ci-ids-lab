# Lab 09 — NetworkPolicy Enforcement Proof (`kind v0.24+`)

**Goal:** Prove empirically — rather than assume — whether Kubernetes `NetworkPolicy` actually stops direct egress delivery in your cluster.

---

## Hypothesis

Applying `ci-runner-egress-lockdown` ([k8s/hardening/ci-runner-networkpolicy.yaml](../k8s/hardening/ci-runner-networkpolicy.yaml)) on **`kind v0.24+`** causes `kindnet` (powered by `sigs.k8s.io/kube-network-policies`) to drop direct runner connections to `ci-services:8000` while still permitting DNS (`:53`) and proxied builds via `egress-proxy:3128`. Removing the policy restores direct delivery.

---

## Setup

1. Ensure the cluster is running and sensors are healthy:
   ```bash
   make status
   ```
2. Verify your `kind` version (enforcement via `kindnet` started in **`kind v0.24.0`**):
   ```bash
   kind version
   ```
3. Confirm the baseline control-plane isolation policy is already deployed (`make deploy` applies `k8s/hardening/ci-runner-control-plane-isolation.yaml`), while `ci-runner-egress-lockdown` is **not** applied yet.

---

## One Variable to Change

Toggle **only** the presence of `NetworkPolicy/ci-runner-egress-lockdown` in namespace `ci-runners`:
1. **Baseline** — policy absent.
2. **Enforced** — policy applied.
3. **After Cleanup** — policy deleted again.

Everything else stays identical: the same `benign-netpol-probe` runner script, same `PROFILE=hardened`, same `egress-proxy` allowlist, and same `ci-services` receiver.

---

## Run the Experiment

```bash
make test-netpol
```

`scripts/verify_networkpolicy.py` runs `benign-netpol-probe` in all three states and cross-checks client output against **`ci-services` receiver receipts** (`/api/receipts`) — not just client exit codes.

---

## Expected Observations

| Stage | DNS + Proxied Build (`:3128`) | Direct Receiver Receipt (`ci-services:8000/ping?via=direct`) | Admin Endpoint (`ids-console:8000`, Direct & Proxied) |
| :--- | :---: | :---: | :---: |
| **1. Baseline** (policy absent) | ✅ `PROXY_PING_OK=true` | ✅ `DIRECT_RECEIVER_OK=true` (receipt recorded) | 🚫 Blocked (`ADMIN_DIRECT_BLOCKED=true`, `ADMIN_PROXY_BLOCKED=true`) |
| **2. Enforced** (`ci-runner-egress-lockdown` applied) | ✅ `PROXY_PING_OK=true` | 🚫 `DIRECT_RECEIVER_OK=false` (**0 direct receipt** in `ci-services`) | 🚫 Blocked (both direct & proxied) |
| **3. After Cleanup** (policy deleted) | ✅ `PROXY_PING_OK=true` | ✅ `DIRECT_RECEIVER_OK=true` (receipt recorded again) | 🚫 Blocked (both direct & proxied) |

**Why `kind v0.24+` enforces policies:** Earlier `kindnet` builds accepted `NetworkPolicy` YAML as a no-op. In `kind v0.24.0+`, `kindnet` runs `sigs.k8s.io/kube-network-policies` using **first-packet inspection**: the initial packet of a new flow is evaluated in userspace against active policies, and the verdict is cached (allowed flows are programmed into the host dataplane).

---

## How to Interpret Conflicting Evidence

- **CNI Pod-IP Programming Race (Observed on `kindnet`):** `kindnet` programs `table inet kindnet-network-policies` (`@podips-v4` → `nfqueue 101`) on a ~1-second periodic sync loop. A short-lived probe that dials within the first ~100ms of container startup can race CNI pod-IP programming before its IP enters `@podips-v4` (`benign-netpol-probe.sh` waits `NETPOL_SETTLE_SECONDS=2` for deterministic verification). In production, this is why defense-in-depth (authentication on admin endpoints + proxy blocks + Cilium eBPF endpoint readiness) matters alongside `NetworkPolicy`.

- **Stage 2 still records a direct receipt in `ci-services`:** Check `kind version` (if `< v0.24.0`, `kindnet` does not enforce `NetworkPolicy`). Also confirm `kindnet` is running with `-network-policy=true` and no stale pod/connection reuse bypassed first-packet evaluation.
- **Client timed out (`DIRECT_RECEIVER_OK=false`), yet `ci-services` shows a direct receipt:** The packet reached the receiver (e.g., asymmetric policy or slow response), so delivery was **not** prevented. Always trust receiver receipts over client timeouts alone.
- **Stage 2 blocks the proxied build too:** Verify `egress-proxy` labels (`app: egress-proxy` in `ci-ids`) and CoreDNS labels (`k8s-app: kube-dns` in `kube-system`) match `ci-runner-networkpolicy.yaml`.
- **Admin endpoint reachable in Stage 1 or 3:** Confirm `k8s/hardening/ci-runner-control-plane-isolation.yaml` is applied and `egress-proxy` management-endpoint blocking is active.

---

## Cleanup

`scripts/verify_networkpolicy.py` deletes `ci-runner-egress-lockdown` in a `finally:` block even on failure. To double-check manually:

```bash
kubectl -n ci-runners get networkpolicy
```

You should see the baseline control-plane isolation policy and **no** `ci-runner-egress-lockdown`.
