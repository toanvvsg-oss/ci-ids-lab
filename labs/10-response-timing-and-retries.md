# Lab 10 — Response Timing, UID Preconditions & Retries

**Goal:** Distinguish **when the Kubernetes API accepted a pod deletion** (`delete_accepted_ms`) from **when the container runtime actually stopped** (`runtime_exit_ms`), and see how UID preconditions and retry logic prevent killing the wrong pod.

---

## Hypothesis

An HTTP `200`/`202` from `DELETE /pods/<name>` (or even a `404` on retry) proves only **control-plane API acceptance or absence**, not that the attacker process exited before finishing its payload. True exit requires observing `phase in ("Succeeded", "Failed")` or `containerStatuses[].state.terminated` via the Kubernetes Watch stream.

---

## Setup

1. Ensure the lab is running (`make status`) and sign in to `http://localhost:8180` with `make operator-token`.
2. Turn **Auto-Quarantine** **ON** and clear telemetry.
3. Run the fast offline state-machine tests first (covers timeout reconciliation, `403`, `409`/`412` UID mismatch, `404`, and delayed exit confirmation):
   ```bash
   make test-offline
   ```

---

## One Variable to Change

Compare a **long-lived process** (`attack-reverse-shell`, ~12s TCP socket) against a **short-lived exec** (a few milliseconds, like the H3 race in Lab 08 / Study Guide) with **Auto-Quarantine ON** — observing `delete_accepted_ms` vs. `runtime_exit_ms` vs. `state`.

```bash
# Long-lived beacon (async kill can interrupt it mid-attack)
make run-job JOB=attack-reverse-shell PROFILE=legacy
```

Inspect Panel 5 (**Auto-Quarantine Actions**) or query the quarantine endpoint with your operator token:

```bash
curl -sS -H "X-Operator-Token: $(make -s operator-token)" \
  http://localhost:8180/api/quarantine | python3 -m json.tool
```

---

## Expected Observations

- **`state` transitions accurately:**
  - `in_flight` → `delete_accepted` (API accepted `DELETE` with `preconditions.uid`) → **`terminated`** (only after Watch confirms the pod/container exited!).
  - If Watch has not yet confirmed exit, `state` stays `delete_accepted_exit_unconfirmed` and `runtime_exit_ms` is `null` (`unknown` in the UI) — **never** fabricated as equal to `delete_accepted_ms`.
- **Two distinct latency numbers:**
  - `delete_accepted_ms`: alert received → K8s API accepted `DELETE`.
  - `runtime_exit_ms`: alert received → container runtime reported terminated (`>= delete_accepted_ms`, or `null` if unconfirmed).
- **Safe retries & UID preconditions:**
  - `DELETE` sends JSON body `{"propagationPolicy": "Background", "preconditions": {"uid": "<pod_uid>"}}`.
  - On timeout, `QuarantineManager` reconciles via `GET /pods/<name>` (checking `uid` and `deletionTimestamp`) before retrying with bounded backoff (`max_retries=3`).
  - `403` (RBAC denial) and `409`/`412` (replacement pod with a different UID) stop immediately as **`terminal_error`** — never looping infinitely or deleting a replacement pod.
  - Duplicate alerts for the same `pod_uid` produce at most **1** delete action.
- **Async vs. synchronous enforcement:**
  - Even with fast `delete_accepted_ms`, async Falco → webhook → API `DELETE` still loses the race against a `<10ms` command. For instant blocking, you need **synchronous** enforcement (e.g., Cilium `NetworkPolicy`, **Tetragon** `Sigkill`, `readOnlyRootFilesystem`, or `noexec`).

---

## How to Interpret Conflicting Evidence

- **`HTTP 200/202` logged, yet attacker loot still arrived:** The process finished before `gracePeriodSeconds=0` SIGKILL reached the container. That proves async API acceptance is not synchronous prevention.
- **`404 Not Found` on retry:** Could mean the pod already exited naturally *or* finished deleting from an earlier attempt — by itself, `404` does **not** prove the pod was killed by quarantine mid-attack. Check `state` (`already_completed`) and receiver receipts.
- **`runtime_exit_ms` is `null` / `unknown`:** Expected if the Watch event arrived late or dropped; check `clock_skew_note` and pod status in `kubectl -n ci-runners get pods`.
- **`terminal_error` (`409`/`412`):** Working as designed — the UID precondition prevented deleting a newer pod that reused the same name.

---

## Cleanup

Turn **Auto-Quarantine** back **OFF** in the UI (or via API) and clear telemetry:

```bash
curl -sS -X POST -H "X-Operator-Token: $(make -s operator-token)" \
  -H "Content-Type: application/json" -d '{"enabled": false}' \
  http://localhost:8180/api/quarantine
```
