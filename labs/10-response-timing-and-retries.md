# Lab 10 — Response Timing, UID Preconditions & Retries

**Goal:** Distinguish **when the Kubernetes API accepted a pod deletion** (`delete_accepted_ms`) from **when the container actually finished** (`runtime_finished_at`, `null` / `unknown` when absent) and **when the console observed termination** (`observed_terminated_ts` / `observation_latency_ms`), and see how UID preconditions, separate `job_state`/`response_state`, and cooldown retries prevent killing the wrong pod or masking errors.

---

## Hypothesis

An HTTP `200`/`202` from `DELETE /pods/<name>` (or even a `404` on retry) proves only **control-plane API acceptance or absence**, not that the attacker process exited before finishing its payload. True exit requires observing the intended `runner` container's `state.terminated` (ignoring any sidecars) or pod `phase in ("Succeeded", "Failed")` via the Kubernetes Watch stream — and `runtime_finished_at` must stay `null` (`unknown`) if Kubernetes omits `finishedAt`, never fabricated from console wall time.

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

Compare a **long-lived process** (`attack-reverse-shell`, ~12s TCP socket) against a **short-lived exec** (a few milliseconds, like the H3 race in Lab 08 / Study Guide) with **Auto-Quarantine ON** — observing `delete_accepted_ms`, `runtime_finished_at`, `observed_terminated_ts` / `observation_latency_ms`, and separate `job_state` vs. `response_state`.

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

- **`response_state` transitions accurately (separate from `job_state`):**
  - `list_jobs()` keeps **`job_state`** (`Succeeded`, `Failed`, `Running`, `Pending`, `PodMissing`, `PodsUnavailable`) strictly separate from **`response_state`** (`null`, `in_flight`, `delete_accepted`, `terminated`, `delete_accepted_exit_unconfirmed`, `retry_exhausted`, `terminal_error`, `already_completed`).
  - If listing pods fails (`status != 200`), `job_state` is `PodsUnavailable` (never guessed as `Quarantined`). If a pod is absent with no matching `QuarantineManager` record, `job_state` is `PodMissing` and `response_state` is `null`.
  - `in_flight` → `delete_accepted` (API accepted `DELETE` with `preconditions.uid`) → **`terminated`** (only after Watch confirms the `runner` container/pod exited!).
  - If Watch has not yet confirmed exit, `state` stays `delete_accepted_exit_unconfirmed` and `observed_terminated_ts` / `observation_latency_ms` remain `null` (`unknown` in the UI).
- **Truthful timing fields (no fabricated wall times):**
  - `delete_accepted_ts` / `delete_accepted_ms`: alert received → K8s API accepted `DELETE` (monotonic ms inside `ids-console`).
  - `runtime_finished_at`: ISO UTC strictly from the `runner` container's `state.terminated.finishedAt` (ignoring sidecars) — **`null` / `unknown` when absent**, never substituted with console wall time (`runtime_exit_ts` aliases `runtime_finished_at`).
  - `observed_terminated_ts` / `observation_latency_ms`: when console Watch observed termination and the elapsed monotonic ms from alert receipt to observation (`runtime_exit_ms` alias is explicitly labeled observation latency, not kernel stop latency).
- **Safe retries, cooldown & UID preconditions:**
  - `DELETE` sends JSON body `{"propagationPolicy": "Background", "preconditions": {"uid": "<pod_uid>"}}`.
  - On timeout, `QuarantineManager` reconciles via `GET /pods/<name>` (checking `uid` and `deletionTimestamp`) before retrying with bounded backoff (`max_retries=3`).
  - If transient retries are exhausted, `state` records **`retry_exhausted`** with `retry_exhausted_at`. After the cooldown window elapses (`retry_cooldown_seconds`, default `30.0s`), a later eligible alert for the same `pod_uid` may retry following fresh `GET` reconciliation.
  - `403` (RBAC denial) and `409`/`412` (replacement pod with a different UID) stop immediately as **`terminal_error`** — never looping infinitely or deleting a replacement pod.
  - Concurrent duplicate alerts for the same `pod_uid` produce at most **1** delete action. Bounded retention evicts oldest completed UID records and forensic snapshots together while never evicting active `in_flight_uids`.
- **Async vs. synchronous enforcement:**
  - Even with fast `delete_accepted_ms`, async Falco → webhook → API `DELETE` still loses the race against a `<10ms` command. For instant blocking, you need **synchronous** enforcement (e.g., Cilium `NetworkPolicy`, **Tetragon** `Sigkill`, `readOnlyRootFilesystem`, or `noexec`).

---

## How to Interpret Conflicting Evidence

- **`HTTP 200/202` logged, yet attacker loot still arrived:** The process finished before `gracePeriodSeconds=0` SIGKILL reached the container. That proves async API acceptance is not synchronous prevention.
- **`404 Not Found` on retry:** Could mean the pod already exited naturally *or* finished deleting from an earlier attempt — by itself, `404` does **not** prove the pod was killed by quarantine mid-attack. Check `state` (`already_completed`) and receiver receipts.
- **`runtime_finished_at` is `null` / `unknown`:** Expected when Kubernetes omitted `state.terminated.finishedAt` on the `runner` container or the Watch event arrived without container status; the console never substitutes its own wall clock. Compare against `observed_terminated_ts` and `observation_latency_ms`.
- **`job_state: PodsUnavailable` or `PodMissing`:** Expected when the pod-list API call failed or the pod vanished without a matching `QuarantineManager` record — `ids-console` refuses to label it `Quarantined` without an actual response record.
- **`terminal_error` (`409`/`412`):** Working as designed — the UID precondition prevented deleting a newer pod that reused the same name.

---

## Cleanup

Turn **Auto-Quarantine** back **OFF** in the UI (or via API) and clear telemetry:

```bash
curl -sS -X POST -H "X-Operator-Token: $(make -s operator-token)" \
  -H "Content-Type: application/json" -d '{"enabled": false}' \
  http://localhost:8180/api/quarantine
```
