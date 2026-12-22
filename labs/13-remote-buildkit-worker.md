# Lab 13 — Optional Python Simulation of Remote BuildKit Worker (`ci-builders`)

**Goal:** Run an optional rootless **Python simulation of remote BuildKit** (`worker_kind: "python-simulation"`) in a separate namespace (**`ci-builders`**) with **two concurrent builds**, compare runner-only vs. runner+builder Falco coverage, and prove why a **shared builder `pod_uid` alone cannot disambiguate concurrent builds** without `run_id` provenance.

> **Scope — What Transfers vs. What Remains Untested:**
> - **Transfers to real remote BuildKit:** the separate namespace/pod execution boundary (`ci-runners` vs `ci-builders`), runner-only Falco blind spots, and the shared-worker `pod_uid` attribution gap under concurrent builds.
> - **Remains untested here:** BuildKit's LLB solver, containerd/overlay snapshotter and layer cache isolation, and a real gRPC/mTLS `buildkitd` daemon.

---

## Hypothesis

Offloading build execution from `ci-runners` to a shared remote worker in `ci-builders` separates build execution from job orchestration, **but** creates an attribution blind spot:
- A Falco sensor watching only `ci-runners` misses execution inside `ci-builders`.
- Even with Falco watching `ci-builders` too, two concurrent builds share the **same builder `pod_uid`**, so runtime pod metadata alone cannot tell which `run_id` caused a suspicious builder action without explicit `run_id` / provenance binding.

---

## Setup

1. Ensure the main `ci-ids-lab` cluster is running (`make status`).
2. Deploy the optional remote BuildKit worker into namespace `ci-builders`:
   ```bash
   make deploy-buildkit
   kubectl -n ci-builders get pods,svc
   ```
3. Confirm `ids-console` has read-only Watch access to `ci-builders` pods (namespace-scoped `Role`, no ClusterRole).

---

## One Variable to Change

Compare **runner-only visibility** (`ci-runners`) against **runner + builder visibility** (`ci-runners` + `ci-builders`) while launching **two concurrent** `benign-buildkit-job` runs with distinct `run_id`s.

```bash
make test-buildkit
```

`scripts/test_buildkit.py` runs an observer-free experiment against `buildkit-worker.ci-builders.svc.cluster.local:1234/build`:
- Launches two concurrent `benign-buildkit-job` submissions with distinct `run_id`s (each running a per-run `/workspace/run-<run_id>/step.py` script on the worker).
- Collects `/receipts` over a temporary **loopback `kubectl port-forward`** (`svc/buildkit-worker <free_local_port>:1234`, terminated in `finally:`) instead of `kubectl exec`, eliminating the observer effect inside the worker pod.
- Evaluates results via the pure `evaluate_buildkit_experiment()` helper (also exercised offline with negative controls in `tests/test_offline.py`):
  - **Monotonic overlap check:** `max(start_A, start_B) < min(end_A, end_B)` using the worker's own `time.monotonic()` clock around each child step.
  - **Freshness & exit checks:** both runner jobs exited `0`, both worker receipts report `worker_exit_code == 0`, matching `ci-services` and worker receipts exist for both `run_id`s, and fresh Falco `CI BuildKit Worker Execution` alerts arrived after experiment start matching the worker `pod_uid` (from Downward API `WORKER_POD_UID`) and `/workspace/run-` step marker.

Offline negative controls verify that `evaluate_buildkit_experiment()` fails on: (1) stale alerts from a prior run, (2) observer-only events without `/workspace/run-`, (3) sequential non-overlapping steps (`max(start_A, start_B) >= min(end_A, end_B)`), and (4) nonzero `worker_exit_code`.

---

## Expected Observations

- **Two distinct `run_id`s, one shared `worker_pod` / `worker_pod_uid`:**
  - Both builds return distinct `run_id` values, `worker_kind: "python-simulation"`, `worker_exit_code: 0`, and `artifact_sha256` digests, **both executed concurrently inside the same `ci-builders` worker pod** (`max(start_A, start_B) < min(end_A, end_B)`).
- **Runner-only vs. Runner+Builder coverage:**
  - Watching `ci-runners` alone sees only the lightweight HTTP submission client (`benign-buildkit-job.sh`).
  - Adding `ci_workload_container` coverage for `ci-builders` in Falco reveals builder-side execution (`CI BuildKit Worker Execution` matching `/workspace/run-` steps, never triggered by loopback `port-forward` receipt polling) — **but** every builder event carries the shared builder `pod_uid`.
- **Key lesson:** Pod-level attribution breaks down for multi-tenant/shared builders! To isolate and attribute concurrent builds safely in production, combine **ephemeral single-job builder pods** (or rootless isolated build sessions), **explicit `run_id` / provenance propagation**, and **cryptographic signing** (see [Lab 14](14-artifact-promotion-and-slsa.md)).

---

## How to Interpret Conflicting Evidence

- **`benign-buildkit-job` prints worker unreachable:** Verify `make deploy-buildkit` succeeded and `kubectl -n ci-builders get pods` shows `Running`/`Ready`.
- **Two concurrent jobs show identical `worker_pod`:** Expected! That is the central finding — shared builder `pod_uid` cannot disambiguate builds on its own.
- **No Falco events from `ci-builders`:** Confirm the deployed Falco ruleset includes `ci_workload_container` covering `ci-builders` (`make reload-rules` if updated) and inspect `make logs-falco`.

---

## Cleanup

Remove the optional remote builder deployment when done (leaves `ci-runners`, `ci-ids`, and `ci-system` intact):

```bash
kubectl delete -f k8s/optional/buildkit-worker.yaml --ignore-not-found
```
