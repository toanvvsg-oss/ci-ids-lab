# Lab 13 — Optional Remote BuildKit Worker (`ci-builders`)

**Goal:** Run an optional rootless-style remote builder worker in a separate namespace (**`ci-builders`**) with **two concurrent builds**, compare runner-only vs. runner+builder Falco coverage, and discover why a **shared builder `pod_uid` alone cannot disambiguate concurrent builds** without `run_id` provenance.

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

`scripts/test_buildkit.py` launches two concurrent `benign-buildkit-job` submissions against `buildkit-worker.ci-builders.svc.cluster.local:1234/build`, verifies independent worker/registry receipts, and compares Falco coverage across both namespaces.

---

## Expected Observations

- **Two distinct `run_id`s, one shared `worker_pod` / `pod_uid`:**
  - Both builds return distinct `run_id` values and `artifact_sha256` digests, **both executed inside the same `ci-builders` worker pod**.
- **Runner-only vs. Runner+Builder coverage:**
  - Watching `ci-runners` alone sees only the lightweight HTTP submission client (`benign-buildkit-job.sh`).
  - Adding `ci_workload_container` coverage for `ci-builders` in Falco reveals builder-side execution (`CI BuildKit Worker Execution` / builder rules) — **but** every builder event carries the shared builder `pod_uid`.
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
