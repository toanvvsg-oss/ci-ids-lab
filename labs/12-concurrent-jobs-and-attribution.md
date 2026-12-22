# Lab 12 — Concurrent Jobs, IP Reuse & Alert Attribution

**Goal:** Learn how `ids-console` accurately attributes alerts across concurrent CI jobs using `run_id`, `job_uid`, and `pod_uid` plus a **time-aware Kubernetes Watch IP history** — and why it refuses to auto-delete when identity is ambiguous.

---

## Hypothesis

Live per-alert `resolve_pod_by_ip()` polling fails during CI pod churn (fast-exiting pods disappear, reused pod IPs misattribute delayed alerts). A time-aware `PodRegistry` fed by a Kubernetes Watch correctly distinguishes concurrent jobs and delayed events, returns **`ambiguous`** on overlapping IP ownership, and restricts auto-escalation strictly to **qualifying warning pairs** on the same resolved `pod_uid`.

---

## Setup

1. Ensure the lab is running (`make status`) and sign in at `http://localhost:8180` (`make operator-token`).
2. Confirm `PodRegistry` and `CorrelationEngine` offline tests pass (using a deterministic controllable clock):
   ```bash
   make test-offline
   ```

---

## One Variable to Change

Compare **single isolated job** attribution vs. **two concurrent jobs** (and inside the offline test, **qualifying vs. non-qualifying warning pairs** and **overlapping vs. non-overlapping IP reuse**):

```bash
# Launch two distinct jobs back-to-back with separate run_ids
make run-job JOB=benign-build PROFILE=hardened STAGE=pr &
make run-job JOB=benign-noisy-build PROFILE=hardened STAGE=pr &
wait
```

Inspect the jobs and receipts (each job carries its own `run_id`, `job_uid`, and `pod_uid`):

```bash
curl -sS -H "X-Operator-Token: $(make -s operator-token)" \
  http://localhost:8180/api/jobs | python3 -m json.tool
```

---

## Expected Observations

- **Full identity tuple on every job & alert:** `run_id`, `job_uid`, `pod_uid` (short prefix shown in UI), `role`, `profile`, `stage`, and `attribution_status` (`resolved` / `ambiguous` / `unresolved`).
- **Time-aware IP-reuse history (Watch-backed):**
  - Delayed proxy/integrity alerts arriving *after* a pod exits still match the historical pod record whose `[start_ts, end_ts]` window covered `event_ts`.
  - If two pods overlap on the same IP (or timestamps overlap ambiguously), `resolve_ip()` returns **`ambiguous`** — alerts remain visible for analyst review, and **automated pod deletion is refused**.
- **Qualifying vs. non-qualifying warning pairs (60s window, keyed by `pod_uid`):**
  - **Repeated single warning** (e.g., 2× `CI Process Environment Scraping`): stays `WARNING` (no auto-escalate).
  - **Qualifying pair** (e.g., `CI Process Environment Scraping` + `CI Container Escape & Runtime Socket Recon`): escalates to `CRITICAL` **`CI Correlated Multi-Stage Intrusion`** and can trigger Auto-Quarantine on that exact `pod_uid`.
  - **Expired pair (`> 60s`)** or **non-qualifying pair**: stays visible as `WARNING` without auto-deleting the pod.
- **Trusted proxy forwarding:** `ci-services` only trusts `X-Forwarded-For` when accompanied by `X-Proxy-Forward-Token` from `egress-proxy`, preventing spoofed pod IPs.

---

## How to Interpret Conflicting Evidence

- **Alert shows `attribution_status: "ambiguous"`:** Expected when two pods share overlapping IP intervals or timestamps lack precision. Do **not** blindly kill by pod name — review raw `source_ip`, `event_ts`, and `run_id`.
- **Alert shows `unresolved`:** Either the event arrived before the Watch cached the pod, or the alert carried a spoofed/non-runner IP. Check `ids-console` Watch connectivity and `forwarded_trusted`.
- **Two `WARNING` alerts fired but no quarantine occurred:** Confirm (a) both share the same resolved `pod_uid`, (b) they occurred within 60 seconds, (c) they form a pair in `QUALIFYING_CORRELATION_PAIRS`, and (d) Auto-Quarantine is ON.

---

## Cleanup

Clear telemetry in `http://localhost:8180` if you want a clean slate for the next lab. No cluster policy changes were made.
