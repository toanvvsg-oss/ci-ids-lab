# Lab 11 — Sensor Outages & Telemetry Redaction

**Goal:** Prove two core SOC reliability properties: (1) **missing telemetry is never mistaken for a clean build**, and (2) **secret sentinels never leak into operational telemetry**.

---

## Hypothesis

1. If `ids-console` returns `HTTP 503` while ingesting alerts, `egress-proxy`'s `AsyncAlertShipper` retries, records failures, and `GET /api/sensors/health` flips to **`degraded`** with **`fresh_for_clean_verdict: false`** — blocking any false "0 alerts = clean" verdict.
2. Any sensitive sentinel (`REDACT_SENTINEL_*`, tokens, Authorization headers, query params like `?token=`) is redacted inside operational telemetry (proxy audit logs, alerts, forensic snapshots) while remaining visibly distinct only inside the intentional synthetic receiver (`attacker-c2`) when unblocked.

---

## Setup

1. Ensure the lab is running (`make status`) and export your local operator token:
   ```bash
   export OP_TOKEN="$(make -s operator-token)"
   ```
2. Check baseline sensor health (all 3 sensors should be `healthy` and `fresh_for_clean_verdict` should be `true`):
   ```bash
   curl -sS http://localhost:8180/api/sensors/health | python3 -m json.tool
   ```

---

## One Variable to Change

Toggle **only** `ids-console` ingest fault injection via `POST /api/test/ingest-fault`:
- **`null`** (normal `200` ingestion) → **`503`** (simulated collector outage) → **`null`** (recovery).

### Part A: Simulated `503` Outage

```bash
# 1. Inject HTTP 503 on alert ingestion
curl -sS -X POST -H "X-Operator-Token: $OP_TOKEN" \
  -H "Content-Type: application/json" -d '{"status": 503}' \
  http://localhost:8180/api/test/ingest-fault

# 2. Trigger an egress event (e.g., split-DLP or benign-netpol probe)
make run-job JOB=benign-split-dlp-probe PROFILE=hardened

# 3. Inspect console sensor health while fault is active
curl -sS http://localhost:8180/api/sensors/health | python3 -m json.tool
```

### Part B: Redaction Sentinel Proof

Run the offline unit suite (which checks `REDACT_SENTINEL_12345` across URLs, headers, command args, payload previews, forensic stdout, and alert outputs) and inspect live alerts/proxy logs after a synthetic request:

```bash
make test-offline
```

---

## Expected Observations

- **During `ingest-fault=503`:**
  - `egress-proxy` logs delivery retries and increments `failures` (`GET /api/health/delivery`).
  - `GET /api/sensors/health` reports **`overall: "degraded"`** (or `"unhealthy"`) and **`fresh_for_clean_verdict: false`**.
  - The UI Sensor Health Strip turns amber/red and displays an **`Inconclusive / Stale Telemetry`** warning banner.
- **After clearing `ingest-fault=null`:**
  - Subsequent deliveries succeed (`200`), and sensor health recovers to `healthy` with `fresh_for_clean_verdict: true`.
- **Redaction sentinel proof:**
  - Raw `REDACT_SENTINEL_*` values, `ci_prod_secret_*`, `ghp_*`, `AKIA*`, `Authorization`, `X-Operator-Token`, `X-Sensor-Token`, and sensitive query parameters are replaced with `[REDACTED]` in **operational telemetry** (`ids-console` alerts, forensics, `egress-proxy` logs, `ci-services` artifact previews).
  - By design, **`attacker-c2`** (`http://localhost:8181/api/loot`) acts as a *separate synthetic receiver display* so learners can verify whether exfiltration reached the attacker when IPS Block is OFF.

---

## How to Interpret Conflicting Evidence

- **`0` alerts returned during a build, but `fresh_for_clean_verdict` is `false`:** Treat the run as **inconclusive**, never "clean". Fix sensor delivery first, then re-run.
- **Outage cleared, yet UI still shows `degraded`:** Wait one heartbeat interval (~10s) or trigger `POST /api/sensors/probe` to refresh cached delivery counters.
- **Sentinel appears in `attacker-c2` `/api/loot`:** Expected in **Detect** mode when unblocked — confirm it does *not* appear in `ids-console` alerts, forensic snapshots, or `egress-proxy` logs.
- **Sentinel appears in operational logs/alerts:** That is a real redaction bug; inspect `services/common/redaction.py` coverage for that field path.

---

## Cleanup

Always clear the fault injector back to normal operation:

```bash
curl -sS -X POST -H "X-Operator-Token: $OP_TOKEN" \
  -H "Content-Type: application/json" -d '{"status": null}' \
  http://localhost:8180/api/test/ingest-fault
```

Verify `GET /api/sensors/health` returns `healthy` and `fresh_for_clean_verdict: true`.
