# Lab 14 — Artifact Promotion & SLSA v1.2-Aligned Ed25519 DSSE

**Goal:** Contrast **alert-only upload inspection** (`POST /artifacts/upload`, which accepts samples for visibility without granting release approval) with a **fail-closed cryptographic promotion gate** (`POST /api/artifacts/promote`) using real **Ed25519 DSSE** provenance aligned with **SLSA v1.2**.

---

## Hypothesis

Checking optional client-supplied `source_sha256` fields or static tamper markers catches naive accidents (Lab 07) but fails open against missing or forged metadata (Purple-Team gap `H5`). An independent Ed25519 DSSE promotion gate **must approve** a legitimately signed artifact and **independently reject** every tampering case: missing provenance, changed artifact bytes, unexpected builder identity, and wrong source revision.

---

## Setup

1. Ensure the lab is running (`make status`) and export your operator token:
   ```bash
   export OP_TOKEN="$(make -s operator-token)"
   ```
2. Run the offline provenance test suite first to see all 5 cases verified deterministically in Python:
   ```bash
   make test-offline
   ```

---

## One Variable to Change

Start with a valid Ed25519 DSSE-signed artifact produced by the trusted builder keypair (`POST /artifacts/sign` inside `ci-services`), then mutate **one property at a time** when submitting to `POST /api/artifacts/promote`:

1. **Valid control** — exact bytes, valid DSSE signature, expected builder ID, expected git revision.
2. **Missing provenance** — omit the DSSE envelope/signature.
3. **Changed bytes** — flip 1 byte in the artifact payload after signing.
4. **Unexpected builder** — sign with or expect a different `builder_id`.
5. **Wrong revision** — pass a different `expected_revision` (commit SHA) than the statement records.

You can exercise the live promotion gate end-to-end via the smoke test (case `[15]`) or call `POST /api/artifacts/promote` directly:

```bash
# Example: missing provenance MUST fail closed (approved: false, HTTP 403/422)
curl -i -sS -X POST \
  -H "X-Operator-Token: $OP_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "artifact_name": "payments-api.tar.gz",
    "artifact_bytes_b64": "ZGVtby1hcnRpZmFjdA==",
    "envelope": null,
    "expected_revision": "abc123",
    "expected_builder_id": "https://ci-lab.local/builders/release-v1"
  }' \
  http://localhost:8180/api/artifacts/promote
```

---

## Expected Observations

| Test Case | HTTP Status | `approved` | Expected Rejection `reasons` |
| :--- | :---: | :---: | :--- |
| **Valid signed artifact** | `200` | `true` | `[]` |
| **Missing provenance** | `403` / `422` | `false` | `["MISSING_PROVENANCE"]` |
| **Changed artifact bytes** | `403` / `422` | `false` | `["DIGEST_MISMATCH"]` |
| **Unexpected builder ID** | `403` / `422` | `false` | `["UNEXPECTED_BUILDER"]` |
| **Wrong git revision** | `403` / `422` | `false` | `["WRONG_REVISION"]` |
| **Forged / bad signature** | `403` / `422` | `false` | `["INVALID_SIGNATURE"]` |

**Crucial distinction:**
- **`POST /artifacts/upload` (Lab 07):** Records upload metadata in `artifacts_store` / `receipts_store` with `approved: false` and may emit an alert. Storing a sample **never** promotes it.
- **`POST /api/artifacts/promote` (Lab 14):** Independently hashes the actual received bytes (`computed_sha256`), verifies the Ed25519 signature over the DSSE payload (`application/vnd.in-toto+json`, `predicateType: https://slsa.dev/provenance/v1`), checks `subject[0].digest.sha256`, `predicate.runDetails.builder.id`, and `predicate.buildDefinition.resolvedDependencies[0].digest.gitCommit`, and fails closed on any mismatch — **never** trusting `artifacts_store`.

---

## How to Interpret Conflicting Evidence

- **`POST /artifacts/upload` returned `200 OK` for a tampered artifact:** Not a promotion bypass — `/artifacts/upload` is alert-only telemetry ingestion (`approved: false`). Test promotion strictly through `POST /api/artifacts/promote`.
- **Valid artifact rejected with `INVALID_SIGNATURE`:** Verify the promotion gate uses the matching builder public key (`BUILDER_VERIFY_PUBKEY_B64`) and the artifact bytes were not re-encoded or modified in transit.
- **Unauthenticated call returns `401`:** Expected — always include `X-Operator-Token` (or sign in via the UI).

---

## Cleanup

No persistent cluster resources or policies were altered in this lab. Clear telemetry in `http://localhost:8180` if desired.
