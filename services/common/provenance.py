"""SLSA v1.2-aligned DSSE Ed25519 artifact provenance signing and verification.

Uses real Ed25519 cryptography via `cryptography.hazmat.primitives.asymmetric.ed25519`
and DSSE Pre-Authentication Encoding (PAE) to independently bind:
  - exact artifact SHA-256 digest (`subject[0].digest.sha256`)
  - SLSA v1 provenance predicate (`predicateType: "https://slsa.dev/provenance/v1"`)
  - source git commit revision (`predicate.buildDefinition.resolvedDependencies[0].digest.gitCommit`)
  - trusted builder identity (`predicate.runDetails.builder.id`)
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"
IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
SLSA_PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
DEFAULT_BUILDER_ID = os.getenv(
    "TRUSTED_BUILDER_ID",
    "https://ci-services.ci-system.svc.cluster.local/builders/payments-builder/v1",
)

# Local-lab-only deterministic fallback seed used ONLY when BUILDER_SIGNING_KEY_B64
# is unset. Never exposed to ci-runners.
_LAB_DEV_KEY_SEED = b"ci-ids-lab-local-ed25519-builder-dev-seed-v4"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _keypair_from_private_bytes(raw_priv: bytes) -> tuple[str, str]:
    priv = Ed25519PrivateKey.from_private_bytes(raw_priv)
    pub = priv.public_key()
    pub_bytes = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return (
        base64.b64encode(raw_priv).decode("ascii"),
        base64.b64encode(pub_bytes).decode("ascii"),
    )


def generate_keypair_b64() -> tuple[str, str]:
    """Generate a fresh Ed25519 keypair as raw 32-byte base64 strings (priv, pub)."""
    priv = Ed25519PrivateKey.generate()
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return (
        base64.b64encode(priv_bytes).decode("ascii"),
        base64.b64encode(pub_bytes).decode("ascii"),
    )


def get_default_builder_keypair_b64() -> tuple[str, str]:
    """Load builder Ed25519 keypair from env, or fall back to deterministic lab dev keypair."""
    env_priv = os.getenv("BUILDER_SIGNING_KEY_B64", "").strip()
    env_pub = os.getenv("BUILDER_VERIFY_PUBKEY_B64", "").strip()
    if env_priv:
        raw_priv = base64.b64decode(env_priv)
        priv_b64, derived_pub_b64 = _keypair_from_private_bytes(raw_priv)
        return priv_b64, (env_pub or derived_pub_b64)

    dev_seed = hashlib.sha256(_LAB_DEV_KEY_SEED).digest()
    priv_b64, pub_b64 = _keypair_from_private_bytes(dev_seed)
    return priv_b64, (env_pub or pub_b64)


def dsse_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    """Compute DSSE Pre-Authentication Encoding (PAE) bytes."""
    pt_bytes = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt_bytes)).encode("ascii")
        + b" "
        + pt_bytes
        + b" "
        + str(len(payload_bytes)).encode("ascii")
        + b" "
        + payload_bytes
    )


def sign_artifact_statement(
    artifact_bytes: bytes,
    artifact_name: str,
    revision: str,
    builder_id: str,
    private_key_b64: str,
) -> dict[str, Any]:
    """Create and Ed25519-sign a SLSA v1.2-aligned DSSE provenance envelope."""
    digest_sha256 = hashlib.sha256(artifact_bytes).hexdigest()
    statement = {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": [
            {
                "name": artifact_name,
                "digest": {"sha256": digest_sha256},
            }
        ],
        "predicateType": SLSA_PREDICATE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": "https://ci-ids-lab.local/buildtypes/ci-runner/v1",
                "externalParameters": {
                    "artifact": artifact_name,
                    "revision": revision,
                },
                "resolvedDependencies": [
                    {
                        "uri": "git+http://ci-services.ci-system.svc.cluster.local:8000/git/checkout",
                        "digest": {"gitCommit": revision},
                    }
                ],
            },
            "runDetails": {
                "builder": {"id": builder_id},
                "metadata": {
                    "invocationId": f"inv-{uuid.uuid4().hex[:12]}",
                    "finishedOn": _utc_now(),
                },
            },
        },
    }

    payload_bytes = json.dumps(
        statement, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    pae_bytes = dsse_pae(DSSE_PAYLOAD_TYPE, payload_bytes)

    priv_bytes = base64.b64decode(private_key_b64)
    private_key = Ed25519PrivateKey.from_private_bytes(priv_bytes)
    signature_bytes = private_key.sign(pae_bytes)

    return {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [
            {
                "keyid": builder_id,
                "sig": base64.b64encode(signature_bytes).decode("ascii"),
            }
        ],
    }


def verify_promotion(
    artifact_bytes: bytes,
    envelope: dict[str, Any] | None,
    expected_revision: str,
    expected_builder_id: str,
    public_key_b64: str,
) -> dict[str, Any]:
    """Independently verify artifact bytes + DSSE Ed25519 SLSA provenance for promotion."""
    computed_sha256 = hashlib.sha256(artifact_bytes).hexdigest()
    base_result: dict[str, Any] = {
        "approved": False,
        "reason": "MISSING_PROVENANCE",
        "reasons": [],
        "computed_sha256": computed_sha256,
        "statement_sha256": None,
        "builder_id": None,
        "revision": None,
    }

    if (
        not isinstance(envelope, dict)
        or not envelope.get("payload")
        or not isinstance(envelope.get("signatures"), list)
        or len(envelope["signatures"]) == 0
    ):
        base_result["reasons"] = ["MISSING_PROVENANCE"]
        base_result["reason"] = "MISSING_PROVENANCE"
        return base_result

    payload_type = str(envelope.get("payloadType", ""))
    try:
        payload_bytes = base64.b64decode(str(envelope["payload"]), validate=True)
        statement = json.loads(payload_bytes.decode("utf-8"))
        if not isinstance(statement, dict):
            raise ValueError("Statement is not a JSON object")
    except Exception:
        base_result["reasons"] = ["INVALID_SIGNATURE"]
        base_result["reason"] = "INVALID_SIGNATURE"
        return base_result

    reasons: list[str] = []

    # 1. Cryptographic Ed25519 signature verification over DSSE PAE
    sig_valid = False
    try:
        pub_bytes = base64.b64decode(public_key_b64, validate=True)
        public_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pae_bytes = dsse_pae(payload_type, payload_bytes)
        for sig_entry in envelope["signatures"]:
            if not isinstance(sig_entry, dict) or not sig_entry.get("sig"):
                continue
            try:
                sig_bytes = base64.b64decode(str(sig_entry["sig"]), validate=True)
                public_key.verify(sig_bytes, pae_bytes)
                sig_valid = True
                break
            except (InvalidSignature, ValueError):
                continue
    except Exception:
        sig_valid = False

    if not sig_valid or payload_type != DSSE_PAYLOAD_TYPE:
        reasons.append("INVALID_SIGNATURE")

    # 2. Extract and check statement claims independently
    subjects = statement.get("subject")
    statement_sha256: str | None = None
    if isinstance(subjects, list) and subjects and isinstance(subjects[0], dict):
        digest_obj = subjects[0].get("digest")
        if isinstance(digest_obj, dict) and digest_obj.get("sha256"):
            statement_sha256 = str(digest_obj["sha256"]).lower()

    predicate = statement.get("predicate")
    builder_id: str | None = None
    revision: str | None = None
    if isinstance(predicate, dict):
        run_details = predicate.get("runDetails")
        if isinstance(run_details, dict):
            builder = run_details.get("builder")
            if isinstance(builder, dict) and builder.get("id"):
                builder_id = str(builder["id"])

        build_def = predicate.get("buildDefinition")
        if isinstance(build_def, dict):
            deps = build_def.get("resolvedDependencies")
            if isinstance(deps, list) and deps and isinstance(deps[0], dict):
                dep_digest = deps[0].get("digest")
                if isinstance(dep_digest, dict) and dep_digest.get("gitCommit"):
                    revision = str(dep_digest["gitCommit"])

    if statement_sha256 != computed_sha256:
        reasons.append("DIGEST_MISMATCH")

    if expected_builder_id and builder_id != expected_builder_id:
        reasons.append("UNEXPECTED_BUILDER")

    if expected_revision and revision != expected_revision:
        reasons.append("WRONG_REVISION")

    if statement.get("predicateType") != SLSA_PREDICATE_TYPE:
        reasons.append("UNEXPECTED_PREDICATE_TYPE")

    approved = len(reasons) == 0
    return {
        "approved": approved,
        "reason": "APPROVED" if approved else reasons[0],
        "reasons": reasons,
        "computed_sha256": computed_sha256,
        "statement_sha256": statement_sha256,
        "builder_id": builder_id,
        "revision": revision,
    }
