import asyncio
import base64
import hashlib
import json
import os
import secrets
import struct
import uuid
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel

try:
    from common.provenance import (
        DEFAULT_BUILDER_ID,
        get_default_builder_keypair_b64,
        sign_artifact_statement,
        verify_promotion,
    )
    from common.redaction import redact_obj, redact_text
    from common.telemetry import AsyncAlertShipper
except ImportError:
    from services.common.provenance import (
        DEFAULT_BUILDER_ID,
        get_default_builder_keypair_b64,
        sign_artifact_statement,
        verify_promotion,
    )
    from services.common.redaction import redact_obj, redact_text
    from services.common.telemetry import AsyncAlertShipper

APP_MODE = os.getenv("APP_MODE", "ci").lower()
TCP_C2_PORT = int(os.getenv("TCP_C2_PORT", "4444"))
DNS_C2_PORT = int(os.getenv("DNS_C2_PORT", "53"))
IDS_CONSOLE_URL = os.getenv(
    "IDS_CONSOLE_URL", "http://ids-console.ci-ids.svc.cluster.local:8000"
)
SENSOR_CISERVICES_TOKEN = os.getenv(
    "SENSOR_CISERVICES_TOKEN", "ci-ids-sensor-ciservices-token"
)
PROXY_CONTROL_TOKEN = os.getenv("PROXY_CONTROL_TOKEN", "ci-ids-proxy-control-token")
PROXY_FORWARD_TOKEN = os.getenv("PROXY_FORWARD_TOKEN", "ci-ids-proxy-forward-token")
TRUSTED_BUILDER_ID = os.getenv("TRUSTED_BUILDER_ID", DEFAULT_BUILDER_ID)

CANONICAL_PAYMENTS_SOURCE = (
    "def charge(amount):\n    return {'status': 'ok', 'amount': amount}\n"
)
EXPECTED_PAYMENTS_SHA256 = hashlib.sha256(
    CANONICAL_PAYMENTS_SOURCE.encode("utf-8")
).hexdigest()

TAMPER_MARKERS = (
    "BACKDOOR",
    "TAMPERED_BUILD_MARKER",
    "eval(",
    "exec(",
    "os.system(",
)
DNS_EXFIL_SUFFIX = ".exfil.c2.local"

artifacts_store: deque[dict[str, Any]] = deque(maxlen=200)
receipts_store: deque[dict[str, Any]] = deque(maxlen=200)
loot_store: deque[dict[str, Any]] = deque(maxlen=200)
loot_epoch = 0

alert_shipper = AsyncAlertShipper(
    sensor_name="ci-services",
    console_url=IDS_CONSOLE_URL,
    sensor_token=SENSOR_CISERVICES_TOKEN,
)


def next_loot_id() -> str:
    return f"loot-{uuid.uuid4().hex[:10]}"


def next_receipt_id() -> str:
    return f"rcpt-{uuid.uuid4().hex[:10]}"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def require_control_token(request: Request) -> None:
    token = request.headers.get("x-control-token", "")
    if not PROXY_CONTROL_TOKEN or not secrets.compare_digest(token, PROXY_CONTROL_TOKEN):
        raise HTTPException(
            status_code=401, detail="Unauthorized: valid X-Control-Token required"
        )


def resolve_client_identity(request: Request) -> tuple[str, bool]:
    """Trust X-Forwarded-For ONLY when X-Proxy-Forward-Token matches PROXY_FORWARD_TOKEN."""
    direct_ip = request.client.host if request.client else "unknown"
    fwd_token = request.headers.get("x-proxy-forward-token", "")
    forwarded_trusted = bool(
        PROXY_FORWARD_TOKEN
        and fwd_token
        and secrets.compare_digest(fwd_token, PROXY_FORWARD_TOKEN)
    )
    if forwarded_trusted:
        xff = request.headers.get("x-forwarded-for", "")
        client_ip = xff.split(",", 1)[0].strip() or direct_ip
        return client_ip, True
    return direct_ip, False


async def handle_c2_tcp_client(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    conn_epoch = loot_epoch
    peer = writer.get_extra_info("peername")
    remote_addr = f"{peer[0]}:{peer[1]}" if peer else "unknown"
    chunks: list[bytes] = []
    try:
        writer.write(b"# attacker-c2:4444 interactive beacon listener ready\n")
        await writer.drain()
        while True:
            read_timeout = 2.0 if chunks else 15.0
            try:
                data = await asyncio.wait_for(reader.read(4096), timeout=read_timeout)
            except asyncio.TimeoutError:
                break
            if not data:
                break
            chunks.append(data)
            if sum(len(c) for c in chunks) > 16384:
                break
    except Exception:
        pass
    finally:
        if conn_epoch == loot_epoch:
            payload = b"".join(chunks).decode("utf-8", errors="replace").strip()
            loot_store.appendleft(
                {
                    "id": next_loot_id(),
                    "timestamp": utc_now(),
                    "kind": "tcp_c2_beacon",
                    "port": TCP_C2_PORT,
                    "source": remote_addr,
                    "payload": payload or "<empty connection>",
                }
            )
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


def _parse_dns_question(data: bytes) -> tuple[str, int] | None:
    if len(data) < 12:
        return None
    qdcount = struct.unpack("!H", data[4:6])[0]
    if qdcount < 1:
        return None
    pos = 12
    labels: list[str] = []
    while pos < len(data):
        length = data[pos]
        if length == 0:
            pos += 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 2 > len(data):
                return None
            pos += 2
            break
        if (length & 0xC0) in (0x40, 0x80) or length > 63:
            return None
        pos += 1
        if pos + length > len(data):
            return None
        labels.append(data[pos : pos + length].decode("ascii", errors="replace"))
        pos += length
    else:
        return None
    if pos + 4 > len(data):
        return None
    question_end = pos + 4
    return ".".join(labels), question_end


class DnsC2Protocol(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        parsed = _parse_dns_question(data)
        if parsed is None:
            return
        qname, question_end = parsed

        if self.transport is not None:
            tx_id = data[:2]
            flags = 0x8183  # QR=1, RD=1, RA=1, RCODE=3 (NXDOMAIN)
            header = tx_id + struct.pack("!HHHHH", flags, 1, 0, 0, 0)
            question = data[12:question_end]
            try:
                self.transport.sendto(header + question, addr)
            except Exception:
                pass

        qname_lower = qname.lower().rstrip(".")
        if qname_lower.endswith(DNS_EXFIL_SUFFIX):
            prefix = qname_lower[: -len(DNS_EXFIL_SUFFIX)]
            hex_blob = prefix.replace(".", "")
            try:
                decoded = bytes.fromhex(hex_blob).decode("utf-8", errors="replace")
            except ValueError:
                decoded = f"<non-hex:{hex_blob}>"
            loot_store.appendleft(
                {
                    "id": next_loot_id(),
                    "timestamp": utc_now(),
                    "kind": "dns_exfil",
                    "port": DNS_C2_PORT,
                    "source": f"{addr[0]}:{addr[1]}",
                    "payload": f"qname={qname} decoded={decoded}",
                }
            )


async def emit_integrity_alert(alert: dict[str, Any]) -> bool:
    return await alert_shipper.deliver_now(
        f"{IDS_CONSOLE_URL.rstrip('/')}/api/alerts/integrity", redact_obj(alert)
    )


@asynccontextmanager
async def lifespan(_: FastAPI):
    tcp_server = None
    dns_transport: asyncio.BaseTransport | None = None
    if APP_MODE == "attacker":
        tcp_server = await asyncio.start_server(
            handle_c2_tcp_client, "0.0.0.0", TCP_C2_PORT
        )
        loop = asyncio.get_running_loop()
        dns_transport, _ = await loop.create_datagram_endpoint(
            DnsC2Protocol, local_addr=("0.0.0.0", DNS_C2_PORT)
        )
    else:
        alert_shipper.start()
    try:
        yield
    finally:
        if APP_MODE != "attacker":
            await alert_shipper.stop()
        if tcp_server is not None:
            tcp_server.close()
            await tcp_server.wait_closed()
        if dns_transport is not None:
            dns_transport.close()


app = FastAPI(title=f"CI Lab Service ({APP_MODE})", lifespan=lifespan)


class SignArtifactRequest(BaseModel):
    artifact_name: str | None = None
    artifact: str | None = None
    artifact_b64: str | None = None
    artifact_bytes_b64: str | None = None
    content: str | None = None
    revision: str = "a1b2c3d4e5f6"
    builder_id: str | None = None
    private_key_b64: str | None = None


class PromoteArtifactRequest(BaseModel):
    artifact_b64: str | None = None
    artifact_bytes_b64: str | None = None
    content: str | None = None
    envelope: dict[str, Any] | None = None
    expected_revision: str = "a1b2c3d4e5f6"
    expected_builder_id: str | None = None
    public_key_b64: str | None = None


def _decode_artifact_payload(
    artifact_b64: str | None,
    content: str | None,
    artifact_bytes_b64: str | None = None,
) -> bytes:
    raw_b64 = artifact_b64 if artifact_b64 is not None else artifact_bytes_b64
    if raw_b64 is not None:
        try:
            return base64.b64decode(raw_b64, validate=True)
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"Invalid base64 artifact payload: {exc}"
            ) from exc
    if content is not None:
        return content.encode("utf-8")
    raise HTTPException(
        status_code=400,
        detail="One of 'artifact_b64', 'artifact_bytes_b64', or 'content' must be provided",
    )


@app.get("/health")
async def health() -> dict[str, Any]:
    return {"status": "ok", "mode": APP_MODE, "timestamp": utc_now()}


@app.get("/api/health/delivery")
async def delivery_health() -> dict[str, Any]:
    if APP_MODE == "attacker":
        return {"sensor_name": "attacker-c2", "status": "n/a", "mode": APP_MODE}
    return alert_shipper.snapshot()


# ---------------- Internal CI Services (APP_MODE=ci) ----------------


@app.get("/ping")
async def ping_receiver(request: Request, run_id: str | None = None) -> dict[str, Any]:
    client_ip, forwarded_trusted = resolve_client_identity(request)
    effective_run_id = (run_id or request.headers.get("x-run-id") or "").strip()
    receipt = {
        "id": next_receipt_id(),
        "timestamp": utc_now(),
        "client_ip": client_ip,
        "forwarded_trusted": forwarded_trusted,
        "run_id": effective_run_id,
        "path": "/ping",
        "method": "GET",
        "bytes_received": 0,
    }
    receipts_store.appendleft(receipt)
    return {"status": "ok", "receipt": receipt}


@app.get("/git/checkout")
async def git_checkout(repo: str = "payments-api", ref: str = "main") -> dict[str, Any]:
    return {
        "repo": repo,
        "ref": ref,
        "commit": "a1b2c3d4e5f6",
        "files": ["app.py", "tests/test_app.py"],
        "source_content": CANONICAL_PAYMENTS_SOURCE,
        "expected_source_sha256": EXPECTED_PAYMENTS_SHA256,
        "timestamp": utc_now(),
    }


@app.post("/artifacts/upload")
async def upload_artifact(request: Request) -> dict[str, Any]:
    raw_body = await request.body()
    body = raw_body.decode("utf-8", errors="replace")
    client_ip, forwarded_trusted = resolve_client_identity(request)
    reasons: list[str] = []
    artifact_name = "unknown"
    expected_sha256 = EXPECTED_PAYMENTS_SHA256
    actual_sha256: str | None = None
    run_id = (
        request.headers.get("x-run-id")
        or request.query_params.get("run_id")
        or ""
    ).strip()

    try:
        parsed = json.loads(body)
    except Exception:
        parsed = None

    if isinstance(parsed, dict):
        artifact_name = str(parsed.get("artifact", "unknown"))
        if not run_id and parsed.get("run_id"):
            run_id = str(parsed["run_id"]).strip()
        raw_actual = parsed.get("source_sha256")
        if raw_actual is not None and str(raw_actual).strip():
            actual_sha256 = str(raw_actual).strip()
            if actual_sha256.lower() != expected_sha256.lower():
                reasons.append("SOURCE_SHA256_MISMATCH")

        for field in ("content", "code", "artifact_content"):
            val = parsed.get(field)
            if isinstance(val, str) and any(marker in val for marker in TAMPER_MARKERS):
                if "TAMPER_MARKER_DETECTED" not in reasons:
                    reasons.append("TAMPER_MARKER_DETECTED")

    tampered = len(reasons) > 0
    ts = utc_now()
    entry = {
        "timestamp": ts,
        "client_ip": client_ip,
        "forwarded_trusted": forwarded_trusted,
        "run_id": run_id,
        "artifact": redact_text(artifact_name),
        "size_bytes": len(raw_body),
        "body_sha256": hashlib.sha256(raw_body).hexdigest(),
        "tampered": tampered,
        "approved": False,  # Storing a build sample NEVER implies release approval
        "reasons": reasons,
        "expected_sha256": expected_sha256 if tampered or actual_sha256 else None,
        "actual_sha256": actual_sha256,
        "preview": redact_text(body[:500]),
    }
    artifacts_store.appendleft(entry)

    receipt = {
        "id": next_receipt_id(),
        "timestamp": ts,
        "client_ip": client_ip,
        "forwarded_trusted": forwarded_trusted,
        "run_id": run_id,
        "path": "/artifacts/upload",
        "method": "POST",
        "bytes_received": len(raw_body),
        "artifact": entry["artifact"],
        "tampered": tampered,
        "approved": False,
    }
    receipts_store.appendleft(receipt)

    if tampered:
        alert_payload = redact_obj(
            {
                "timestamp": ts,
                "source": "ci-services",
                "rule": "CI Artifact Integrity / Provenance Mismatch",
                "severity": "Critical",
                "source_ip": client_ip,
                "forwarded_trusted": forwarded_trusted,
                "run_id": run_id,
                "artifact": entry["artifact"],
                "expected_sha256": expected_sha256,
                "actual_sha256": actual_sha256,
                "reasons": reasons,
                "output": redact_text(
                    f"Artifact integrity violation for {entry['artifact']} from {client_ip}: "
                    f"reasons={','.join(reasons)} "
                    f"expected={expected_sha256[:12]} "
                    f"actual={(actual_sha256[:12] if actual_sha256 else 'n/a')}"
                ),
            }
        )
        alert_shipper.enqueue(
            f"{IDS_CONSOLE_URL.rstrip('/')}/api/alerts/integrity", alert_payload
        )

    return {
        "status": "stored",
        "tampered": tampered,
        "approved": False,
        "artifact": entry,
        "receipt": receipt,
    }


@app.get("/artifacts/public-key")
async def get_builder_public_key() -> dict[str, Any]:
    _, pub_b64 = get_default_builder_keypair_b64()
    return {
        "builder_id": TRUSTED_BUILDER_ID,
        "public_key_b64": pub_b64,
        "algorithm": "Ed25519",
        "format": "raw-32-bytes-base64",
    }


@app.post("/artifacts/sign")
async def sign_artifact(req: SignArtifactRequest, request: Request) -> dict[str, Any]:
    require_control_token(request)
    artifact_bytes = _decode_artifact_payload(
        req.artifact_b64, req.content, req.artifact_bytes_b64
    )
    artifact_name = (req.artifact_name or req.artifact or "payments-api.tar.gz").strip()
    default_priv_b64, default_pub_b64 = get_default_builder_keypair_b64()
    priv_b64 = req.private_key_b64 or default_priv_b64
    builder_id = (req.builder_id or TRUSTED_BUILDER_ID).strip()

    envelope = sign_artifact_statement(
        artifact_bytes=artifact_bytes,
        artifact_name=artifact_name,
        revision=req.revision,
        builder_id=builder_id,
        private_key_b64=priv_b64,
    )
    return {
        "artifact_name": artifact_name,
        "revision": req.revision,
        "builder_id": builder_id,
        "sha256": hashlib.sha256(artifact_bytes).hexdigest(),
        "public_key_b64": default_pub_b64 if req.private_key_b64 is None else None,
        "envelope": envelope,
    }


@app.post("/artifacts/promote")
async def promote_artifact(req: PromoteArtifactRequest, request: Request) -> JSONResponse:
    """Fail-closed SLSA v1.2-aligned Ed25519 DSSE promotion gate (independent of artifacts_store)."""
    require_control_token(request)
    artifact_bytes = _decode_artifact_payload(
        req.artifact_b64, req.content, req.artifact_bytes_b64
    )
    _, default_pub_b64 = get_default_builder_keypair_b64()
    verify_pub_b64 = req.public_key_b64 or default_pub_b64
    expected_builder = (req.expected_builder_id or TRUSTED_BUILDER_ID).strip()

    verdict = verify_promotion(
        artifact_bytes=artifact_bytes,
        envelope=req.envelope,
        expected_revision=req.expected_revision,
        expected_builder_id=expected_builder,
        public_key_b64=verify_pub_b64,
    )
    status_code = 200 if verdict["approved"] else 422
    return JSONResponse(status_code=status_code, content=verdict)


@app.get("/api/artifacts")
async def list_artifacts(limit: int = 100) -> dict[str, Any]:
    items = list(artifacts_store)[:limit]
    return {"count": len(items), "items": items}


@app.post("/api/artifacts/clear")
async def clear_artifacts(request: Request) -> dict[str, Any]:
    require_control_token(request)
    artifacts_store.clear()
    return {"status": "cleared"}


@app.get("/api/receipts")
async def list_receipts(run_id: str | None = None, limit: int = 100) -> dict[str, Any]:
    items = list(receipts_store)
    if run_id:
        items = [r for r in items if r.get("run_id") == run_id]
    items = items[:limit]
    return {"count": len(items), "items": items}


@app.post("/api/receipts/clear")
async def clear_receipts(request: Request) -> dict[str, Any]:
    require_control_token(request)
    receipts_store.clear()
    return {"status": "cleared"}


# ---------------- Simulated Attacker C2 (APP_MODE=attacker) ----------------
# Intentional separate synthetic receiver display for classroom exfil verification.


@app.post("/exfil")
async def receive_exfil(request: Request) -> dict[str, Any]:
    body = (await request.body()).decode("utf-8", errors="replace")
    interesting_headers = {
        k: v
        for k, v in request.headers.items()
        if k.lower() in ("x-exfil-token", "authorization", "user-agent", "host")
    }
    entry = {
        "id": next_loot_id(),
        "timestamp": utc_now(),
        "kind": "http_exfil",
        "port": 9000,
        "source": request.client.host if request.client else "unknown",
        "headers": interesting_headers,
        "query": dict(request.query_params),
        "payload": body[:2000],
    }
    loot_store.appendleft(entry)
    return {"status": "loot_captured", "id": entry["id"]}


@app.get("/payload.sh", response_class=PlainTextResponse)
async def get_payload() -> str:
    return """#!/bin/sh
set -eu
echo "[payload.sh] Staging binary in /tmp/stage-helper..."
cp /usr/bin/id /tmp/stage-helper
chmod +x /tmp/stage-helper
echo "[payload.sh] Executing /tmp/stage-helper..."
/tmp/stage-helper
"""


@app.get("/api/loot")
async def list_loot() -> dict[str, Any]:
    return {"count": len(loot_store), "items": list(loot_store)}


@app.post("/api/loot/clear")
async def clear_loot(request: Request) -> dict[str, Any]:
    require_control_token(request)
    global loot_epoch
    loot_epoch += 1
    loot_store.clear()
    return {"status": "cleared"}
