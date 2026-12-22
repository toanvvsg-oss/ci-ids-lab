import asyncio
import hashlib
import json
import os
import struct
import uuid
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse

APP_MODE = os.getenv("APP_MODE", "ci").lower()
TCP_C2_PORT = int(os.getenv("TCP_C2_PORT", "4444"))
DNS_C2_PORT = int(os.getenv("DNS_C2_PORT", "53"))
IDS_CONSOLE_URL = os.getenv(
    "IDS_CONSOLE_URL", "http://ids-console.ci-ids.svc.cluster.local:8000"
)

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
loot_store: deque[dict[str, Any]] = deque(maxlen=200)
loot_epoch = 0


def next_loot_id() -> str:
    return f"loot-{uuid.uuid4().hex[:10]}"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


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
        # Handle DNS name compression pointers safely
        if (length & 0xC0) == 0xC0:
            if pos + 2 > len(data):
                return None
            pos += 2
            break
        # Reject RFC 1035 reserved label length bits and labels > 63 bytes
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

        # Minimal valid RFC 1035 NXDOMAIN response so clients finish immediately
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


async def emit_integrity_alert(alert: dict[str, Any]) -> None:
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            await client.post(f"{IDS_CONSOLE_URL}/api/alerts/integrity", json=alert)
    except Exception:
        pass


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
    try:
        yield
    finally:
        if tcp_server is not None:
            tcp_server.close()
            await tcp_server.wait_closed()
        if dns_transport is not None:
            dns_transport.close()


app = FastAPI(title=f"CI Lab Service ({APP_MODE})", lifespan=lifespan)


@app.get("/health")
async def health() -> dict[str, Any]:
    return {"status": "ok", "mode": APP_MODE, "timestamp": utc_now()}


# ---------------- Internal CI Services (APP_MODE=ci) ----------------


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
    body = (await request.body()).decode("utf-8", errors="replace")
    xff = request.headers.get("x-forwarded-for", "")
    client_ip = xff.split(",", 1)[0].strip() or (
        request.client.host if request.client else "unknown"
    )
    reasons: list[str] = []
    artifact_name = "unknown"
    expected_sha256 = EXPECTED_PAYMENTS_SHA256
    actual_sha256: str | None = None

    try:
        parsed = json.loads(body)
    except Exception:
        parsed = None

    if isinstance(parsed, dict):
        artifact_name = str(parsed.get("artifact", "unknown"))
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
    entry = {
        "timestamp": utc_now(),
        "client_ip": client_ip,
        "artifact": artifact_name,
        "size_bytes": len(body.encode("utf-8")),
        "tampered": tampered,
        "reasons": reasons,
        "expected_sha256": expected_sha256 if tampered or actual_sha256 else None,
        "actual_sha256": actual_sha256,
        "preview": body[:500],
    }
    artifacts_store.appendleft(entry)

    if tampered:
        alert_payload = {
            "timestamp": entry["timestamp"],
            "source": "ci-services",
            "rule": "CI Artifact Integrity / Provenance Mismatch",
            "severity": "Critical",
            "source_ip": client_ip,
            "artifact": artifact_name,
            "expected_sha256": expected_sha256,
            "actual_sha256": actual_sha256,
            "reasons": reasons,
            "output": (
                f"Artifact integrity violation for {artifact_name} from {client_ip}: "
                f"reasons={','.join(reasons)} "
                f"expected={expected_sha256[:12]} "
                f"actual={(actual_sha256[:12] if actual_sha256 else 'n/a')}"
            ),
        }
        asyncio.create_task(emit_integrity_alert(alert_payload))

    return {"status": "stored", "tampered": tampered, "artifact": entry}


@app.get("/api/artifacts")
async def list_artifacts() -> dict[str, Any]:
    return {"count": len(artifacts_store), "items": list(artifacts_store)}


# ---------------- Simulated Attacker C2 (APP_MODE=attacker) ----------------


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
async def clear_loot() -> dict[str, Any]:
    global loot_epoch
    loot_epoch += 1
    loot_store.clear()
    return {"status": "cleared"}
