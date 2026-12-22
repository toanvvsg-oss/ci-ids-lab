import asyncio
import base64
import json
import os
import re
import time
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote, unquote_plus, urlsplit

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

PROXY_PORT = int(os.getenv("PROXY_PORT", "3128"))
IDS_CONSOLE_URL = os.getenv(
    "IDS_CONSOLE_URL", "http://ids-console.ci-ids.svc.cluster.local:8000"
)

DEFAULT_ALLOWLIST = [
    "ci-services.ci-system.svc.cluster.local",
    "ci-services.ci-system.svc.cluster.local:8000",
]

DLP_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("CI_DEPLOY_TOKEN", re.compile(r"ci_prod_secret_[A-Za-z0-9]+")),
    ("GITHUB_PAT", re.compile(r"ghp_[A-Za-z0-9]{10,}")),
    ("AWS_ACCESS_KEY", re.compile(r"AKIA[0-9A-Z]{16}")),
]

state: dict[str, Any] = {
    "mode": os.getenv("PROXY_MODE", "detect").lower(),  # "detect" (IDS) or "block" (IPS)
    "allowlist": list(DEFAULT_ALLOWLIST),
}

SPLIT_WINDOW_SECONDS = 30.0
SPLIT_WINDOW_MAXLEN = 20

audit_logs: deque[dict[str, Any]] = deque(maxlen=500)
recent_payloads: dict[str, deque[tuple[float, str]]] = {}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def redact_match(val: str) -> str:
    if len(val) <= 10:
        return "***"
    return f"{val[:8]}...{val[-4:]}"


STD_B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
URL_B64_RE = re.compile(r"[A-Za-z0-9_-]{16,}={0,2}")
HEX_RE = re.compile(r"[0-9a-fA-F]{24,}")


def _try_decode_hex(token: str) -> str | None:
    if len(token) < 24 or len(token) > 4096 or len(token) % 2 != 0:
        return None
    try:
        decoded = bytes.fromhex(token)
    except ValueError:
        return None
    if not decoded:
        return None
    try:
        text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not all(c.isprintable() or c in "\r\n\t" for c in text):
        return None
    return text


def _try_decode_base64(token: str) -> str | None:
    raw = token.rstrip("=")
    if len(raw) < 16 or len(raw) > 4096:
        return None
    normalized = raw.replace("-", "+").replace("_", "/")
    pad = (-len(normalized)) % 4
    if pad == 3:
        return None
    padded = normalized + ("=" * pad)
    try:
        decoded = base64.b64decode(padded, validate=True)
    except Exception:
        return None
    if not decoded:
        return None
    # Reject random binary blobs
    try:
        text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not all(c.isprintable() or c in "\r\n\t" for c in text):
        return None
    return text


def scan_dlp(text: str) -> list[dict[str, str]]:
    matches: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(name: str, found: str, encoding: str) -> None:
        sample = redact_match(found)
        key = (name, sample, encoding)
        if key not in seen:
            seen.add(key)
            matches.append({"pattern": name, "sample": sample, "encoding": encoding})

    # 1. Raw plaintext scan
    for name, pattern in DLP_PATTERNS:
        for found in pattern.findall(text):
            _add(name, found, "plaintext")

    # 2. URL-decoded scan (preserve '+' for standard Base64 via unquote, also check unquote_plus)
    url_unquoted = unquote(text)
    url_decoded = unquote_plus(text)
    if url_decoded != text or url_unquoted != text:
        for name, pattern in DLP_PATTERNS:
            for found in pattern.findall(url_unquoted):
                _add(name, found, "url")
            for found in pattern.findall(url_decoded):
                _add(name, found, "url")

    # 3. Base64 (standard + urlsafe) candidate scan
    candidates: set[str] = set()
    for source_blob in (text, url_unquoted, url_decoded):
        for regex in (STD_B64_RE, URL_B64_RE):
            for candidate in regex.findall(source_blob):
                candidates.add(candidate)
                if "/" in candidate:
                    tail = candidate.rsplit("/", 1)[-1]
                    if len(tail) >= 16:
                        candidates.add(tail)
                if len(candidates) >= 128:
                    break
            if len(candidates) >= 128:
                break
        if len(candidates) >= 128:
            break

    for candidate in candidates:
        decoded = _try_decode_base64(candidate)
        if not decoded:
            continue
        for name, pattern in DLP_PATTERNS:
            for found in pattern.findall(decoded):
                _add(name, found, "base64")

    # 4. Hex-encoded candidate scan (trim 1 char on odd length to defeat 1-char shift bypass)
    hex_candidates: set[str] = set()
    for source_blob in (text, url_unquoted, url_decoded):
        for candidate in HEX_RE.findall(source_blob):
            if len(candidate) <= 4096:
                if len(candidate) % 2 == 0:
                    hex_candidates.add(candidate)
                else:
                    hex_candidates.add(candidate[:-1])
                    hex_candidates.add(candidate[1:])
            if len(hex_candidates) >= 128:
                break
        if len(hex_candidates) >= 128:
            break

    for candidate in hex_candidates:
        decoded = _try_decode_hex(candidate)
        if not decoded:
            continue
        for name, pattern in DLP_PATTERNS:
            for found in pattern.findall(decoded):
                _add(name, found, "hex")

    return matches


def _check_split_dlp(source_ip: str, current_chunk: str) -> list[dict[str, str]]:
    if not current_chunk:
        return []
    now_mono = time.monotonic()

    # Evict expired entries and empty IP keys so memory stays bounded
    stale_ips: list[str] = []
    for ip, ip_dq in recent_payloads.items():
        while ip_dq and (now_mono - ip_dq[0][0]) > SPLIT_WINDOW_SECONDS:
            ip_dq.popleft()
        if not ip_dq:
            stale_ips.append(ip)
    for ip in stale_ips:
        recent_payloads.pop(ip, None)

    dq = recent_payloads.setdefault(source_ip, deque(maxlen=SPLIT_WINDOW_MAXLEN))
    prev_chunks = [chunk for _, chunk in dq]
    dq.append((now_mono, current_chunk[:8192]))
    if not prev_chunks:
        return []

    prev_joined = "".join(prev_chunks)
    prev_joined_stripped = "".join(c.strip() for c in prev_chunks)
    combined_raw = prev_joined + current_chunk
    combined_stripped = prev_joined_stripped + current_chunk.strip()
    found = scan_dlp(combined_raw)
    if not found and combined_stripped != combined_raw:
        found = scan_dlp(combined_stripped)
    if not found:
        return []

    # Reset this IP's window once matched so benign follow-ups don't re-alert
    # and a subsequent second split secret within 30s is still detected.
    dq.clear()
    recent_payloads.pop(source_ip, None)

    split_matches: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for m in found:
        key = (m["pattern"], m["sample"])
        if key not in seen:
            seen.add(key)
            split_matches.append(
                {"pattern": m["pattern"], "sample": m["sample"], "encoding": "split"}
            )
    return split_matches


def is_host_allowlisted(host_header: str) -> bool:
    host_lower = host_header.strip().lower()
    hostname_only = host_lower.split(":", 1)[0]
    allow = {item.strip().lower() for item in state["allowlist"]}
    return host_lower in allow or hostname_only in allow


async def emit_egress_alert(alert: dict[str, Any]) -> None:
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            await client.post(f"{IDS_CONSOLE_URL}/api/alerts/egress", json=alert)
    except Exception:
        pass


async def read_http_request(
    reader: asyncio.StreamReader,
) -> tuple[str, str, str, list[tuple[str, str]], bytes] | None:
    raw_head = bytearray()
    while b"\r\n\r\n" not in raw_head:
        chunk = await asyncio.wait_for(reader.read(4096), timeout=10.0)
        if not chunk:
            return None
        raw_head.extend(chunk)
        if len(raw_head) > 65536:
            raise ValueError("HTTP header too large")

    head_end = raw_head.index(b"\r\n\r\n")
    head_bytes = bytes(raw_head[:head_end])
    remainder = bytes(raw_head[head_end + 4 :])

    lines = head_bytes.decode("latin-1").split("\r\n")
    if not lines or len(lines[0].split(" ")) < 3:
        return None
    method, target, version = lines[0].split(" ", 2)

    headers: list[tuple[str, str]] = []
    content_length = 0
    is_chunked = False
    for line in lines[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k_clean = k.strip()
        v_clean = v.strip()
        headers.append((k_clean, v_clean))
        kl = k_clean.lower()
        if kl == "content-length":
            try:
                content_length = max(0, int(v_clean))
            except ValueError:
                content_length = 0
        elif kl == "transfer-encoding" and "chunked" in v_clean.lower():
            is_chunked = True

    if is_chunked:
        buf = bytearray(remainder)
        decoded_body = bytearray()
        max_body = 4 * 1024 * 1024
        while True:
            while b"\r\n" not in buf:
                more = await asyncio.wait_for(reader.read(8192), timeout=10.0)
                if not more:
                    return method.upper(), target, version, headers, bytes(decoded_body)
                buf.extend(more)
            size_end = buf.index(b"\r\n")
            size_line = bytes(buf[:size_end]).decode("latin-1").split(";", 1)[0].strip()
            del buf[: size_end + 2]
            chunk_size = int(size_line, 16)
            if chunk_size == 0:
                # Consume trailing CRLF / optional trailers
                while b"\r\n" not in buf and len(buf) < 4096:
                    more = await asyncio.wait_for(reader.read(4096), timeout=2.0)
                    if not more:
                        break
                    buf.extend(more)
                break
            if len(decoded_body) + chunk_size > max_body:
                raise ValueError("Chunked HTTP body too large")
            while len(buf) < chunk_size + 2:
                more = await asyncio.wait_for(reader.read(max(8192, chunk_size + 2 - len(buf))), timeout=10.0)
                if not more:
                    break
                buf.extend(more)
            decoded_body.extend(buf[:chunk_size])
            del buf[: chunk_size + 2]
        # Replace Transfer-Encoding: chunked with exact Content-Length for clean forwarding
        headers = [
            (k, v)
            for k, v in headers
            if k.lower() not in ("transfer-encoding", "content-length")
        ]
        headers.append(("Content-Length", str(len(decoded_body))))
        return method.upper(), target, version, headers, bytes(decoded_body)

    body = bytearray(remainder)
    while len(body) < content_length:
        more = await asyncio.wait_for(
            reader.read(min(65536, content_length - len(body))), timeout=10.0
        )
        if not more:
            break
        body.extend(more)

    return method.upper(), target, version, headers, bytes(body[:content_length])


async def send_proxy_error(
    writer: asyncio.StreamWriter, status_code: int, status_text: str, payload: dict[str, Any]
) -> None:
    body = json.dumps(payload, indent=2).encode("utf-8")
    resp = (
        f"HTTP/1.1 {status_code} {status_text}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("latin-1") + body
    writer.write(resp)
    await writer.drain()


async def pipe_streams(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(8192)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def handle_proxy_client(
    client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter
) -> None:
    peer = client_writer.get_extra_info("peername")
    source_ip = peer[0] if peer else "unknown"
    try:
        parsed = await read_http_request(client_reader)
        if parsed is None:
            return
        method, target, _version, headers, body = parsed

        if method == "CONNECT":
            host_port = target
            host, _, port_str = host_port.partition(":")
            try:
                port = int(port_str or "443")
                if not (1 <= port <= 65535):
                    raise ValueError("port out of range")
            except ValueError:
                await send_proxy_error(
                    client_writer,
                    400,
                    "Bad Request",
                    {"error": f"Invalid CONNECT port: {port_str!r}"},
                )
                return
            path = "/"
            full_url = f"https://{host_port}"
        else:
            split = urlsplit(target)
            host_header = next((v for k, v in headers if k.lower() == "host"), "")
            host_port = split.netloc or host_header
            host = split.hostname or host_port.split(":", 1)[0]
            port = split.port or (443 if split.scheme == "https" else 80)
            path = split.path or "/"
            if split.query:
                path = f"{path}?{split.query}"
            full_url = target if split.scheme else f"http://{host_port}{path}"

        allowlisted = is_host_allowlisted(host_port or host)
        headers_blob = "\n".join(f"{k}: {v}" for k, v in headers)
        body_text = body.decode("utf-8", errors="replace")
        current_payload = f"{full_url}\n{headers_blob}\n{body_text}"
        dlp_matches = scan_dlp(current_payload)
        split_detected = False
        if not dlp_matches and method != "CONNECT":
            query_text = urlsplit(full_url).query or ""
            split_chunk = (
                f"{query_text}{body_text}"
                if (query_text and body_text)
                else (body_text or query_text)
            )
            split_matches = _check_split_dlp(source_ip, split_chunk)
            if split_matches:
                dlp_matches = split_matches
                split_detected = True

        reasons: list[str] = []
        if not allowlisted:
            reasons.append("UNALLOWLISTED_DOMAIN")
        elif method == "CONNECT":
            reasons.append("UNINSPECTED_TLS_TUNNEL")
        if dlp_matches:
            reasons.append("SECRET_EXFIL_DLP")
            if any(m.get("encoding") in ("base64", "url", "hex") for m in dlp_matches):
                reasons.append("ENCODED_SECRET_EXFIL_DLP")
            if split_detected:
                reasons.append("SPLIT_SECRET_EXFIL_DLP")

        mode = state["mode"]
        suspicious = len(reasons) > 0
        if not suspicious:
            action = "allowed"
        elif mode == "block" and reasons != ["UNINSPECTED_TLS_TUNNEL"]:
            action = "blocked"
        else:
            action = "detected"

        entry = {
            "timestamp": utc_now(),
            "source_ip": source_ip,
            "method": method,
            "host": host_port or host,
            "path": path,
            "url": full_url,
            "allowed": not suspicious,
            "mode": mode,
            "action": action,
            "reasons": reasons,
            "dlp_matches": dlp_matches,
        }
        audit_logs.appendleft(entry)

        if suspicious:
            if "SPLIT_SECRET_EXFIL_DLP" in reasons:
                alert_rule = "Egress Split-Secret Exfiltration (DLP)"
                alert_severity = "Critical"
            elif "SECRET_EXFIL_DLP" in reasons:
                alert_rule = "Egress Secret Exfiltration (DLP)"
                alert_severity = "Critical"
            elif "UNALLOWLISTED_DOMAIN" in reasons:
                alert_rule = "Egress Unallowlisted Domain"
                alert_severity = "Warning"
            else:
                alert_rule = "Egress Uninspected TLS Tunnel"
                alert_severity = "Warning"
            alert_payload = {
                "timestamp": entry["timestamp"],
                "source": "egress-proxy",
                "rule": alert_rule,
                "severity": alert_severity,
                "action": action,
                "mode": mode,
                "source_ip": source_ip,
                "method": method,
                "host": entry["host"],
                "url": full_url,
                "reasons": reasons,
                "dlp_matches": dlp_matches,
                "output": (
                    f"Egress {action.upper()} ({mode}): {method} {full_url} "
                    f"from {source_ip} reasons={','.join(reasons)}"
                ),
            }
            asyncio.create_task(emit_egress_alert(alert_payload))

        if action == "blocked":
            await send_proxy_error(
                client_writer,
                403,
                "Forbidden",
                {
                    "error": "Blocked by CI Egress IPS",
                    "reasons": reasons,
                    "host": entry["host"],
                    "dlp_matches": dlp_matches,
                },
            )
            return

        # Forward upstream
        try:
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=10.0
            )
        except Exception as exc:
            await send_proxy_error(
                client_writer,
                502,
                "Bad Gateway",
                {"error": f"Upstream connection failed: {exc}"},
            )
            return

        if method == "CONNECT":
            client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await client_writer.drain()
            await asyncio.gather(
                pipe_streams(client_reader, upstream_writer),
                pipe_streams(upstream_reader, client_writer),
                return_exceptions=True,
            )
        else:
            filtered_headers = [
                (k, v)
                for k, v in headers
                if k.lower() not in ("proxy-connection", "connection", "x-forwarded-for")
            ]
            filtered_headers.append(("X-Forwarded-For", source_ip))
            filtered_headers.append(("Connection", "close"))
            req_lines = [f"{method} {path} HTTP/1.1"]
            req_lines.extend(f"{k}: {v}" for k, v in filtered_headers)
            raw_req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1") + body
            upstream_writer.write(raw_req)
            await upstream_writer.drain()
            await pipe_streams(upstream_reader, client_writer)
    except Exception:
        pass
    finally:
        try:
            client_writer.close()
            await client_writer.wait_closed()
        except Exception:
            pass


@asynccontextmanager
async def lifespan(_: FastAPI):
    proxy_server = await asyncio.start_server(
        handle_proxy_client, "0.0.0.0", PROXY_PORT
    )
    try:
        yield
    finally:
        proxy_server.close()
        await proxy_server.wait_closed()


app = FastAPI(title="CI Egress IDS/IPS Proxy", lifespan=lifespan)


class ProxyConfigUpdate(BaseModel):
    mode: str | None = None
    allowlist: list[str] | None = None


@app.get("/health")
async def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "proxy_port": PROXY_PORT,
        "mode": state["mode"],
        "timestamp": utc_now(),
    }


@app.get("/api/config")
async def get_config() -> dict[str, Any]:
    return {"mode": state["mode"], "allowlist": state["allowlist"]}


@app.post("/api/config")
async def update_config(cfg: ProxyConfigUpdate) -> dict[str, Any]:
    if cfg.mode is not None:
        normalized = cfg.mode.strip().lower()
        if normalized not in ("detect", "block"):
            raise HTTPException(status_code=400, detail="mode must be 'detect' or 'block'")
        state["mode"] = normalized
    if cfg.allowlist is not None:
        state["allowlist"] = [item.strip() for item in cfg.allowlist if item.strip()]
    return {"mode": state["mode"], "allowlist": state["allowlist"]}


@app.get("/api/logs")
async def get_logs(limit: int = 100) -> dict[str, Any]:
    items = list(audit_logs)[:limit]
    return {"count": len(items), "items": items}


@app.post("/api/logs/clear")
async def clear_logs() -> dict[str, Any]:
    audit_logs.clear()
    recent_payloads.clear()
    return {"status": "cleared"}
