import asyncio
import base64
import json
import os
import re
import secrets
import time
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import parse_qsl, unquote, unquote_plus, urlsplit

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel

try:
    from common.redaction import redact_match, redact_obj, redact_text, redact_url
    from common.telemetry import AsyncAlertShipper
except ImportError:
    from services.common.redaction import redact_match, redact_obj, redact_text, redact_url
    from services.common.telemetry import AsyncAlertShipper

PROXY_PORT = int(os.getenv("PROXY_PORT", "3128"))
IDS_CONSOLE_URL = os.getenv(
    "IDS_CONSOLE_URL", "http://ids-console.ci-ids.svc.cluster.local:8000"
)
SENSOR_PROXY_TOKEN = os.getenv("SENSOR_PROXY_TOKEN", "ci-ids-sensor-proxy-token")
PROXY_CONTROL_TOKEN = os.getenv("PROXY_CONTROL_TOKEN", "ci-ids-proxy-control-token")
PROXY_FORWARD_TOKEN = os.getenv("PROXY_FORWARD_TOKEN", "ci-ids-proxy-forward-token")

# Exact (hostname:port) allowlist only — no bare hostname / port-stripping fallback.
DEFAULT_ALLOWLIST = [
    "ci-services.ci-system.svc.cluster.local:8000",
]

DLP_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("CI_DEPLOY_TOKEN", re.compile(r"ci_prod_secret_[A-Za-z0-9]+")),
    ("GITHUB_PAT", re.compile(r"ghp_[A-Za-z0-9]{10,}")),
    ("AWS_ACCESS_KEY", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("SYNTHETIC_MARKER", re.compile(r"ci_split_marker_[A-Za-z0-9_]+")),
]

MAX_DLP_SCAN_BYTES = 256 * 1024
SPLIT_WINDOW_SECONDS = 30.0
SPLIT_WINDOW_MAXLEN = 20

MANAGEMENT_HOST_EXACT = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "::1",
        "0.0.0.0",
        "ids-console",
        "egress-proxy",
        "kubernetes",
        "kubernetes.default",
        "falco-health",
    }
)
MANAGEMENT_HOST_PREFIXES = (
    "ids-console.",
    "egress-proxy.",
    "kubernetes.default.",
    "falco-health.",
    "127.",
)

state: dict[str, Any] = {
    "mode": os.getenv("PROXY_MODE", "detect").lower(),  # "detect" (IDS) or "block" (IPS)
    "allowlist": list(DEFAULT_ALLOWLIST),
    "split_dlp_enabled": os.getenv("SPLIT_DLP_ENABLED", "true").lower()
    in ("1", "true", "yes", "on"),
}

audit_logs: deque[dict[str, Any]] = deque(maxlen=500)

STD_B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
URL_B64_RE = re.compile(r"[A-Za-z0-9_-]{16,}={0,2}")
HEX_RE = re.compile(r"[0-9a-fA-F]{24,}")

alert_shipper = AsyncAlertShipper(
    sensor_name="egress-proxy",
    console_url=IDS_CONSOLE_URL,
    sensor_token=SENSOR_PROXY_TOKEN,
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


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
    try:
        text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not all(c.isprintable() or c in "\r\n\t" for c in text):
        return None
    return text


def scan_dlp(text: str) -> list[dict[str, str]]:
    """Scan plaintext, URL-decoded, Base64, and Hex content up to 256 KB."""
    if not text:
        return []
    bounded_text = text[:MAX_DLP_SCAN_BYTES]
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
        for found in pattern.findall(bounded_text):
            _add(name, found, "plaintext")

    # 2. URL-decoded scan
    url_unquoted = unquote(bounded_text)[:MAX_DLP_SCAN_BYTES]
    url_decoded = unquote_plus(bounded_text)[:MAX_DLP_SCAN_BYTES]
    if url_decoded != bounded_text or url_unquoted != bounded_text:
        for name, pattern in DLP_PATTERNS:
            for found in pattern.findall(url_unquoted):
                _add(name, found, "url")
            for found in pattern.findall(url_decoded):
                _add(name, found, "url")

    # 3. Base64 (standard + urlsafe) candidate scan bounded by total bytes (not 128-cap)
    b64_candidates: set[str] = set()
    b64_bytes_budget = MAX_DLP_SCAN_BYTES
    for source_blob in (bounded_text, url_unquoted, url_decoded):
        for regex in (STD_B64_RE, URL_B64_RE):
            for candidate in regex.findall(source_blob):
                if b64_bytes_budget <= 0:
                    break
                if candidate not in b64_candidates:
                    b64_candidates.add(candidate)
                    b64_bytes_budget -= len(candidate)
                if "/" in candidate:
                    tail = candidate.rsplit("/", 1)[-1]
                    if len(tail) >= 16 and tail not in b64_candidates:
                        b64_candidates.add(tail)
                        b64_bytes_budget -= len(tail)

    for candidate in b64_candidates:
        decoded = _try_decode_base64(candidate)
        if not decoded:
            continue
        for name, pattern in DLP_PATTERNS:
            for found in pattern.findall(decoded):
                _add(name, found, "base64")

    # 4. Hex-encoded candidate scan bounded by total bytes
    hex_candidates: set[str] = set()
    hex_bytes_budget = MAX_DLP_SCAN_BYTES
    for source_blob in (bounded_text, url_unquoted, url_decoded):
        for candidate in HEX_RE.findall(source_blob):
            if hex_bytes_budget <= 0:
                break
            if len(candidate) <= 4096:
                variants = (
                    (candidate,)
                    if len(candidate) % 2 == 0
                    else (candidate[:-1], candidate[1:])
                )
                for variant in variants:
                    if variant not in hex_candidates:
                        hex_candidates.add(variant)
                        hex_bytes_budget -= len(variant)

    for candidate in hex_candidates:
        decoded = _try_decode_hex(candidate)
        if not decoded:
            continue
        for name, pattern in DLP_PATTERNS:
            for found in pattern.findall(decoded):
                _add(name, found, "hex")

    return matches


def _collect_json_leaf_strings(
    value: Any, prefix: str = "", out: list[tuple[str, str]] | None = None
) -> list[tuple[str, str]]:
    if out is None:
        out = []
    if isinstance(value, str):
        if value:
            out.append((prefix or "root", value))
    elif isinstance(value, dict):
        for k, v in value.items():
            key_lower = str(k).lower()
            if key_lower in ("run_id", "timestamp"):
                continue
            child_prefix = f"{prefix}.{key_lower}" if prefix else key_lower
            _collect_json_leaf_strings(v, child_prefix, out)
    elif isinstance(value, list):
        for item in value:
            _collect_json_leaf_strings(item, prefix, out)
    return out


def extract_split_channels(
    query_text: str, headers: list[tuple[str, str]], body_text: str
) -> dict[str, str]:
    """Extract normalized candidate fragment channels for split-DLP inspection."""
    channels: dict[str, str] = {}
    combined_parts: list[str] = []

    if query_text:
        query_vals: list[str] = []
        for k, v in parse_qsl(query_text, keep_blank_values=True):
            if k.lower() == "run_id" or not v:
                continue
            ch_key = f"query:{k.lower()}"
            channels[ch_key] = channels.get(ch_key, "") + v
            query_vals.append(v)
        if query_vals:
            joined_q = "".join(query_vals)
            channels["query_all"] = joined_q
            combined_parts.append(joined_q)

    frag_headers = [
        v for k, v in headers if k.lower().startswith("x-fragment") and v
    ]
    if frag_headers:
        joined_h = "".join(frag_headers)
        channels["x-fragment"] = joined_h
        combined_parts.append(joined_h)

    if body_text:
        channels["body"] = body_text[:8192]
        json_leaves: list[tuple[str, str]] = []
        stripped_body = body_text.strip()
        if stripped_body.startswith(("{", "[")):
            try:
                parsed = json.loads(stripped_body)
                json_leaves = _collect_json_leaf_strings(parsed)
            except Exception:
                json_leaves = []

        if json_leaves:
            leaf_vals: list[str] = []
            for path, leaf_val in json_leaves:
                ch_key = f"json:{path}"
                channels[ch_key] = channels.get(ch_key, "") + leaf_val
                leaf_vals.append(leaf_val)
            joined_json = "".join(leaf_vals)
            channels["json_all"] = joined_json
            combined_parts.append(joined_json)
        else:
            combined_parts.append(body_text[:8192])

    if combined_parts:
        channels["combined"] = "".join(combined_parts)[:8192]

    return channels


class SplitDlpTracker:
    """Time-windowed split-secret detector scoped by (source_ip, run_id, channel)."""

    def __init__(
        self,
        window_seconds: float = SPLIT_WINDOW_SECONDS,
        maxlen: int = SPLIT_WINDOW_MAXLEN,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.window_seconds = window_seconds
        self.maxlen = maxlen
        self.clock = clock
        self._windows: dict[tuple[str, str, str], deque[tuple[float, str]]] = {}

    def clear(self) -> None:
        self._windows.clear()

    def _evict_expired(self, now_mono: float) -> None:
        stale_keys: list[tuple[str, str, str]] = []
        for key, dq in self._windows.items():
            while dq and (now_mono - dq[0][0]) > self.window_seconds:
                dq.popleft()
            if not dq:
                stale_keys.append(key)
        for key in stale_keys:
            self._windows.pop(key, None)

    def check_channels(
        self,
        source_ip: str,
        channels: dict[str, str],
        *,
        run_id: str = "",
        now_mono: float | None = None,
    ) -> list[dict[str, str]]:
        if not channels:
            return []
        ts = self.clock() if now_mono is None else now_mono
        self._evict_expired(ts)

        found_all: list[dict[str, str]] = []
        matched = False

        for channel_name, chunk in channels.items():
            if not chunk:
                continue
            scope_key = (source_ip, run_id, channel_name)
            dq = self._windows.setdefault(scope_key, deque(maxlen=self.maxlen))
            prev_chunks = [c for _, c in dq]
            dq.append((ts, chunk[:8192]))
            if not prev_chunks:
                continue

            combined_raw = "".join(prev_chunks) + chunk
            combined_stripped = "".join(c.strip() for c in prev_chunks) + chunk.strip()
            found = scan_dlp(combined_raw)
            if not found and combined_stripped != combined_raw:
                found = scan_dlp(combined_stripped)
            if found:
                matched = True
                found_all.extend(found)

        if not matched:
            return []

        # Clear all channels for this (source_ip, run_id) once matched so benign
        # follow-up traffic does not re-trigger on the already-caught secret.
        for key in list(self._windows.keys()):
            if key[0] == source_ip and key[1] == run_id:
                self._windows.pop(key, None)

        split_matches: list[dict[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for m in found_all:
            dedup_key = (m["pattern"], m["sample"])
            if dedup_key not in seen:
                seen.add(dedup_key)
                split_matches.append(
                    {"pattern": m["pattern"], "sample": m["sample"], "encoding": "split"}
                )
        return split_matches


split_dlp_tracker = SplitDlpTracker()
# Backward-compatible reference cleared by /api/logs/clear
recent_payloads = split_dlp_tracker._windows


def _check_split_dlp(
    source_ip: str,
    current_chunk: str | dict[str, str],
    *,
    run_id: str = "",
    now_mono: float | None = None,
) -> list[dict[str, str]]:
    if isinstance(current_chunk, str):
        channels = {"body": current_chunk} if current_chunk else {}
    else:
        channels = current_chunk
    return split_dlp_tracker.check_channels(
        source_ip, channels, run_id=run_id, now_mono=now_mono
    )


def parse_host_port(
    host_spec: str, default_port: int | None = None
) -> tuple[str, int] | None:
    """Parse 'host:port' or '[ipv6]:port' into normalized (hostname, port)."""
    raw = host_spec.strip().lower()
    if not raw or "@" in raw:
        return None
    if raw.startswith("["):
        end_bracket = raw.find("]")
        if end_bracket == -1:
            return None
        host = raw[1:end_bracket]
        rest = raw[end_bracket + 1 :]
        if rest.startswith(":"):
            try:
                port = int(rest[1:])
            except ValueError:
                return None
        elif rest == "" and default_port is not None:
            port = default_port
        else:
            return None
    else:
        if ":" in raw:
            host, port_str = raw.rsplit(":", 1)
            try:
                port = int(port_str)
            except ValueError:
                return None
        elif default_port is not None:
            host = raw
            port = default_port
        else:
            return None

    host = host.rstrip(".")
    if not host or not (1 <= port <= 65535):
        return None
    return host, port


def is_host_allowlisted(
    host: str, port: int | None = None, allowlist: list[str] | None = None
) -> bool:
    """Match exact (hostname, port) tuples only — no port-stripping fallback."""
    if port is None:
        parsed_req = parse_host_port(host, default_port=80)
    else:
        clean_host = host.strip().lower().strip("[]").rstrip(".")
        if not clean_host or "@" in clean_host or not (1 <= int(port) <= 65535):
            return False
        parsed_req = (clean_host, int(port))

    if parsed_req is None:
        return False

    entries = state["allowlist"] if allowlist is None else allowlist
    allowed_pairs: set[tuple[str, int]] = set()
    for item in entries:
        parsed_item = parse_host_port(item, default_port=80)
        if parsed_item is not None:
            allowed_pairs.add(parsed_item)
    return parsed_req in allowed_pairs


def is_management_endpoint(host: str, port: int) -> bool:
    """Return True for control-plane, loopback, or proxy-admin endpoints."""
    if int(port) == 8001:
        return True
    normalized = host.strip().lower().strip("[]").rstrip(".")
    if normalized in MANAGEMENT_HOST_EXACT:
        return True
    return any(normalized.startswith(prefix) for prefix in MANAGEMENT_HOST_PREFIXES)


def extract_run_id(headers: list[tuple[str, str]], query_text: str) -> str:
    for k, v in headers:
        if k.lower() == "x-run-id" and v.strip():
            return v.strip()
    if query_text:
        for k, v in parse_qsl(query_text, keep_blank_values=True):
            if k.lower() == "run_id" and v.strip():
                return v.strip()
    return ""


def evaluate_proxy_request(
    method: str,
    target: str,
    headers: list[tuple[str, str]],
    body: bytes,
    source_ip: str,
    *,
    now_mono: float | None = None,
) -> dict[str, Any]:
    """Pure request inspection logic shared by the proxy server and offline tests."""
    method_upper = method.upper()
    host_header = next((v for k, v in headers if k.lower() == "host"), "").strip()

    # 1. Reject URL userinfo parser differentials unconditionally (even in detect mode)
    if method_upper == "CONNECT":
        if "@" in target or "@" in host_header:
            safe_url = redact_url(f"https://{target}")
            return {
                "status_code": 403,
                "status_text": "Forbidden",
                "action": "blocked",
                "suspicious": True,
                "reasons": ["URL_USERINFO_REJECTED"],
                "alert_rule": "Egress URL Userinfo Parser Differential Blocked",
                "alert_severity": "Critical",
                "host": redact_text(target),
                "upstream_host": "",
                "upstream_port": 0,
                "path": "/",
                "url": safe_url,
                "run_id": extract_run_id(headers, ""),
                "dlp_matches": [],
                "error_message": "Blocked: URL userinfo (@) is prohibited",
            }
        parsed_connect = parse_host_port(target, default_port=443)
        if parsed_connect is None:
            return {
                "status_code": 400,
                "status_text": "Bad Request",
                "action": "invalid",
                "suspicious": False,
                "reasons": ["INVALID_CONNECT_TARGET"],
                "host": redact_text(target),
                "upstream_host": "",
                "upstream_port": 0,
                "path": "/",
                "url": redact_text(target),
                "run_id": extract_run_id(headers, ""),
                "dlp_matches": [],
                "error_message": f"Invalid CONNECT target: {target!r}",
            }
        host, port = parsed_connect
        host_port = f"{host}:{port}"
        path = "/"
        query_text = ""
        full_url = f"https://{host_port}"
    else:
        split = urlsplit(target)
        has_userinfo = (
            split.username is not None
            or split.password is not None
            or "@" in split.netloc
            or "@" in host_header
        )
        if has_userinfo:
            safe_url = redact_url(target)
            return {
                "status_code": 403,
                "status_text": "Forbidden",
                "action": "blocked",
                "suspicious": True,
                "reasons": ["URL_USERINFO_REJECTED"],
                "alert_rule": "Egress URL Userinfo Parser Differential Blocked",
                "alert_severity": "Critical",
                "host": redact_text(split.netloc or host_header),
                "upstream_host": "",
                "upstream_port": 0,
                "path": redact_text(split.path or "/"),
                "url": safe_url,
                "run_id": extract_run_id(headers, split.query or ""),
                "dlp_matches": [],
                "error_message": "Blocked: URL userinfo (@) is prohibited",
            }

        default_port = 443 if split.scheme == "https" else 80
        netloc = split.netloc or host_header
        parsed_hp = parse_host_port(netloc, default_port=default_port)
        if parsed_hp is None:
            return {
                "status_code": 400,
                "status_text": "Bad Request",
                "action": "invalid",
                "suspicious": False,
                "reasons": ["INVALID_HOST"],
                "host": redact_text(netloc),
                "upstream_host": "",
                "upstream_port": 0,
                "path": "/",
                "url": redact_url(target),
                "run_id": extract_run_id(headers, split.query or ""),
                "dlp_matches": [],
                "error_message": f"Invalid host/port: {netloc!r}",
            }
        host, port = parsed_hp
        host_port = f"{host}:{port}"
        path = split.path or "/"
        query_text = split.query or ""
        if query_text:
            path = f"{path}?{query_text}"
        scheme = split.scheme or "http"
        full_url = f"{scheme}://{host_port}{path}"

    run_id = extract_run_id(headers, query_text)
    safe_url = redact_url(full_url)
    safe_path = redact_url(f"http://placeholder{path}").split("http://placeholder", 1)[-1]

    # 2. Always block management/control-plane endpoints even in detect mode
    if is_management_endpoint(host, port):
        return {
            "status_code": 403,
            "status_text": "Forbidden",
            "action": "blocked",
            "suspicious": True,
            "reasons": ["MANAGEMENT_ENDPOINT_BLOCKED"],
            "alert_rule": "Egress Management Endpoint Blocked",
            "alert_severity": "Critical",
            "host": host_port,
            "upstream_host": host,
            "upstream_port": port,
            "path": safe_path,
            "url": safe_url,
            "run_id": run_id,
            "dlp_matches": [],
            "error_message": "Blocked: management endpoint access is prohibited",
        }

    allowlisted = is_host_allowlisted(host, port)
    headers_blob = "\n".join(f"{k}: {v}" for k, v in headers)
    body_text = body.decode("utf-8", errors="replace")
    current_payload = f"{full_url}\n{headers_blob}\n{body_text}"
    dlp_matches = scan_dlp(current_payload)

    split_detected = False
    if not dlp_matches and method_upper != "CONNECT" and state.get("split_dlp_enabled", True):
        channels = extract_split_channels(query_text, headers, body_text)
        split_matches = _check_split_dlp(
            source_ip, channels, run_id=run_id, now_mono=now_mono
        )
        if split_matches:
            dlp_matches = split_matches
            split_detected = True

    reasons: list[str] = []
    if not allowlisted:
        reasons.append("UNALLOWLISTED_DOMAIN")
    elif method_upper == "CONNECT":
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

    return {
        "status_code": 403 if action == "blocked" else 200,
        "status_text": "Forbidden" if action == "blocked" else "OK",
        "action": action,
        "suspicious": suspicious,
        "reasons": reasons,
        "alert_rule": alert_rule if suspicious else None,
        "alert_severity": alert_severity if suspicious else None,
        "host": host_port,
        "upstream_host": host,
        "upstream_port": port,
        "raw_path": path,
        "path": safe_path,
        "url": safe_url,
        "run_id": run_id,
        "dlp_matches": dlp_matches,
        "error_message": "Blocked by CI Egress IPS" if action == "blocked" else "",
    }


async def emit_egress_alert(alert: dict[str, Any]) -> bool:
    return await alert_shipper.deliver_now(
        f"{IDS_CONSOLE_URL.rstrip('/')}/api/alerts/egress", redact_obj(alert)
    )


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
                while b"\r\n" not in buf and len(buf) < 4096:
                    more = await asyncio.wait_for(reader.read(4096), timeout=2.0)
                    if not more:
                        break
                    buf.extend(more)
                break
            if len(decoded_body) + chunk_size > max_body:
                raise ValueError("Chunked HTTP body too large")
            while len(buf) < chunk_size + 2:
                more = await asyncio.wait_for(
                    reader.read(max(8192, chunk_size + 2 - len(buf))), timeout=10.0
                )
                if not more:
                    break
                buf.extend(more)
            decoded_body.extend(buf[:chunk_size])
            del buf[: chunk_size + 2]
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
    body = json.dumps(redact_obj(payload), indent=2).encode("utf-8")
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

        decision = evaluate_proxy_request(method, target, headers, body, source_ip)

        if decision["action"] == "invalid":
            await send_proxy_error(
                client_writer,
                decision["status_code"],
                decision["status_text"],
                {"error": decision["error_message"]},
            )
            return

        mode = state["mode"]
        entry = redact_obj(
            {
                "timestamp": utc_now(),
                "source_ip": source_ip,
                "run_id": decision["run_id"],
                "method": method,
                "host": decision["host"],
                "path": decision["path"],
                "url": decision["url"],
                "allowed": not decision["suspicious"],
                "mode": mode,
                "action": decision["action"],
                "reasons": decision["reasons"],
                "dlp_matches": decision["dlp_matches"],
            }
        )
        audit_logs.appendleft(entry)

        if decision["suspicious"]:
            alert_payload = redact_obj(
                {
                    "timestamp": entry["timestamp"],
                    "source": "egress-proxy",
                    "rule": decision["alert_rule"],
                    "severity": decision["alert_severity"],
                    "action": decision["action"],
                    "mode": mode,
                    "source_ip": source_ip,
                    "run_id": decision["run_id"],
                    "method": method,
                    "host": entry["host"],
                    "url": entry["url"],
                    "reasons": decision["reasons"],
                    "dlp_matches": decision["dlp_matches"],
                    "output": redact_text(
                        f"Egress {decision['action'].upper()} ({mode}): {method} {entry['url']} "
                        f"from {source_ip} reasons={','.join(decision['reasons'])}"
                    ),
                }
            )
            alert_shipper.enqueue(
                f"{IDS_CONSOLE_URL.rstrip('/')}/api/alerts/egress", alert_payload
            )

        if decision["action"] == "blocked":
            await send_proxy_error(
                client_writer,
                403,
                "Forbidden",
                {
                    "error": decision["error_message"],
                    "reasons": decision["reasons"],
                    "host": entry["host"],
                    "dlp_matches": decision["dlp_matches"],
                },
            )
            return

        # Forward upstream
        host = decision["upstream_host"]
        port = decision["upstream_port"]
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
            # Strip hop-by-hop and spoofable forwarding headers, then inject trusted identity
            filtered_headers = [
                (k, v)
                for k, v in headers
                if k.lower()
                not in (
                    "proxy-connection",
                    "connection",
                    "x-forwarded-for",
                    "x-proxy-forward-token",
                )
            ]
            filtered_headers.append(("X-Forwarded-For", source_ip))
            if PROXY_FORWARD_TOKEN:
                filtered_headers.append(("X-Proxy-Forward-Token", PROXY_FORWARD_TOKEN))
            filtered_headers.append(("Connection", "close"))
            raw_path = decision.get("raw_path", decision["path"])
            req_lines = [f"{method} {raw_path} HTTP/1.1"]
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


def require_control_token(request: Request) -> None:
    token = request.headers.get("x-control-token", "")
    if not PROXY_CONTROL_TOKEN or not secrets.compare_digest(token, PROXY_CONTROL_TOKEN):
        raise HTTPException(
            status_code=401, detail="Unauthorized: valid X-Control-Token required"
        )


@asynccontextmanager
async def lifespan(_: FastAPI):
    proxy_server = await asyncio.start_server(
        handle_proxy_client, "0.0.0.0", PROXY_PORT
    )
    alert_shipper.start()
    try:
        yield
    finally:
        await alert_shipper.stop()
        proxy_server.close()
        await proxy_server.wait_closed()


app = FastAPI(title="CI Egress IDS/IPS Proxy", lifespan=lifespan)


class ProxyConfigUpdate(BaseModel):
    mode: str | None = None
    allowlist: list[str] | None = None
    split_dlp_enabled: bool | None = None


@app.get("/health")
async def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "proxy_port": PROXY_PORT,
        "mode": state["mode"],
        "split_dlp_enabled": state["split_dlp_enabled"],
        "timestamp": utc_now(),
    }


@app.get("/api/health/delivery")
async def delivery_health() -> dict[str, Any]:
    return alert_shipper.snapshot()


@app.get("/api/config")
async def get_config() -> dict[str, Any]:
    return {
        "mode": state["mode"],
        "allowlist": state["allowlist"],
        "split_dlp_enabled": state["split_dlp_enabled"],
    }


@app.post("/api/config")
async def update_config(cfg: ProxyConfigUpdate, request: Request) -> dict[str, Any]:
    require_control_token(request)
    if cfg.mode is not None:
        normalized = cfg.mode.strip().lower()
        if normalized not in ("detect", "block"):
            raise HTTPException(status_code=400, detail="mode must be 'detect' or 'block'")
        state["mode"] = normalized
    if cfg.allowlist is not None:
        state["allowlist"] = [item.strip() for item in cfg.allowlist if item.strip()]
    if cfg.split_dlp_enabled is not None:
        state["split_dlp_enabled"] = bool(cfg.split_dlp_enabled)
        if not state["split_dlp_enabled"]:
            split_dlp_tracker.clear()
    return {
        "mode": state["mode"],
        "allowlist": state["allowlist"],
        "split_dlp_enabled": state["split_dlp_enabled"],
    }


@app.get("/api/logs")
async def get_logs(limit: int = 100) -> dict[str, Any]:
    items = list(audit_logs)[:limit]
    return {"count": len(items), "items": items}


@app.post("/api/logs/clear")
async def clear_logs(request: Request) -> dict[str, Any]:
    require_control_token(request)
    audit_logs.clear()
    split_dlp_tracker.clear()
    return {"status": "cleared"}
