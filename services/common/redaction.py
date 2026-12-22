"""Operational telemetry redaction helpers.

All operational telemetry stored by ids-console, egress-proxy, and ci-services
should pass through these helpers so synthetic secrets, lab auth tokens,
Bearer credentials, and redaction sentinels never leak into alerts, logs,
or forensic snapshots.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

REDACTED = "[REDACTED]"

SENSITIVE_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-operator-token",
        "x-sensor-token",
        "x-control-token",
        "x-proxy-forward-token",
        "cookie",
        "set-cookie",
    }
)

SENSITIVE_QUERY_PARAMS: frozenset[str] = frozenset(
    {
        "token",
        "secret",
        "key",
        "password",
        "auth",
        "sig",
        "sentinel",
    }
)

SENSITIVE_DICT_KEYS: frozenset[str] = frozenset(
    {
        *SENSITIVE_HEADERS,
        "password",
        "secret",
        "operator_token",
        "sensor_token",
        "control_token",
        "proxy_forward_token",
        "private_key",
        "private_key_b64",
    }
)

# Value-level secret patterns replaced with [REDACTED] anywhere in text.
SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ci_prod_secret_[A-Za-z0-9]+"),
    re.compile(r"ci_release_hmac_key_[A-Za-z0-9]+"),
    re.compile(r"ghp_[A-Za-z0-9]{10,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"REDACT_SENTINEL_[A-Za-z0-9_-]+"),
    re.compile(r"ci-ids-[a-z0-9-]+-token", re.IGNORECASE),
)

BEARER_RE = re.compile(r"(?i)(\bBearer\s+)([A-Za-z0-9._~+/=-]{6,})")

INLINE_HEADER_RE = re.compile(
    r"(?im)^("
    + "|".join(re.escape(h) for h in sorted(SENSITIVE_HEADERS))
    + r")(\s*:\s*)(.+)$"
)

INLINE_QUERY_PARAM_RE = re.compile(
    r"(?i)([?&](?:"
    + "|".join(re.escape(p) for p in sorted(SENSITIVE_QUERY_PARAMS))
    + r")=)([^&\s'\"#]+)"
)

INLINE_URL_USERINFO_RE = re.compile(r"(https?://)([^/\s@]+)@")


def redact_match(val: str) -> str:
    """Return a safe masked sample for DLP matches without leaking raw sentinels."""
    if not val:
        return REDACTED
    if "REDACT_SENTINEL" in val or val.lower().startswith("ci-ids-"):
        return REDACTED
    if len(val) <= 12:
        return REDACTED
    return f"{val[:6]}...{REDACTED}...{val[-2:]}"


def redact_text(text: str) -> str:
    """Redact known secrets, Bearer tokens, sensitive headers, and sensitive query params."""
    if not isinstance(text, str) or not text:
        return text

    result = text
    result = INLINE_URL_USERINFO_RE.sub(rf"\1{REDACTED}@", result)
    result = BEARER_RE.sub(rf"\1{REDACTED}", result)
    result = INLINE_HEADER_RE.sub(rf"\1\2{REDACTED}", result)
    result = INLINE_QUERY_PARAM_RE.sub(rf"\1{REDACTED}", result)
    for pattern in SECRET_VALUE_PATTERNS:
        result = pattern.sub(REDACTED, result)
    return result


def redact_headers(
    headers: dict[str, str] | list[tuple[str, str]],
) -> dict[str, str] | list[tuple[str, str]]:
    """Redact sensitive HTTP headers and any embedded secret values in other headers."""
    if isinstance(headers, dict):
        redacted_dict: dict[str, str] = {}
        for k, v in headers.items():
            key_str = str(k)
            if key_str.lower() in SENSITIVE_HEADERS:
                redacted_dict[key_str] = REDACTED
            else:
                redacted_dict[key_str] = redact_text(str(v))
        return redacted_dict

    redacted_list: list[tuple[str, str]] = []
    for k, v in headers:
        key_str = str(k)
        if key_str.lower() in SENSITIVE_HEADERS:
            redacted_list.append((key_str, REDACTED))
        else:
            redacted_list.append((key_str, redact_text(str(v))))
    return redacted_list


def redact_url(url: str) -> str:
    """Redact userinfo, sensitive query parameters, and secret patterns in a URL."""
    if not isinstance(url, str) or not url:
        return url

    try:
        split = urlsplit(url)
    except ValueError:
        return redact_text(url)

    netloc = split.netloc
    if "@" in netloc:
        _, host_part = netloc.rsplit("@", 1)
        netloc = f"{REDACTED}@{host_part}"

    path = redact_text(split.path)

    query = split.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        clean_pairs: list[tuple[str, str]] = []
        for k, v in pairs:
            if k.lower() in SENSITIVE_QUERY_PARAMS:
                clean_pairs.append((k, REDACTED))
            else:
                clean_pairs.append((k, redact_text(v)))
        query = urlencode(clean_pairs, safe="[]")

    fragment = redact_text(split.fragment) if split.fragment else ""
    rebuilt = urlunsplit((split.scheme, netloc, path, query, fragment))
    return redact_text(rebuilt)


def redact_obj(obj: Any) -> Any:
    """Recursively redact sensitive data in dicts, lists, tuples, and strings."""
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj

    if isinstance(obj, str):
        stripped = obj.lstrip()
        if stripped.startswith(("http://", "https://")) and "\n" not in obj and " " not in stripped:
            return redact_url(obj)
        return redact_text(obj)

    if isinstance(obj, dict):
        result: dict[Any, Any] = {}
        for k, v in obj.items():
            key_lower = str(k).lower()
            if key_lower in SENSITIVE_DICT_KEYS:
                result[k] = REDACTED
            elif key_lower == "headers" and isinstance(v, dict):
                result[k] = redact_headers(v)
            elif key_lower == "headers" and isinstance(v, list) and all(
                isinstance(item, (tuple, list)) and len(item) == 2 for item in v
            ):
                result[k] = redact_headers([(str(a), str(b)) for a, b in v])
            elif key_lower in ("url", "full_url") and isinstance(v, str):
                result[k] = redact_url(v)
            elif key_lower == "query" and isinstance(v, dict):
                result[k] = {
                    qk: (REDACTED if str(qk).lower() in SENSITIVE_QUERY_PARAMS else redact_obj(qv))
                    for qk, qv in v.items()
                }
            else:
                result[k] = redact_obj(v)
        return result

    if isinstance(obj, list):
        return [redact_obj(item) for item in obj]

    if isinstance(obj, tuple):
        return tuple(redact_obj(item) for item in obj)

    return obj
