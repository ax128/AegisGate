"""Redaction helpers for URLs, payloads, and upstream error details."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


_SENSITIVE_KEY_RE = re.compile(
    r"(?:^|[_-])(api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|"
    r"auth[_-]?token|token|password|passwd|secret|signature|credential|authorization|"
    r"gateway[_-]?key|session(?:id)?|cookie|csrf|xsrf)(?:$|[_-])",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[^\s]+", re.IGNORECASE)
_TOKEN_ROUTE_RE = re.compile(
    r"(/(?:v1|v2)/__gw__/t/)([^/?#]+)((?:__[a-z]+)?)",
    re.IGNORECASE,
)
_UI_TOKEN_COMPAT_RE = re.compile(
    r"(/__ui__/api/tokens/)(?!probe(?:/|$))([^/?#]+)",
    re.IGNORECASE,
)
_CREDENTIAL_ASSIGNMENT_RE = re.compile(
    r"(?i)(\b(?:authorization|api[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"id[_-]?token|auth[_-]?token|token|password|passwd|secret|signature|credential|"
    r"gateway[_-]?key|session(?:id)?|cookie|csrf|xsrf)\b\s*[:=]\s*)"
    r"([\"']?)([^\s,&}\"']+)(\2)"
)


def _sensitive_key(key: object) -> bool:
    normalized = re.sub(r"[^a-z0-9_-]+", "_", str(key or "").strip().lower())
    return bool(_SENSITIVE_KEY_RE.search(normalized))


def safe_path_for_log(value: object) -> str:
    """Strip raw gateway tokens from request paths before they reach logs."""

    text = str(value or "")

    def _token_route(match: re.Match[str]) -> str:
        version = "token_v1" if "/v1/" in match.group(1) else "token_v2"
        return f"{match.group(1)}{version}{match.group(3)}"

    text = _TOKEN_ROUTE_RE.sub(_token_route, text)
    return _UI_TOKEN_COMPAT_RE.sub(r"\1{token_compat}", text)


def safe_url_for_log(value: object) -> str:
    """Keep scheme/host/path and query names, never query values or userinfo."""

    raw = str(value or "")
    try:
        parsed = urlsplit(raw)
        if not parsed.scheme or not parsed.hostname:
            return "[redacted-url]"
        try:
            port = parsed.port
        except ValueError:
            port = None
        netloc = parsed.hostname
        if port is not None:
            netloc = f"{netloc}:{port}"
        query = urlencode(
            [(key, "***") for key, _value in parse_qsl(parsed.query, keep_blank_values=True)],
            doseq=True,
        )
        return urlunsplit((parsed.scheme, netloc, parsed.path, query, ""))
    except (TypeError, ValueError):
        return "[redacted-url]"


def safe_payload_for_log(value: object) -> object:
    """Recursively mask credential-shaped mapping values and text assignments."""

    if isinstance(value, Mapping):
        return {
            str(key): "***" if _sensitive_key(key) else safe_payload_for_log(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [safe_payload_for_log(item) for item in value]
    if isinstance(value, tuple):
        return tuple(safe_payload_for_log(item) for item in value)
    if isinstance(value, str):
        return _CREDENTIAL_ASSIGNMENT_RE.sub(r"\1***", value)
    return value


def safe_text_for_log(value: object, *, max_chars: int = 600) -> str:
    """Return bounded text with common credential assignments masked."""

    text = safe_path_for_log(value)
    text = _URL_RE.sub(lambda match: safe_url_for_log(match.group(0)), text)
    text = _CREDENTIAL_ASSIGNMENT_RE.sub(r"\1***", text)
    return text[:max_chars]


def safe_body_for_log(body: bytes, content_type: str = "") -> str:
    """Serialize a debug body only after structured and textual masking."""

    text = body.decode("utf-8", errors="replace")
    if "json" in (content_type or "").lower():
        try:
            parsed = json.loads(text)
        except (json.JSONDecodeError, TypeError, ValueError):
            pass
        else:
            return json.dumps(
                safe_payload_for_log(parsed), ensure_ascii=False, indent=2
            )
    return safe_text_for_log(text, max_chars=max(len(text), 1))


def safe_error_detail(value: object, *, max_chars: int = 600) -> str:
    """Bound upstream errors without echoing raw credential-bearing payloads."""

    if isinstance(value, Mapping):
        value = json.dumps(safe_payload_for_log(value), ensure_ascii=False)
    return safe_text_for_log(value, max_chars=max_chars)
