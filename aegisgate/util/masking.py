"""Shared value-masking utilities for audit/security logs."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

# What a rule that only matched the *normalized* copy of a leaf reports instead
# of a masked fragment. There is no fragment to mask: the match exists only in a
# form the original text does not contain, so there is no span to point at.
#
# Handing the whole leaf to :func:`mask_for_log` is the alternative, and it is
# the wrong one — the leaf is unbounded in length and its first three characters
# would go into the log line in cleartext. Both forward paths use this.
NORMALIZED_MATCH_MASK = "[normalized-form match]"

_SENSITIVE_TEXT_RE = re.compile(
    r"(?i)((?:bearer|basic)\s+|(?:api[_-]?key|access[_-]?token|refresh[_-]?token|password|passwd|secret|signature|credential)\s*[:=]\s*)([^\s,;\"'}]+)"
)
_COMMON_TOKEN_RE = re.compile(
    r"(?i)\b(?:sk|rk|pk)-[A-Za-z0-9_-]{10,}\b|\b(?:ghp|xox[baprs])_[A-Za-z0-9-]{10,}\b|\bAKIA[0-9A-Z]{16}\b"
)

_SENSITIVE_LOG_KEY_PARTS = (
    "authorization",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "auth",
    "token",
    "password",
    "passwd",
    "secret",
    "credential",
    "signature",
    "private_key",
    "client_secret",
    "cookie",
)


def is_sensitive_log_key(name: object) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "_", str(name or "").strip().lower())
    return any(part in normalized for part in _SENSITIVE_LOG_KEY_PARTS)


def redact_text_for_log(value: str) -> str:
    """Mask credential-shaped fragments embedded in free-form debug text."""
    text = str(value)
    text = _SENSITIVE_TEXT_RE.sub(lambda match: f"{match.group(1)}***", text)
    return _COMMON_TOKEN_RE.sub("***", text)


def redact_payload_for_log(value: Any) -> Any:
    """Return a recursively redacted JSON-like value for diagnostic logging."""
    if isinstance(value, Mapping):
        return {
            str(key): "***"
            if is_sensitive_log_key(key)
            else redact_payload_for_log(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_payload_for_log(item) for item in value]
    if isinstance(value, tuple):
        return [redact_payload_for_log(item) for item in value]
    if isinstance(value, str):
        return redact_text_for_log(value)
    return value


def safe_url_for_log(value: object) -> str:
    """Remove URL userinfo and mask every query value before logging a URL."""
    raw = str(value or "")
    try:
        parsed = urlparse(raw)
        hostname = parsed.hostname or ""
        if not hostname:
            return mask_for_log(raw)
        netloc = hostname
        try:
            if parsed.port is not None:
                netloc = f"{netloc}:{parsed.port}"
        except ValueError:
            return mask_for_log(raw)
        query = urlencode(
            [(key, "***") for key, _query_value in parse_qsl(
                parsed.query, keep_blank_values=True
            )],
            doseq=True,
        )
        fragment = "***" if parsed.fragment else ""
        return urlunparse(
            (parsed.scheme, netloc, parsed.path, parsed.params, query, fragment)
        )
    except (TypeError, ValueError):
        return mask_for_log(raw)


def mask_for_log(value: str) -> str:
    """Return a partially-masked version of *value* safe for log output.

    Rules:
    - Preserve first 3 chars + last 2 chars for values >= 10 chars.
    - Shorter values get progressively fewer visible chars.
    - Trailing/leading whitespace is collapsed before masking.
    """
    normalized = re.sub(r"\s+", " ", value).strip()
    length = len(normalized)
    if length <= 0:
        return ""
    if length == 1:
        return "*"
    if length <= 4:
        return f"{normalized[:1]}{'*' * (length - 2)}{normalized[-1:]}"

    head = 3 if length >= 10 else 2
    tail = 2
    if head + tail >= length:
        head, tail = 1, 1
    return f"{normalized[:head]}{'*' * (length - head - tail)}{normalized[-tail:]}"
