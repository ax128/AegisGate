"""Safe serializers for console configuration values."""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

URL_FIELDS = frozenset(
    {
        "upstream_base_url",
        "redis_url",
        "semantic_service_url",
        "postgres_dsn",
    }
)


def url_needs_mask(value: object) -> bool:
    raw = str(value or "").strip()
    if not raw:
        return False
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return True
    if parsed.username or parsed.password:
        return True
    return bool(parsed.query)


def safe_ui_url(value: object) -> str:
    raw = str(value or "")
    if not raw:
        return ""
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return "[redacted-url]"
    if not parsed.scheme or not parsed.hostname:
        return raw if not url_needs_mask(raw) else "[redacted-url]"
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


def safe_config_display(field_name: str, value: object, *, sensitive: bool = False) -> object:
    if sensitive:
        return "***" if value not in (None, "") else ""
    if field_name in URL_FIELDS:
        return safe_ui_url(value)
    return value
