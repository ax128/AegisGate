"""
Upstream resolution, gateway validation, and HTTP forwarding. Split out of router for
maintainability and unit testing.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
from typing import Any, AsyncGenerator, Mapping, cast
from urllib.parse import unquote, urlparse, urlunparse

import hashlib
import httpx
from fastapi import Request

from aegisgate.config.settings import settings
from aegisgate.util.ip_safety import (
    bound_connect_url,
    resolve_all_ips,
    resolve_public_ips,
    request_host_header as _ip_request_host_header,
)
from aegisgate.util.logger import logger
from aegisgate.util.redaction_whitelist import normalize_whitelist_keys
from aegisgate.util.safe_logging import safe_error_detail, safe_url_for_log

# Matches the route prefix used inside router; strips the gateway prefix from request_path to get
# the upstream path
GATEWAY_PREFIX = "/v1"

_HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}
_REDACTION_WHITELIST_HEADER = "x-aegis-redaction-whitelist"
_TRACE_REQUEST_ID_HEADER = "x-aegis-request-id"
_UPSTREAM_SOURCE_HEADER = "x-aegis-upstream-source"
_PROVIDER_ALLOW_PRIVATE_HEADER = "x-aegis-provider-allow-private"
# Host-forwarding switches, injected from the middleware scope only (the client's
# own copies are stripped below): the rule's host, and a snapshot of the per-filter
# overrides of the rule the request was admitted under.
_FORWARD_HOST_HEADER = "x-aegis-forward-host"
_FORWARD_OVERRIDES_HEADER = "x-aegis-forward-overrides"
_NO_FORWARD_OVERRIDES = "-"
_SCOPE_UPSTREAM_SOURCE = "scope"
_PROVIDER_UPSTREAM_SOURCE = "provider"
_CLIENT_UPSTREAM_SOURCE = "client"
_upstream_async_client: httpx.AsyncClient | None = None
_upstream_client_lock = asyncio.Lock()


def _upstream_http_limits() -> httpx.Limits:
    return httpx.Limits(
        max_connections=max(10, int(settings.upstream_max_connections)),
        max_keepalive_connections=max(
            5, int(settings.upstream_max_keepalive_connections)
        ),
    )


# Acquiring a connection is not an LLM read. A saturated pool must fail this
# quickly instead of holding the caller for the whole read budget (default 600s).
_UPSTREAM_POOL_TIMEOUT_SECONDS = 10.0


def _upstream_http_timeout() -> httpx.Timeout:
    timeout = float(settings.upstream_timeout_seconds)
    # connect is capped at 30s; read/write use the full timeout for long-running LLM requests.
    # Pool wait is a separate, shorter budget, and never longer than the configured timeout.
    connect = min(timeout, 30.0)
    pool = min(timeout, _UPSTREAM_POOL_TIMEOUT_SECONDS)
    return httpx.Timeout(connect=connect, read=timeout, write=timeout, pool=pool)


async def _get_upstream_async_client() -> httpx.AsyncClient:
    global _upstream_async_client
    if _upstream_async_client is not None:
        return _upstream_async_client
    async with _upstream_client_lock:
        if _upstream_async_client is None:
            _upstream_async_client = httpx.AsyncClient(
                http2=False,
                timeout=_upstream_http_timeout(),
                limits=_upstream_http_limits(),
            )
    return _upstream_async_client


async def close_upstream_async_client() -> None:
    global _upstream_async_client
    async with _upstream_client_lock:
        client = _upstream_async_client
        _upstream_async_client = None
    if client is not None:
        await client.aclose()


def schedule_close_upstream_async_client(grace_seconds: float | None = None) -> None:
    """Detach the shared upstream client so the next request rebuilds it.

    Hot reload is synchronous. On a running event loop the previous client stays
    open through ``grace_seconds`` (default: the upstream read timeout plus five
    seconds) so an in-flight stream can finish, then it is closed. Without a
    running loop, drop the handle (tests / startup). Process shutdown still
    closes the current client via :func:`close_upstream_async_client`; a client
    already handed to ``call_later`` is released with the loop.
    """
    global _upstream_async_client
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None
    old = _upstream_async_client
    _upstream_async_client = None
    if old is not None and loop is not None and loop.is_running():
        if grace_seconds is None:
            # Hot reload has already applied the new settings. Grace follows the
            # read timeout now in effect, plus five seconds.
            grace = float(settings.upstream_timeout_seconds) + 5.0
        else:
            grace = float(grace_seconds)
        loop.call_later(grace, lambda: loop.create_task(old.aclose()))


def _normalize_upstream_base(raw_base: str) -> str:
    candidate = raw_base.strip()
    parsed = urlparse(candidate)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("invalid_upstream_scheme")
    if not parsed.netloc:
        raise ValueError("invalid_upstream_host")
    if parsed.query or parsed.fragment:
        raise ValueError("invalid_upstream_query_fragment")
    cleaned_path = parsed.path.rstrip("/")
    return urlunparse((parsed.scheme, parsed.netloc, cleaned_path, "", "", ""))


async def _resolve_public_upstream_ips(
    hostname: str,
) -> tuple[tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...], str | None]:
    """Resolve hostname via shared async DNS with SSRF protection."""
    return await resolve_public_ips(hostname)


async def _validate_client_upstream_base(
    upstream_base: str,
    *,
    allow_private: bool = False,
) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]:
    """Validate an upstream and return resolved IPs for DNS pinning."""
    parsed = urlparse(upstream_base)
    hostname = (parsed.hostname or "").strip().lower()
    resolver = resolve_all_ips if allow_private else resolve_public_ips
    resolved, error = await resolver(hostname)
    if error is not None:
        raise ValueError(error)
    return resolved


def _header_value(headers: Mapping[str, str], target: str) -> str:
    for key, value in headers.items():
        if key.lower() == target.lower():
            return value
    return ""


def _connection_scoped_headers(headers: Mapping[str, str]) -> set[str]:
    scoped: set[str] = set()
    for key, value in headers.items():
        if key.lower() != "connection":
            continue
        for token in value.split(","):
            name = token.strip().lower()
            if name:
                scoped.add(name)
    return scoped


def _trace_request_id(headers: Mapping[str, str]) -> str:
    request_id = _header_value(headers, _TRACE_REQUEST_ID_HEADER).strip()
    return request_id or "-"


def encode_forward_overrides(overrides: Mapping[str, bool]) -> str:
    """``name=1;name=0`` (sorted), or ``-`` for "the rule overrides nothing"."""
    if not overrides:
        return _NO_FORWARD_OVERRIDES
    return ";".join(f"{name}={int(bool(value))}" for name, value in sorted(overrides.items()))


def decode_forward_overrides(raw: str) -> dict[str, bool] | None:
    """Inverse of :func:`encode_forward_overrides`; ``None`` when no snapshot was sent."""
    value = (raw or "").strip()
    if not value:
        return None
    if value == _NO_FORWARD_OVERRIDES:
        return {}
    overrides: dict[str, bool] = {}
    for item in value.split(";"):
        name, sep, flag = item.partition("=")
        name = name.strip()
        if sep and name and flag.strip() in {"0", "1"}:
            overrides[name] = flag.strip() == "1"
    return overrides


def _effective_gateway_headers(request: Request) -> dict[str, str]:
    """Take the headers from the request for gateway validation and forwarding (headers only, no query)."""
    headers = dict(request.headers)
    # Strip any client-supplied internal trust headers. These are only allowed
    # to be injected from the gateway middleware scope.
    _strip = {
        _UPSTREAM_SOURCE_HEADER,
        _UPSTREAM_SOURCE_HEADER.replace("-", "_"),
        _PROVIDER_ALLOW_PRIVATE_HEADER,
        _PROVIDER_ALLOW_PRIVATE_HEADER.replace("-", "_"),
        _REDACTION_WHITELIST_HEADER,
        _REDACTION_WHITELIST_HEADER.replace("-", "_"),
        "x-aegis-filter-mode",
        "x_aegis_filter_mode",
        "x-aegis-token-hint",
        "x_aegis_token_hint",
        _FORWARD_HOST_HEADER,
        _FORWARD_HOST_HEADER.replace("-", "_"),
        _FORWARD_OVERRIDES_HEADER,
        _FORWARD_OVERRIDES_HEADER.replace("-", "_"),
    }
    _strip_lower = {name.lower() for name in _strip}
    headers = {k: v for k, v in headers.items() if k.lower() not in _strip_lower}
    # A host-forwarding rule's filter switches travel the same way the filter mode
    # does: only the scope may inject them.
    injected_forward_rule = request.scope.get("aegis_forward_rule")
    if injected_forward_rule is not None:
        forward_host = str(getattr(injected_forward_rule, "host", "") or "").strip()
        if forward_host:
            headers[_FORWARD_HOST_HEADER] = forward_host
            resolve = getattr(injected_forward_rule, "resolved_filter_overrides", None)
            resolved_overrides = resolve() if callable(resolve) else {}
            headers[_FORWARD_OVERRIDES_HEADER] = encode_forward_overrides(
                resolved_overrides if isinstance(resolved_overrides, dict) else {}
            )
        # The same outbound hygiene as the passthrough face: the LLM routes share
        # the forward host with it, so neither a client-typed X-Forwarded-For /
        # X-Real-IP / Forwarded nor the console's session cookie may reach the
        # upstream through them. Nothing in the V1 handlers reads these headers.
        from aegisgate.core.forward_routes import strip_gateway_cookies
        from aegisgate.core.gateway_network import rewrite_forwarding_headers_for_upstream

        rewrite_forwarding_headers_for_upstream(request, headers)
        strip_gateway_cookies(headers)
    injected_upstream_base = request.scope.get("aegis_upstream_base")
    if isinstance(injected_upstream_base, str) and injected_upstream_base.strip():
        headers[settings.upstream_base_header] = injected_upstream_base.strip()
        headers[_UPSTREAM_SOURCE_HEADER] = _SCOPE_UPSTREAM_SOURCE
    injected_whitelist_keys = normalize_whitelist_keys(
        request.scope.get("aegis_redaction_whitelist_keys")
    )
    if injected_whitelist_keys:
        headers[_REDACTION_WHITELIST_HEADER] = ",".join(injected_whitelist_keys)
    injected_filter_mode = request.scope.get("aegis_filter_mode")
    if injected_filter_mode:
        headers["x-aegis-filter-mode"] = injected_filter_mode
    provider_route_id = request.scope.get("aegis_provider_route_id")
    if isinstance(provider_route_id, str) and provider_route_id:
        from aegisgate.providers.resolver import get_provider_resolver

        # Provider targets are validated and DNS-pinned in the same path as
        # client-supplied targets. The allow-private decision comes only from
        # the resolved SecurityProfile, never from a client header.
        headers[_UPSTREAM_SOURCE_HEADER] = _PROVIDER_UPSTREAM_SOURCE
        profile = request.scope.get("aegis_provider_security_profile")
        if bool(getattr(profile, "allow_private_target", False)):
            headers[_PROVIDER_ALLOW_PRIVATE_HEADER] = "true"

        # The resolver removes client credentials before injecting the selected
        # Provider Secret. Plaintext is never logged or serialized by this path.
        headers = get_provider_resolver().outbound_headers(provider_route_id, headers)
    # H-21: Inject a short token hash so inner handlers can namespace session_ids
    # per authenticated token, preventing cross-session forgery.
    injected_token = str(request.scope.get("aegis_gateway_token") or "").strip()
    if injected_token:
        token_hint = hashlib.sha256(injected_token.encode("utf-8")).hexdigest()[:12]
        headers["x-aegis-token-hint"] = token_hint
    return headers


async def _resolve_upstream_base(
    headers: Mapping[str, str],
) -> tuple[str, tuple[str, ...], str]:
    """Resolve upstream base URL with DNS pinning for SSRF protection.

    Returns (base_url, connect_urls, host_header).
    connect_urls: tuple of URLs with hostnames replaced by resolved IPs.
                  Empty tuple means no pinning needed (trusted/scope source or default).
    host_header:  original Host header to set when using pinned connect_urls.
    """
    raw = _header_value(headers, settings.upstream_base_header)
    if raw.strip():
        normalized = _normalize_upstream_base(raw)
        source = _header_value(headers, _UPSTREAM_SOURCE_HEADER).strip().lower()
        if source == _SCOPE_UPSTREAM_SOURCE:
            return normalized, (), ""
        allow_private = source == _PROVIDER_UPSTREAM_SOURCE and (
            _header_value(headers, _PROVIDER_ALLOW_PRIVATE_HEADER).strip().lower()
            == "true"
        )
        resolved_ips = await _validate_client_upstream_base(
            normalized,
            allow_private=allow_private,
        )
        if resolved_ips:
            parsed = urlparse(normalized)
            connect_urls = tuple(
                bound_connect_url(parsed, addr) for addr in resolved_ips
            )
            host_hdr = _ip_request_host_header(parsed)
            return normalized, connect_urls, host_hdr
        return normalized, (), ""
    # Without an x-upstream-base, fall back to the default upstream
    # (e.g. AEGIS_UPSTREAM_BASE_URL=http://localhost:8317/v1)
    default = (settings.upstream_base_url or "").strip()
    if not default:
        raise ValueError("missing_upstream_base")
    return _normalize_upstream_base(default), (), ""


def _resolve_gateway_key(headers: Mapping[str, str]) -> str:
    primary = _header_value(headers, settings.gateway_key_header)
    if primary.strip():
        return primary.strip()
    fallback = _header_value(headers, settings.gateway_key_header.replace("-", "_"))
    return fallback.strip()


def _build_upstream_url(request_path: str, upstream_base: str) -> str:
    route_path = request_path or "/"
    query = ""
    if "?" in route_path:
        route_path, query = route_path.split("?", 1)
    if route_path == GATEWAY_PREFIX:
        route_path = "/"
    elif route_path.startswith(f"{GATEWAY_PREFIX}/"):
        route_path = route_path[len(GATEWAY_PREFIX) :]
    if not route_path.startswith("/"):
        route_path = f"/{route_path}"
    # Same rule as the token middleware: httpx would normalize these and leave
    # the upstream base. Callers already turn ValueError into HTTP 400.
    if any(segment in {".", ".."} for segment in unquote(route_path).split("/")):
        raise ValueError("invalid_path")
    # A configured API base such as ``https://provider.example/v1`` and the
    # handler path ``/v1/chat/completions`` describe the same prefix.  Avoid
    # producing the historical ``/v1/v1`` duplicate while preserving arbitrary
    # non-v1 prefixes and root legacy bases.
    normalized_base = upstream_base.rstrip("/")
    parsed_base = urlparse(normalized_base)
    base_path = (parsed_base.path or "").rstrip("/")
    if base_path and route_path == base_path:
        route_path = "/"
    elif base_path and route_path.startswith(base_path + "/"):
        route_path = route_path[len(base_path):]
    url = f"{normalized_base}{route_path}"
    if query:
        return f"{url}?{query}"
    return url


def _parse_whitelist_bases() -> set[str]:
    raw = settings.upstream_whitelist_url_list.strip()
    if not raw:
        return set()
    values: set[str] = set()
    for item in raw.split(","):
        candidate = item.strip()
        if not candidate:
            continue
        try:
            values.add(_normalize_upstream_base(candidate))
        except ValueError:
            logger.warning("ignore invalid whitelist upstream base: %s", candidate)
    return values


def _is_upstream_whitelisted(upstream_base: str) -> bool:
    whitelist = _parse_whitelist_bases()
    if not whitelist:
        return False
    return _normalize_upstream_base(upstream_base) in whitelist


def _should_bypass_filters_for_whitelist(
    upstream_base: str,
    boundary: dict | None = None,
) -> bool:
    """True when this upstream is fully trusted *and* the client may use that trust.

    Membership on ``AEGIS_UPSTREAM_WHITELIST_URL_LIST`` skips both request and
    response pipelines, including PII redaction. Public clients are denied that
    bypass unless ``allow_public_upstream_whitelist`` is on. A missing
    ``client_is_internal`` key is treated as internal so unit tests that pass
    ``boundary={}`` keep the historical bypass.
    """
    if not _is_upstream_whitelisted(upstream_base):
        return False
    if settings.allow_public_upstream_whitelist:
        return True
    if isinstance(boundary, dict) and boundary.get("client_is_internal") is False:
        return False
    return True


def _build_forward_headers(headers: Mapping[str, str]) -> dict[str, str]:
    forwarded: dict[str, str] = {}
    connection_scoped = _connection_scoped_headers(headers)
    excluded = {
        "host",
        "content-length",
        settings.upstream_base_header.lower(),
        settings.upstream_base_header.replace("-", "_").lower(),
        settings.gateway_key_header.lower(),
        settings.gateway_key_header.replace("-", "_").lower(),
        *_HOP_BY_HOP_HEADERS,
    }
    for key, value in headers.items():
        lowered = key.lower()
        if lowered in excluded:
            continue
        if lowered in connection_scoped:
            continue
        if lowered.startswith("x-aegis-") or lowered.startswith("x_aegis_"):
            continue
        forwarded[key] = value

    if not any(name.lower() == "content-type" for name in forwarded):
        forwarded["Content-Type"] = "application/json"
    # Every V1 upstream send comes through here, including ordinary /v1 calls
    # that never matched a host-forward rule. The forward-rule branch strips
    # earlier; this call covers the rest. Other cookies stay.
    from aegisgate.core.forward_routes import strip_gateway_cookies

    strip_gateway_cookies(forwarded)
    return forwarded


def _decode_json_or_text(body: bytes) -> dict[str, Any] | str:
    text = body.decode("utf-8", errors="replace")
    if not text:
        return ""
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
        return text
    except json.JSONDecodeError:
        return text


def _safe_error_detail(payload: dict[str, Any] | str) -> str:
    """Return a bounded error label without echoing credential-bearing content."""
    return safe_error_detail(payload) or "upstream_error"


async def _forward_json(
    url: str, payload: dict[str, Any], headers: Mapping[str, str]
) -> tuple[int, dict[str, Any] | str]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    trace_request_id = _trace_request_id(headers)
    log_url = safe_url_for_log(url)
    logger.debug(
        "forward_json start request_id=%s url=%s payload_bytes=%d",
        trace_request_id,
        log_url,
        len(body),
    )
    client = await _get_upstream_async_client()
    try:
        response = await client.post(url=url, content=body, headers=dict(headers))
        logger.debug(
            "forward_json done request_id=%s url=%s status=%s",
            trace_request_id,
            log_url,
            response.status_code,
        )
        return response.status_code, _decode_json_or_text(response.content)
    except httpx.HTTPError as exc:
        detail = type(exc).__name__
        logger.warning(
            "forward_json http_error request_id=%s url=%s error_type=%s",
            trace_request_id,
            log_url,
            detail,
        )
        raise RuntimeError("upstream_unreachable: connection_failed_or_timeout") from exc


async def _forward_multipart(
    url: str,
    *,
    data: list[tuple[str, str]] | None,
    files: list[tuple[str, tuple[str, bytes, str]]] | None,
    headers: Mapping[str, str],
) -> tuple[int, dict[str, Any] | str]:
    trace_request_id = _trace_request_id(headers)
    file_count = len(files or [])
    log_url = safe_url_for_log(url)
    logger.debug(
        "forward_multipart start request_id=%s url=%s fields=%d files=%d",
        trace_request_id,
        log_url,
        len(data or []),
        file_count,
    )
    client = await _get_upstream_async_client()
    try:
        response = await client.post(
            url=url,
            # httpx annotates data as a Mapping. Callers pass a list of tuples
            # so repeated field names survive; leave that value as-is.
            data=cast(Any, data or None),
            files=files or None,
            headers=dict(headers),
        )
        logger.debug(
            "forward_multipart done request_id=%s url=%s status=%s",
            trace_request_id,
            log_url,
            response.status_code,
        )
        return response.status_code, _decode_json_or_text(response.content)
    except httpx.HTTPError as exc:
        detail = type(exc).__name__
        logger.warning(
            "forward_multipart http_error request_id=%s url=%s error_type=%s",
            trace_request_id,
            log_url,
            detail,
        )
        raise RuntimeError("upstream_unreachable: connection_failed_or_timeout") from exc


async def _forward_multipart_pinned(
    *,
    url: str,
    data: list[tuple[str, str]] | None,
    files: list[tuple[str, tuple[str, bytes, str]]] | None,
    headers: Mapping[str, str],
    connect_urls: tuple[str, ...],
    host_header: str,
) -> tuple[int, dict[str, Any] | str]:
    trace_request_id = _trace_request_id(headers)
    file_count = len(files or [])
    log_url = safe_url_for_log(url)
    logger.debug(
        "forward_multipart pinned start request_id=%s url=%s targets=%d fields=%d files=%d",
        trace_request_id,
        log_url,
        len(connect_urls),
        len(data or []),
        file_count,
    )
    client = await _get_upstream_async_client()
    last_error: httpx.HTTPError | None = None
    for connect_url in connect_urls:
        try:
            bound_headers, extensions = _bound_connect_request(
                headers, host_header=host_header, connect_url=connect_url
            )
            response = await client.post(
                url=connect_url,
                # Same list-of-tuples form body as the unpinned path.
                data=cast(Any, data or None),
                files=files or None,
                headers=bound_headers,
                extensions=extensions,
            )
            logger.debug(
                "forward_multipart pinned done request_id=%s connect_url=%s status=%s",
                trace_request_id,
                safe_url_for_log(connect_url),
                response.status_code,
            )
            return response.status_code, _decode_json_or_text(response.content)
        except httpx.HTTPError as exc:
            logger.warning(
                "forward_multipart pinned http_error request_id=%s connect_url=%s error_type=%s",
                trace_request_id,
                safe_url_for_log(connect_url),
                type(exc).__name__,
            )
            # Once the multipart request may have left the gateway, retrying on
            # another IP can duplicate an upload or side effect. Only connect
            # failures are safe failover candidates.
            if not isinstance(exc, _FAILOVER_ERRORS):
                raise _pinned_unreachable(exc) from exc
            last_error = exc
    raise RuntimeError("upstream_unreachable: connection_failed_or_timeout") from last_error


def _normalized_host_for_sni(host_header: str) -> str | None:
    host = (host_header or "").strip()
    if not host:
        return None
    if host.startswith("["):
        end = host.find("]")
        if end == -1:
            return None
        normalized = host[1:end]
    else:
        # host:port → host ; plain host stays unchanged
        normalized = host.rsplit(":", 1)[0] if ":" in host else host
    normalized = normalized.strip()
    if not normalized:
        return None
    try:
        ipaddress.ip_address(normalized)
        return None
    except ValueError:
        return normalized


# 请求确定未发出。PoolTimeout 不在此列：池耗尽时换 IP 用的仍是同一个池。
_FAILOVER_ERRORS = (httpx.ConnectError, httpx.ConnectTimeout)


def _pinned_unreachable(exc: httpx.HTTPError) -> RuntimeError:
    del exc
    return RuntimeError("upstream_unreachable: connection_failed_or_timeout")


def _request_already_sent(exc: BaseException) -> bool:
    """True when this failure happened after the POST left the gateway.

    ConnectError / ConnectTimeout are the only transport errors that mean the
    request was definitely not sent. The stream bootstrap retry uses this so it
    does not POST a pinned target again.
    """
    cause = exc.__cause__
    return isinstance(cause, httpx.HTTPError) and not isinstance(cause, _FAILOVER_ERRORS)


def _bound_connect_request(
    headers: Mapping[str, str],
    *,
    host_header: str,
    connect_url: str,
) -> tuple[dict[str, str], dict[str, str] | None]:
    bound_headers = dict(headers)
    if host_header:
        bound_headers["Host"] = host_header
    sni_hostname = (
        _normalized_host_for_sni(host_header)
        if connect_url.lower().startswith("https://")
        else None
    )
    extensions = {"sni_hostname": sni_hostname} if sni_hostname else None
    return bound_headers, extensions


async def _forward_json_pinned(
    *,
    url: str,
    payload: dict[str, Any],
    headers: Mapping[str, str],
    connect_urls: tuple[str, ...],
    host_header: str,
) -> tuple[int, dict[str, Any] | str]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    trace_request_id = _trace_request_id(headers)
    log_url = safe_url_for_log(url)
    logger.debug(
        "forward_json pinned start request_id=%s url=%s targets=%d payload_bytes=%d",
        trace_request_id,
        log_url,
        len(connect_urls),
        len(body),
    )
    client = await _get_upstream_async_client()
    last_error: httpx.HTTPError | None = None
    for connect_url in connect_urls:
        try:
            bound_headers, extensions = _bound_connect_request(
                headers, host_header=host_header, connect_url=connect_url
            )
            response = await client.post(
                url=connect_url,
                content=body,
                headers=bound_headers,
                extensions=extensions,
            )
            logger.debug(
                "forward_json pinned done request_id=%s connect_url=%s status=%s",
                trace_request_id,
                safe_url_for_log(connect_url),
                response.status_code,
            )
            return response.status_code, _decode_json_or_text(response.content)
        except httpx.HTTPError as exc:
            last_error = exc
            logger.warning(
                "forward_json pinned http_error request_id=%s connect_url=%s error_type=%s",
                trace_request_id,
                safe_url_for_log(connect_url),
                type(exc).__name__,
            )
            # ReadTimeout 说明请求已经发出，换 IP 就是再计费一次。
            if not isinstance(exc, _FAILOVER_ERRORS):
                raise _pinned_unreachable(exc) from exc
    raise RuntimeError("upstream_unreachable: connection_failed_or_timeout") from last_error


async def _forward_stream_lines(
    url: str,
    payload: dict[str, Any],
    headers: Mapping[str, str],
) -> AsyncGenerator[bytes, None]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    trace_request_id = _trace_request_id(headers)
    log_url = safe_url_for_log(url)
    logger.debug(
        "forward_stream start request_id=%s url=%s payload_bytes=%d",
        trace_request_id,
        log_url,
        len(body),
    )
    client = await _get_upstream_async_client()
    try:
        async with client.stream(
            "POST", url=url, content=body, headers=dict(headers)
        ) as resp:
            logger.debug(
                "forward_stream connected request_id=%s url=%s status=%s",
                trace_request_id,
                log_url,
                resp.status_code,
            )
            if resp.status_code >= 400:
                detail = _safe_error_detail(_decode_json_or_text(await resp.aread()))
                raise RuntimeError(f"upstream_http_error:{resp.status_code}:{detail}")
            async for chunk in resp.aiter_bytes():
                if chunk:
                    yield chunk
    except httpx.HTTPError as exc:
        logger.warning(
            "forward_stream http_error request_id=%s url=%s error_type=%s",
            trace_request_id,
            log_url,
            type(exc).__name__,
        )
        raise RuntimeError("upstream_unreachable: connection_failed_or_timeout") from exc


async def _forward_stream_lines_pinned(
    *,
    url: str,
    payload: dict[str, Any],
    headers: Mapping[str, str],
    connect_urls: tuple[str, ...],
    host_header: str,
) -> AsyncGenerator[bytes, None]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    trace_request_id = _trace_request_id(headers)
    log_url = safe_url_for_log(url)
    logger.debug(
        "forward_stream pinned start request_id=%s url=%s targets=%d payload_bytes=%d",
        trace_request_id,
        log_url,
        len(connect_urls),
        len(body),
    )
    client = await _get_upstream_async_client()
    last_error: httpx.HTTPError | None = None
    yielded_any = False
    for connect_url in connect_urls:
        try:
            bound_headers, extensions = _bound_connect_request(
                headers, host_header=host_header, connect_url=connect_url
            )
            async with client.stream(
                "POST",
                url=connect_url,
                content=body,
                headers=bound_headers,
                extensions=extensions,
            ) as resp:
                logger.debug(
                    "forward_stream pinned connected request_id=%s connect_url=%s status=%s",
                    trace_request_id,
                    safe_url_for_log(connect_url),
                    resp.status_code,
                )
                if resp.status_code >= 400:
                    detail = _safe_error_detail(
                        _decode_json_or_text(await resp.aread())
                    )
                    raise RuntimeError(f"upstream_http_error:{resp.status_code}:{detail}")
                async for chunk in resp.aiter_bytes():
                    if chunk:
                        yielded_any = True
                        yield chunk
                return
        except httpx.HTTPError as exc:
            last_error = exc
            logger.warning(
                "forward_stream pinned http_error request_id=%s connect_url=%s error_type=%s",
                trace_request_id,
                safe_url_for_log(connect_url),
                type(exc).__name__,
            )
            # 已经向下游交出过字节，或请求已经发出，都不能换下一个 IP。
            if yielded_any or not isinstance(exc, _FAILOVER_ERRORS):
                raise _pinned_unreachable(exc) from exc
    raise RuntimeError("upstream_unreachable: connection_failed_or_timeout") from last_error
