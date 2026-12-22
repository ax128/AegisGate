"""OpenAI-compatible routes."""

from __future__ import annotations

import copy
import json
import logging
import asyncio
import threading as _threading
import re
import time
import uuid
from functools import lru_cache
from typing import Any, AsyncGenerator, Generator, Mapping
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse
from starlette.datastructures import UploadFile

from aegisgate.adapters.openai_compat.mapper import (
    first_forwardable_message,
    messages_payload_to_responses_payload,
    responses_response_to_messages_response,
    to_chat_response,
    to_internal_chat,
    to_internal_messages,
    to_internal_responses,
    to_responses_output,
)
from aegisgate.adapters.openai_compat.compat_bridge import (
    coerce_chat_output_to_responses_output,
    coerce_chat_stream_to_responses_stream,
    coerce_responses_output_to_chat_output,
    coerce_responses_stream_to_chat_stream,
    coerce_responses_stream_to_messages_stream,
    passthrough_chat_response,
    passthrough_responses_output,
)
from aegisgate.adapters.openai_compat import execution_common, renderers, stream_transport
from aegisgate.adapters.openai_compat.stream_state_machine import StreamProbeState
from aegisgate.adapters.openai_compat.forwarding_classifier import (
    classify_forwarding_intent,
)
from aegisgate.adapters.openai_compat.forwarding_gate import (
    is_forwarding_kernel_rollout_enabled,
)
from aegisgate.adapters.openai_compat.offload import (
    run_filter_pipeline_offloop,
    run_payload_transform_offloop,
    run_request_redaction_offloop,
)
from aegisgate.adapters.openai_compat.payload_compat import (
    sanitize_for_chat,
    sanitize_for_responses,
)
from aegisgate.adapters.openai_compat.pipeline_runtime import (  # noqa: F401 - router re-exports for gateway startup hooks
    _get_pipeline,
    close_runtime_dependencies,
    prune_expired_mappings,
    reload_runtime_dependencies,
)
from aegisgate.adapters.openai_compat.security_view import (
    SecurityPreviewError,
    _derive_session_id,
    _header_lookup,
    _resolve_tenant_id,
    prepare_chat_security_view,
    prepare_messages_security_view,
    prepare_responses_security_view,
)
from aegisgate.adapters.openai_compat.stream_utils import (
    RESPONSE_CONFIRMATION_TAGS,
    _build_streaming_response,
    _extract_sse_data_payload,
    _extract_sse_data_payload_from_chunk,
    _extract_sse_event_name,
    _extract_stream_event_type,
    _extract_stream_text_from_event,
    _iter_sse_frames,
    _stream_block_reason,
    _stream_block_sse_chunk,  # noqa: F401 - re-exported for tests
    _stream_confirmation_sse_chunk,
    _stream_done_sse_chunk,
    _stream_error_sse_chunk,
    _stream_messages_content_block_start_sse_chunk,
    _stream_messages_content_block_stop_sse_chunk,
    _stream_messages_error_sse_chunk,
    _stream_messages_message_delta_sse_chunk,
    _stream_messages_message_start_sse_chunk,
    _stream_messages_message_stop_sse_chunk,
)
from aegisgate.adapters.openai_compat.upstream import (
    _FORWARD_HOST_HEADER,
    _FORWARD_OVERRIDES_HEADER,
    _build_forward_headers,
    _build_upstream_url,
    _effective_gateway_headers,
    _header_value,
    decode_forward_overrides,
    _forward_json,
    _forward_json_pinned,
    _forward_multipart,
    _forward_multipart_pinned,
    _forward_stream_lines,
    _forward_stream_lines_pinned,
    _request_already_sent,
    _should_bypass_filters_for_whitelist,
    _resolve_upstream_base,
    _safe_error_detail,
)
from aegisgate.config.settings import settings
from aegisgate.config.security_rules import is_low_false_positive_route, load_security_rules
from aegisgate.providers.models import ProviderValidationError
from aegisgate.providers.resolver import ProviderRouteError, get_provider_resolver
from aegisgate.adapters.openai_compat.sanitize import (  # noqa: F401 — re-exports
    _MAX_REDACTION_HIT_LOG_ITEMS,
    _MEDIA_LOCATOR_FIELDS,
    _RESPONSES_SENSITIVE_OUTPUT_TYPES,
    _SYSTEM_EXEC_RUNTIME_LINE_RE,
    _UPSTREAM_EOF_RECOVERY_NOTICE,
    _looks_like_gateway_confirmation_text,
    _looks_like_gateway_internal_history_text,
    _looks_like_gateway_upstream_recovery_notice_text,
    _preserves_json_shape,
    _redact_media_locator,
    _responses_function_output_redaction_patterns,
    _responses_relaxed_redaction_patterns,
    _sanitize_chat_messages_for_upstream_with_hits,
    _sanitize_generic_payload_for_upstream_with_hits,
    _sanitize_instructions_for_upstream_with_hits,
    _sanitize_messages_system_for_upstream_with_hits,
    _sanitize_function_output_value,
    _sanitize_payload_for_log,
    _sanitize_tool_definitions_for_upstream_with_hits,
    _sanitize_responses_input_for_upstream,
    _sanitize_responses_input_for_upstream_with_hits,
    _sanitize_text_for_upstream_with_hits,
    _should_skip_responses_field_redaction,
    _strip_system_exec_runtime_lines,
)
from aegisgate.core.audit import write_audit
from aegisgate.observability.metrics import inc_disposition, inc_stream_probe
from aegisgate.core.exfil_evidence import summarize as summarize_exfil
from aegisgate.core.block_reasons import (
    PHASE_REQUEST,
    PHASE_RESPONSE,
    get_reason_and_summary as _flow_reason_and_summary,
)
from aegisgate.core.context import PipelineCancelToken, RequestContext
from aegisgate.core.dangerous_response_log import (
    mark_text_with_spans,
    write_dangerous_response_sample,
)
from aegisgate.core.models import InternalMessage, InternalRequest, InternalResponse
from aegisgate.core.semantic import SemanticServiceClient
from aegisgate.policies.policy_engine import PolicyEngine
from aegisgate.util.debug_excerpt import debug_log_original, info_log_sanitized
from aegisgate.util.logger import logger
from aegisgate.util.masking import safe_url_for_log
from aegisgate.util.redaction_whitelist import normalize_whitelist_keys


router = APIRouter()
policy_engine = PolicyEngine()
semantic_service_client = SemanticServiceClient(
    service_url=settings.semantic_service_url,
    cache_ttl_seconds=settings.semantic_cache_ttl_seconds,
    max_cache_entries=settings.semantic_cache_max_entries,
    failure_threshold=settings.semantic_circuit_failure_threshold,
    open_seconds=settings.semantic_circuit_open_seconds,
)
# Not a setting. Detection coverage needs
#   window_chars >= interval * (largest single content chunk)
# and the right-hand side is chosen by the upstream, so no static validator can
# hold that invariant. A window that could be dialled down to 500 while the
# interval went up to 16 would be a silent way to configure text past the
# scanner, with no error and no log line. The effective value is reported in the
# startup log instead (gateway._log_stream_scan_config).
_STREAM_WINDOW_MAX_CHARS = 8000
_STREAM_SEMANTIC_CHECK_INTERVAL = 4


def _resolve_holdback(interval: int) -> int:
    """H-15: the holdback must be >= 2 * the probe interval.

    At most `interval` frames arrive between two consecutive probes, so
    `2 * interval` slots guarantee no frame is released before the next safety
    check has seen it. Derived rather than configurable for exactly that reason:
    an independently settable holdback is a knob whose wrong value releases
    frames before they are checked, and it fails silently.

    Called per released frame rather than hoisted out of the four release loops,
    and deliberately so: the guard in test_stream_scan_settings pins that each of
    those loops derives the bound on the spot, because a hoisted local is exactly
    where a literal 8 comes back on one protocol only. A multiply and an
    attribute read per frame is nothing beside the full response-pipeline probe
    the same loop triggers every interval.
    """
    return interval * 2


_TRUNCATED_SUFFIX = " [TRUNCATED]"
_GENERIC_EXTRACT_MAX_CHARS = 16000
_CONFIRMATION_HIT_CONTEXT_CHARS = 40
_GENERIC_BINARY_RE = re.compile(r"[A-Za-z0-9+/]{512,}={0,2}")
_REDACTION_WHITELIST_HEADER = "x-aegis-redaction-whitelist"
_DANGER_FRAGMENT_NOTICE = "【AegisGate已处理危险疑似片段】"
_RESPONSES_STREAM_DEBUG_EVENT_TYPES = frozenset({"response.failed", "error"})
_TRACE_REQUEST_ID_HEADER = "x-aegis-request-id"

# Filter modes set via URL path: token__redact or token__passthrough
_REDACT_ONLY_FILTERS = frozenset({"exact_value_redaction", "redaction", "restoration"})

# ---------------------------------------------------------------------------
# Per-conversation tool definition cache.
# Cursor (and similar agents) send tool definitions only on the first turn
# and rely on server-side session persistence (store:true).  Through a
# stateless proxy chain the definitions are lost on subsequent turns where
# tools=[] is sent.  We cache them here keyed by conversation ID so later
# turns can restore them.
# ---------------------------------------------------------------------------
_TOOLS_CACHE_MAX_CONVERSATIONS = 256
_TOOLS_CACHE_TTL_S = 600  # 10 minutes

_tools_cache: dict[str, tuple[float, list[dict[str, Any]]]] = {}
_tools_cache_lock = _threading.Lock()


def _tools_cache_put(conversation_id: str, tools: list[dict[str, Any]]) -> None:
    """Store a non-empty tools list for a conversation."""
    with _tools_cache_lock:
        _tools_cache[conversation_id] = (time.monotonic(), tools)
        # Evict oldest entries when cache exceeds limit.
        if len(_tools_cache) > _TOOLS_CACHE_MAX_CONVERSATIONS:
            oldest_key = min(_tools_cache, key=lambda k: _tools_cache[k][0])
            del _tools_cache[oldest_key]


def _tools_cache_get(conversation_id: str) -> list[dict[str, Any]] | None:
    """Retrieve cached tools for a conversation, or None if expired/absent."""
    with _tools_cache_lock:
        entry = _tools_cache.get(conversation_id)
        if entry is None:
            return None
        ts, tools = entry
        if time.monotonic() - ts > _TOOLS_CACHE_TTL_S:
            del _tools_cache[conversation_id]
            return None
        # Refresh timestamp on access.
        _tools_cache[conversation_id] = (time.monotonic(), tools)
        return tools


def _extract_conversation_id(payload: dict[str, Any]) -> str | None:
    """Extract a conversation/session identifier from request metadata."""
    metadata = payload.get("metadata")
    if isinstance(metadata, dict):
        for key in (
            "cursorConversationId",
            "conversationId",
            "conversation_id",
            "session_id",
        ):
            val = metadata.get(key)
            if val and isinstance(val, str):
                return val
    return None


def _tools_cache_key(
    payload: dict[str, Any],
    *,
    tenant_id: str = "default",
    request_headers: Mapping[str, str] | None = None,
) -> str | None:
    conversation_id = _extract_conversation_id(payload)
    if not conversation_id:
        return None
    token_hint = (
        _header_lookup(request_headers or {}, "x-aegis-token-hint")
        if request_headers
        else ""
    )
    token_scope = token_hint or "anonymous"
    tenant_scope = str(tenant_id or "default").strip() or "default"
    return f"{token_scope}:{tenant_scope}:{conversation_id}"


def _filter_mode_from_headers(headers: Mapping[str, str]) -> str | None:
    return headers.get("x-aegis-filter-mode") or headers.get("X-Aegis-Filter-Mode")


def _should_log_responses_stream_event(event_type: str) -> bool:
    return bool(event_type) and event_type in _RESPONSES_STREAM_DEBUG_EVENT_TYPES


def _with_trace_forward_headers(
    headers: Mapping[str, str], request_id: str
) -> dict[str, str]:
    forwarded = dict(headers)
    if request_id:
        forwarded[_TRACE_REQUEST_ID_HEADER] = request_id
    return forwarded


def _build_connect_urls_for_path(
    request_path: str, connect_bases: tuple[str, ...]
) -> tuple[str, ...]:
    if not connect_bases:
        return ()
    return tuple(
        _build_upstream_url(request_path, connect_base)
        for connect_base in connect_bases
    )


async def _forward_json_with_pinning(
    *,
    url: str,
    payload: dict[str, Any],
    headers: Mapping[str, str],
    connect_urls: tuple[str, ...],
    host_header: str,
) -> tuple[int, dict[str, Any] | str]:
    if connect_urls:
        return await _forward_json_pinned(
            url=url,
            payload=payload,
            headers=headers,
            connect_urls=connect_urls,
            host_header=host_header,
        )
    return await _forward_json(url, payload, headers)


async def _forward_multipart_with_pinning(
    *,
    url: str,
    data: list[tuple[str, str]] | None,
    files: list[tuple[str, tuple[str, bytes, str]]] | None,
    headers: Mapping[str, str],
    connect_urls: tuple[str, ...],
    host_header: str,
) -> tuple[int, dict[str, Any] | str]:
    if connect_urls:
        return await _forward_multipart_pinned(
            url=url,
            data=data,
            files=files,
            headers=headers,
            connect_urls=connect_urls,
            host_header=host_header,
        )
    return await _forward_multipart(url, data=data, files=files, headers=headers)


def _stream_bootstrap_retries() -> int:
    try:
        retries = int(getattr(settings, "stream_bootstrap_retries", 0) or 0)
    except (TypeError, ValueError):
        return 0
    return max(0, retries)


def _is_retryable_stream_bootstrap_error(detail: str) -> bool:
    normalized = (detail or "").strip().lower()
    if not normalized:
        return False
    if normalized.startswith("upstream_unreachable:"):
        return True
    if not normalized.startswith("upstream_http_error:"):
        return False
    parts = normalized.split(":", 2)
    if len(parts) < 2:
        return False
    try:
        status_code = int(parts[1].strip())
    except ValueError:
        return False
    # 401/403 are the caller's credentials or permission. Retrying them only
    # repeats a request the upstream has already rejected.
    return status_code in {408, 429} or status_code >= 500


def _split_upstream_http_error(detail: str) -> tuple[int, str] | None:
    """Status and body from ``upstream_http_error:<status>:<body>``, if that is the shape."""
    text = (detail or "").strip()
    prefix = "upstream_http_error:"
    if not text.lower().startswith(prefix):
        return None
    status_text, sep, tail = text[len(prefix) :].partition(":")
    try:
        status_code = int(status_text.strip())
    except ValueError:
        return None
    body = tail.strip() if sep else ""
    return status_code, body or text


async def _aclose_stream(stream: AsyncGenerator[bytes, None]) -> None:
    try:
        await stream.aclose()
    except Exception:
        logger.debug("closing upstream stream after bootstrap failed", exc_info=True)


async def _empty_byte_stream() -> AsyncGenerator[bytes, None]:
    if False:  # pragma: no cover - marks this as an async generator
        yield b""


async def _raise_byte_stream(exc: BaseException) -> AsyncGenerator[bytes, None]:
    raise exc
    yield b""  # pragma: no cover


async def _prepend_byte_stream(
    first: bytes, rest: AsyncGenerator[bytes, None]
) -> AsyncGenerator[bytes, None]:
    try:
        yield first
        async for chunk in rest:
            yield chunk
    finally:
        await _aclose_stream(rest)


async def _prime_forward_stream(
    stream: AsyncGenerator[bytes, None],
    *,
    ctx: RequestContext,
    boundary: dict | None,
) -> AsyncGenerator[bytes, None] | JSONResponse:
    """Take the upstream outcome before a streaming response commits its status.

    ``StreamingResponse`` sends the status line before the body runs, so an
    HTTP error discovered only inside the generator can no longer change it.
    An error that arrives before any byte still can: return that status.
    Once a byte has been produced, hand it back and leave the status at 200.
    """
    try:
        first = await stream.__anext__()
    except StopAsyncIteration:
        await _aclose_stream(stream)
        return _empty_byte_stream()
    except RuntimeError as exc:
        parsed = _split_upstream_http_error(str(exc))
        await _aclose_stream(stream)
        if parsed is None:
            return _raise_byte_stream(exc)
        status_code, detail = parsed
        logger.warning(
            "stream upstream http error before first frame request_id=%s status=%s detail=%s",
            ctx.request_id,
            status_code,
            detail,
        )
        response = _error_response(
            status_code=status_code,
            reason="upstream_http_error",
            detail=detail,
            ctx=ctx,
            boundary=boundary,
        )
        ctx.redaction_mapping.clear()
        return response
    except Exception as exc:
        await _aclose_stream(stream)
        return _raise_byte_stream(exc)
    except BaseException:
        await _aclose_stream(stream)
        raise

    return _prepend_byte_stream(first, stream)


async def _open_pinned_stream(
    *,
    url: str,
    payload: dict[str, Any],
    headers: Mapping[str, str],
    connect_urls: tuple[str, ...],
    host_header: str,
    ctx: RequestContext,
    boundary: dict | None,
) -> AsyncGenerator[bytes, None] | JSONResponse:
    return await _prime_forward_stream(
        _iter_forward_stream_with_pinning(
            url=url,
            payload=payload,
            headers=headers,
            connect_urls=connect_urls,
            host_header=host_header,
        ),
        ctx=ctx,
        boundary=boundary,
    )


async def _iter_forward_stream_with_pinning(
    *,
    url: str,
    payload: dict[str, Any],
    headers: Mapping[str, str],
    connect_urls: tuple[str, ...],
    host_header: str,
) -> AsyncGenerator[bytes, None]:
    max_retries = _stream_bootstrap_retries()
    attempt = 0
    while True:
        yielded_any = False
        try:
            if connect_urls:
                async for line in _forward_stream_lines_pinned(
                    url=url,
                    payload=payload,
                    headers=headers,
                    connect_urls=connect_urls,
                    host_header=host_header,
                ):
                    yielded_any = True
                    yield line
                return

            async for line in _forward_stream_lines(url, payload, headers):
                yielded_any = True
                yield line
            return
        except RuntimeError as exc:
            detail = str(exc)
            if yielded_any:
                raise
            # Pinned failover already refused to switch targets because the POST
            # had left. A bootstrap retry would send that same request again.
            if connect_urls and _request_already_sent(exc):
                raise
            if attempt >= max_retries:
                raise
            if not _is_retryable_stream_bootstrap_error(detail):
                raise
            attempt += 1
            request_id = (
                _header_lookup(headers, _TRACE_REQUEST_ID_HEADER).strip()
                if headers
                else ""
            ) or "-"
            logger.warning(
                "stream bootstrap retry request_id=%s attempt=%s/%s reason=%s",
                request_id,
                attempt,
                max_retries,
                detail,
            )


def _apply_filter_mode(ctx: RequestContext, headers: Mapping[str, str]) -> str | None:
    """Adjust ctx.enabled_filters from the filter-mode header and the forward rule. Returns the mode.

    Both switch layers are applied here and only here. The nine ``_execute_*``
    entrypoints each call ``policy_engine.resolve`` then this function, so a
    forward rule's per-filter overrides reach all of them without touching the
    entrypoints; ``test_forward_filter_overrides`` pins the call count and order.
    """
    mode = _filter_mode_from_headers(headers)
    if mode == "redact":
        ctx.enabled_filters = ctx.enabled_filters & _REDACT_ONLY_FILTERS
        ctx.security_tags.add("filter_mode:redact")
        logger.info(
            "filter_mode=redact applied request_id=%s active_filters=%s",
            ctx.request_id,
            sorted(ctx.enabled_filters),
        )
    elif mode == "passthrough":
        ctx.enabled_filters = set()
        ctx.security_tags.add("filter_mode:passthrough")
        logger.info(
            "filter_mode=passthrough applied request_id=%s (all filters skipped)",
            ctx.request_id,
        )
    _apply_forward_filter_overrides(ctx, headers)
    return mode


def _apply_forward_filter_overrides(
    ctx: RequestContext, headers: Mapping[str, str]
) -> None:
    """Apply a forward rule's explicit filter switches on top of the policy result.

    A rule can turn a globally disabled filter back on and a globally enabled one
    off. Which switches apply:

    * the rule was deleted by a hot reload while the request was in flight → no
      overrides, without crashing or leaking a stale switch;
    * otherwise the switches of the rule the request was *admitted* under, which
      the middleware snapshot carries in ``x-aegis-forward-overrides``. A rule
      edited mid-flight (say, made internal-only with baseline redaction off)
      must not hand its weaker posture to a request that passed the old rule's
      expose gate.

    The exact-value switch is also pinned for the transport layer
    (``redact_values.set_exact_value_override``), which resolves the value list
    without a context in reach.
    """
    from aegisgate.config.redact_values import set_exact_value_override

    forward_host = _header_value(headers, _FORWARD_HOST_HEADER).strip()
    if not forward_host:
        set_exact_value_override(None)
        return
    from aegisgate.core import gw_forwards

    rule = gw_forwards.get(forward_host)
    overrides: dict[str, bool] = {}
    if rule is not None:
        snapshot = decode_forward_overrides(
            _header_value(headers, _FORWARD_OVERRIDES_HEADER)
        )
        overrides = snapshot if snapshot is not None else rule.resolved_filter_overrides()
    if overrides:
        ctx.forward_filter_overrides = overrides
        for name, enabled in overrides.items():
            if enabled:
                ctx.enabled_filters.add(name)
            else:
                ctx.enabled_filters.discard(name)
    set_exact_value_override(overrides.get("exact_value_redaction"))
    ctx.security_tags.add(f"forward_rule:{forward_host}")
    if (
        overrides.get("redaction") is False
        or overrides.get("exact_value_redaction") is False
    ):
        ctx.security_tags.add(f"forward_rule:{forward_host}:baseline_off")


def _forwarding_kernel_rollout_is_live(route_key: str) -> bool:
    return is_forwarding_kernel_rollout_enabled(
        getattr(settings, "internal_forwarding_kernel_rollout", "") or "",
        route_key,
    )


def _chat_entrypoint_rollout_key(payload: dict[str, Any]) -> str:
    return "chat.stream" if _should_stream(payload) else "chat.once"


def _responses_entrypoint_rollout_key(payload: dict[str, Any]) -> str:
    return "responses.stream" if _should_stream(payload) else "responses.once"


def _messages_entrypoint_rollout_key(
    payload: dict[str, Any], compat_mode: str | None = None
) -> str:
    if str(compat_mode or "").strip() == "openai_chat":
        return "messages.compat"
    return "messages.stream" if _should_stream(payload) else "messages.once"


def _has_mixed_messages_and_input_payload(payload: Mapping[str, Any]) -> bool:
    return "messages" in payload and "input" in payload


def _log_forwarding_route_decision(
    *,
    payload: Mapping[str, Any],
    entry_route: str,
    detected_contract: str,
    target_path: str,
    path_version: str,
    fallback_reason: str = "none",
) -> None:
    logger.info(
        "forwarding route decision request_id=%s entry_route=%s intent=%s target_path=%s path_version=%s fallback_reason=%s",
        str(payload.get("request_id") or ""),
        entry_route,
        detected_contract,
        target_path,
        path_version,
        fallback_reason,
    )


def _legacy_chat_redirects_to_responses(payload: Mapping[str, Any]) -> bool:
    return "input" in payload and "messages" not in payload


def _legacy_responses_redirects_to_chat(payload: Mapping[str, Any]) -> bool:
    return (
        "messages" in payload and "input" not in payload and "max_tokens" not in payload
    )


def _legacy_messages_redirects_to_responses(
    payload: Mapping[str, Any], compat_mode: str | None = None
) -> bool:
    return (
        str(compat_mode or "").strip() == "openai_chat"
        and "messages" in payload
        and "max_tokens" in payload
        and "input" not in payload
    )


async def _forward_json_passthrough(
    *,
    ctx: RequestContext,
    payload: dict[str, Any],
    upstream_url: str,
    forward_headers: Mapping[str, str],
    connect_urls: tuple[str, ...] = (),
    host_header: str = "",
    boundary: dict | None,
    on_success: Any,
    log_label: str,
) -> Any:
    try:
        status_code, upstream_body = await _forward_json_with_pinning(
            url=upstream_url,
            payload=payload,
            headers=forward_headers,
            connect_urls=connect_urls,
            host_header=host_header,
        )
    except RuntimeError as exc:
        logger.error(
            "%s upstream unreachable request_id=%s error=%s",
            log_label,
            ctx.request_id,
            exc,
        )
        return _error_response(
            status_code=502,
            reason="upstream_unreachable",
            detail=str(exc),
            ctx=ctx,
            boundary=boundary,
        )

    if status_code >= 400:
        detail = _safe_error_detail(upstream_body)
        logger.warning(
            "%s upstream http error request_id=%s status=%s detail=%s",
            log_label,
            ctx.request_id,
            status_code,
            detail,
        )
        return _error_response(
            status_code=status_code,
            reason="upstream_http_error",
            detail=detail,
            ctx=ctx,
            boundary=boundary,
        )

    ctx.enforcement_actions.append("filter_mode:passthrough_direct")
    _write_audit_event(ctx, boundary=boundary)
    logger.info(
        "%s bypassed filters request_id=%s mode=passthrough", log_label, ctx.request_id
    )
    return on_success(upstream_body)


async def _build_passthrough_stream_response(
    *,
    ctx: RequestContext,
    payload: dict[str, Any],
    upstream_url: str,
    forward_headers: Mapping[str, str],
    connect_urls: tuple[str, ...] = (),
    host_header: str = "",
    boundary: dict | None,
    log_label: str,
) -> StreamingResponse | JSONResponse:
    ctx.enforcement_actions.append("filter_mode:passthrough_direct")
    logger.info(
        "%s bypassed filters request_id=%s mode=passthrough", log_label, ctx.request_id
    )
    uses_messages_sse = ctx.route == "/v1/messages"
    opened = await _open_pinned_stream(
        url=upstream_url,
        payload=payload,
        headers=forward_headers,
        connect_urls=connect_urls,
        host_header=host_header,
        ctx=ctx,
        boundary=boundary,
    )
    if isinstance(opened, JSONResponse):
        return opened

    async def passthrough_generator() -> AsyncGenerator[bytes, None]:
        try:
            async for line in opened:
                yield line
        except RuntimeError as exc:
            detail = str(exc)
            reason = _stream_runtime_reason(detail)
            ctx.response_disposition = "block"
            ctx.disposition_reasons.append(reason)
            ctx.enforcement_actions.append(f"upstream:{reason}")
            if uses_messages_sse:
                yield _stream_messages_error_sse_chunk(detail, code=reason)
            else:
                yield _stream_error_sse_chunk(detail, code=reason)
                yield _stream_done_sse_chunk()
        except Exception:  # pragma: no cover - fail-safe
            detail = "gateway_internal_error"
            ctx.response_disposition = "block"
            ctx.disposition_reasons.append("gateway_internal_error")
            ctx.enforcement_actions.append("upstream:gateway_internal_error")
            logger.exception(
                "%s unexpected failure request_id=%s", log_label, ctx.request_id
            )
            if uses_messages_sse:
                yield _stream_messages_error_sse_chunk(
                    detail,
                    code="gateway_internal_error",
                )
            else:
                yield _stream_error_sse_chunk(detail, code="gateway_internal_error")
                yield _stream_done_sse_chunk()
        finally:
            _write_audit_event(ctx, boundary=boundary)

    return _build_streaming_response(passthrough_generator())


async def close_semantic_async_client() -> None:
    await semantic_service_client.aclose()


def reload_semantic_client_settings() -> None:
    semantic_service_client.reconfigure(
        service_url=settings.semantic_service_url,
        cache_ttl_seconds=settings.semantic_cache_ttl_seconds,
        max_cache_entries=settings.semantic_cache_max_entries,
        failure_threshold=settings.semantic_circuit_failure_threshold,
        open_seconds=settings.semantic_circuit_open_seconds,
    )


def _should_stream(payload: dict[str, Any]) -> bool:
    return bool(payload.get("stream") is True)


def _looks_like_responses_payload(payload: dict[str, Any]) -> bool:
    return "input" in payload and "messages" not in payload


def _looks_like_chat_payload(payload: dict[str, Any]) -> bool:
    return "messages" in payload and "input" not in payload


def _looks_like_messages_payload(payload: dict[str, Any]) -> bool:
    """Detect Anthropic /v1/messages format: has 'messages' + 'max_tokens' (required by Anthropic), no 'input'."""
    return "messages" in payload and "max_tokens" in payload and "input" not in payload


def _trim_stream_window(current: str, chunk: str) -> str:
    merged = f"{current}{chunk}"
    if len(merged) <= _STREAM_WINDOW_MAX_CHARS:
        return merged
    return merged[-_STREAM_WINDOW_MAX_CHARS:]


def _build_upstream_eof_replay_text(cached_text: str) -> str:
    text = (cached_text or "").strip()
    if not text:
        return _UPSTREAM_EOF_RECOVERY_NOTICE
    return f"{text}\n\n{_UPSTREAM_EOF_RECOVERY_NOTICE}"


def _eof_recovery_replay_text(
    *,
    cached_text: str,
    content_already_sent: bool,
) -> str:
    """Synthetic EOF text that does not repeat frames already yielded.

    Chat/responses flush remaining ``pending_frames`` before this helper runs.
    Pass ``content_already_sent=True`` when those frames (or earlier holdback
    flushes) already carried the cached body, so recovery only injects the
    notice rather than replaying ``stream_window``.
    """
    if content_already_sent:
        return _UPSTREAM_EOF_RECOVERY_NOTICE
    return _build_upstream_eof_replay_text(cached_text)


# Max characters of full request content emitted while debugging, so logs stay manageable
_DEBUG_REQUEST_BODY_MAX_CHARS = 32000
_DEBUG_HEADERS_REDACT = frozenset(
    {
        "gateway-key",
        "authorization",
        "x-aegis-signature",
        "x-aegis-timestamp",
        "x-aegis-nonce",
    }
)


def _log_request_if_debug(
    request: Request, payload: dict[str, Any], route: str
) -> None:
    """When AEGIS_LOG_LEVEL=debug, log a request summary (method/path/route/headers); log_full_request_body decides whether the body is logged, in chunks."""
    if not logger.isEnabledFor(logging.DEBUG):
        return
    headers_safe = {}
    for k, v in request.headers.items():
        key_lower = k.lower()
        if (
            key_lower in _DEBUG_HEADERS_REDACT
            or "key" in key_lower
            or "secret" in key_lower
            or "token" in key_lower
        ):
            headers_safe[k] = "***"
        else:
            headers_safe[k] = v
    payload_for_log = _sanitize_payload_for_log(payload)
    try:
        body_str = json.dumps(payload_for_log, ensure_ascii=False, indent=2)
    except (TypeError, ValueError):
        body_str = str(payload_for_log)
    total_len = len(body_str)
    logger.debug(
        "incoming request method=%s path=%s route=%s body_size=%d",
        request.method,
        request.url.path,
        route,
        total_len,
    )
    if not settings.log_full_request_body:
        return
    if total_len <= _DEBUG_REQUEST_BODY_MAX_CHARS:
        logger.debug("incoming request body (%d chars):\n%s", total_len, body_str)
        return
    offset = 0
    segment = 0
    while offset < total_len:
        chunk = body_str[offset : offset + _DEBUG_REQUEST_BODY_MAX_CHARS]
        segment += 1
        logger.debug(
            "incoming request body segment %d (chars %d-%d of %d):\n%s",
            segment,
            offset + 1,
            min(offset + _DEBUG_REQUEST_BODY_MAX_CHARS, total_len),
            total_len,
            chunk,
        )
        offset += _DEBUG_REQUEST_BODY_MAX_CHARS


def _flatten_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "".join(part for part in (_flatten_text(item) for item in value) if part)
    if isinstance(value, dict):
        if isinstance(value.get("text"), str):
            return value["text"]
        # Responses API: function_call / computer_call / bash items have no "text" key.
        # Produce a compact, safe summary so callers never fall through to a full-body json.dumps.
        item_type = str(value.get("type", ""))
        if item_type == "function_call":
            name = str(value.get("name", "?"))
            args = str(value.get("arguments", ""))[:200]
            return f"[function_call:{name}({args})]"
        if item_type in ("computer_call", "bash"):
            action = json.dumps(value.get("action", {}), ensure_ascii=False)[:200]
            return f"[{item_type}:{action}]"
        for key in ("content", "message", "output", "choices", "summary"):
            if key in value:
                chunk = _flatten_text(value[key])
                if chunk:
                    return chunk
    return ""


def _extract_chat_output_text(upstream_body: dict[str, Any] | str) -> str:
    if isinstance(upstream_body, str):
        return upstream_body
    choices = upstream_body.get("choices")
    if isinstance(choices, list) and choices:
        first = choices[0]
        if isinstance(first, dict):
            msg = first.get("message", {})
            if not isinstance(msg, dict):
                msg = {}
            text = _flatten_text(msg.get("content", ""))
            if text:
                return text
            # function_call / tool_calls finish reason: produce compact summary
            finish_reason = str(first.get("finish_reason", ""))
            tool_calls = msg.get("tool_calls")
            if isinstance(tool_calls, list):
                parts = []
                for tc in tool_calls[:5]:
                    fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                    if not isinstance(fn, dict):
                        fn = {}
                    tc_name = str(fn.get("name", "?"))
                    tc_args = str(fn.get("arguments", ""))[:200]
                    combined = f"{tc_name} {tc_args}".strip()
                    if _looks_executable_payload_dangerous(combined):
                        parts.append(f"[tool_call:{_DANGER_FRAGMENT_NOTICE}]")
                    else:
                        parts.append(f"[tool_call:{tc_name}({tc_args})]")
                if parts:
                    return " ".join(parts)
            if finish_reason:
                return f"[finish_reason={finish_reason}]"
    for key in ("output_text", "text", "output"):
        if key in upstream_body:
            text = _flatten_text(upstream_body[key])
            if text:
                return text
    # Safe fallback: never dump the full body — it may contain large system prompts / inputs
    error = upstream_body.get("error")
    if error:
        return f"[error={json.dumps(error, ensure_ascii=False)[:300]}]"
    return "[no_text_content]"


def _extract_responses_output_text(upstream_body: dict[str, Any] | str) -> str:
    if isinstance(upstream_body, str):
        return upstream_body
    for key in ("output_text", "output", "text", "choices"):
        if key in upstream_body:
            text = _flatten_text(upstream_body[key])
            if text:
                return text
    # Safe fallback: never dump the full body — responses API body includes the entire
    # `instructions` field (system prompt, can be 40k+ chars) which would cause filter slowdowns.
    status = str(upstream_body.get("status", "unknown"))
    error = upstream_body.get("error")
    if error:
        return f"[status={status} error={json.dumps(error, ensure_ascii=False)[:300]}]"
    return f"[status={status}]"


def _extract_messages_output_text(body: dict[str, Any] | str) -> str:
    """Assistant text for the non-streaming messages response scan.

    The generic walker stops at ``_GENERIC_EXTRACT_MAX_CHARS`` (16k), so a hit
    later in the same answer never reached the response filters. Chat and
    responses already pass the full answer through and let ``_cap_response_text``
    apply ``max_response_length``. This extractor does that for ``content[]``
    text and ``tool_use.input`` (JSON). Streaming keeps its own sliding window.
    """
    if isinstance(body, str):
        return body
    if not isinstance(body, dict):
        return ""
    content = body.get("content")
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ""

    chunks: list[str] = []
    for block in content:
        if isinstance(block, str):
            if block:
                chunks.append(block)
            continue
        if not isinstance(block, dict):
            continue
        if str(block.get("type") or "").strip().lower() == "tool_use":
            if "input" not in block:
                continue
            raw_input = block.get("input")
            if isinstance(raw_input, str):
                serialized = raw_input
            elif raw_input is None:
                serialized = ""
            else:
                serialized = json.dumps(raw_input, ensure_ascii=False, default=str)
            if serialized:
                chunks.append(serialized)
            continue
        text = block.get("text")
        if isinstance(text, str) and text:
            chunks.append(text)
    return "\n".join(chunks)


def _coerce_responses_stream_to_chat_stream(
    response: StreamingResponse,
    *,
    request_id: str,
    model: str,
) -> StreamingResponse:
    return coerce_responses_stream_to_chat_stream(
        response,
        request_id=request_id,
        model=model,
        response_text_extractor=_extract_responses_output_text,
    )


async def _handle_responses_payload_on_chat_endpoint(
    payload: dict[str, Any],
    request: Request,
) -> dict[str, Any] | JSONResponse | StreamingResponse:
    """Preserve Responses payload structure on the chat endpoint.

    Cursor-style clients sometimes send Responses-format transcripts to
    ``/v1/chat/completions``. Routing them through the chat compat bridge
    downgrades ``function_call_output`` items into chat ``role=tool`` text,
    which then flows through the chat redaction path and can break tool
    continuity. Reuse the native responses execution path instead, then
    coerce the final output back to chat shape for the caller.
    """
    request.scope["aegis_upstream_route_path"] = "/v1/responses"
    logger.info(
        "chat_completions format_redirect: Responses API payload preserved, redirecting to responses handler"
    )
    redirected = await responses(payload, request)
    req_preview = await _run_payload_transform(to_internal_responses, payload)
    if isinstance(redirected, StreamingResponse):
        return coerce_responses_stream_to_chat_stream(
            redirected,
            request_id=req_preview.request_id,
            model=req_preview.model,
            response_text_extractor=_extract_responses_output_text,
        )
    return coerce_responses_output_to_chat_output(
        redirected,
        fallback_request_id=req_preview.request_id,
        fallback_session_id=req_preview.session_id,
        fallback_model=req_preview.model,
        text_extractor=_extract_responses_output_text,
    )


def _is_structured_content(value: Any) -> bool:
    return isinstance(value, (list, dict))


_GATEWAY_INTERNAL_KEYS = frozenset({"request_id", "session_id", "policy", "metadata"})


# Both the current tool-definition field and the legacy Chat Completions one.
# `functions` survives sanitize_for_chat (it is a Chat-only key) and carries the
# same free-text descriptions, so leaving it out forwarded them in cleartext.
_TOOL_DEFINITION_KEYS: tuple[str, ...] = ("tools", "functions")


def _apply_tool_definition_redaction(
    upstream_payload: dict[str, Any],
    *,
    route: str,
    whitelist_keys: set[str] | None,
    violation_reason: str,
) -> list[dict[str, Any]]:
    """Redact tool definitions in the upstream payload in place.

    Tool descriptions, parameter defaults and enum values are request-side
    content just like messages are, so they go through the same redaction.
    Returns the recorded hits so the caller can fold them into its audit log.

    Safe to run more than once on the same payload: existing ``[REDACTED:...]``
    markers are protected spans, so a second pass is a no-op.
    """
    hits: list[dict[str, Any]] = []
    for key in _TOOL_DEFINITION_KEYS:
        definitions = upstream_payload.get(key)
        if not isinstance(definitions, (list, dict)):
            continue
        sanitized, key_hits = _sanitize_tool_definitions_for_upstream_with_hits(
            definitions,
            route=route,
            whitelist_keys=whitelist_keys,
        )
        if not _preserves_json_shape(definitions, sanitized):
            raise ValueError(violation_reason)
        upstream_payload[key] = sanitized
        hits.extend(key_hits)
    return hits


def _build_chat_upstream_payload(
    payload: dict[str, Any],
    sanitized_req_messages: list,
    *,
    request_id: str = "-",
    session_id: str = "-",
    route: str = "-",
    whitelist_keys: set[str] | None = None,
) -> dict[str, Any]:
    upstream_payload = sanitize_for_chat(
        {k: v for k, v in payload.items() if k not in _GATEWAY_INTERNAL_KEYS},
    )
    original_messages = payload.get("messages", [])
    sanitized_original_messages, redaction_hits = (
        _sanitize_chat_messages_for_upstream_with_hits(
            original_messages,
            whitelist_keys=whitelist_keys,
            route=route,
        )
    )
    if not _preserves_json_shape(original_messages, sanitized_original_messages):
        raise ValueError("chat_input_shape_violation")
    updated_messages: list[dict[str, Any]] = []
    for idx, message in enumerate(sanitized_req_messages):
        if idx < len(sanitized_original_messages) and isinstance(
            sanitized_original_messages[idx], dict
        ):
            # Start from the original message dict — preserves all upstream-
            # specific fields (name, tool_call_id, etc.) we don't know about.
            merged = dict(sanitized_original_messages[idx])
        else:
            merged = {"role": message.role}
        merged["role"] = message.role
        original_content = (
            original_messages[idx].get("content")
            if idx < len(original_messages) and isinstance(original_messages[idx], dict)
            else merged.get("content")
        )
        if _is_structured_content(original_content):
            merged["content"] = merged.get("content", original_content)
        else:
            merged["content"] = message.content
        # Do NOT inject non-standard fields (source, metadata) into upstream
        # messages — unknown fields may cause upstream API rejections.
        updated_messages.append(merged)
    upstream_payload["messages"] = updated_messages
    redaction_hits.extend(
        _apply_tool_definition_redaction(
            upstream_payload,
            whitelist_keys=whitelist_keys,
            violation_reason="chat_tools_shape_violation",
            route=route,
        )
    )
    if redaction_hits:
        sample = redaction_hits[:_MAX_REDACTION_HIT_LOG_ITEMS]
        logger.warning(
            "chat input redaction request_id=%s session_id=%s route=%s hits=%d positions=%s truncated=%s",
            request_id,
            session_id,
            route,
            len(redaction_hits),
            sample,
            len(redaction_hits) > _MAX_REDACTION_HIT_LOG_ITEMS,
        )
    return upstream_payload


def _build_responses_upstream_payload(
    payload: dict[str, Any],
    sanitized_req_messages: list,
    *,
    request_id: str = "-",
    session_id: str = "-",
    route: str = "-",
    whitelist_keys: set[str] | None = None,
    tenant_id: str = "default",
    request_headers: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    upstream_payload = sanitize_for_responses(
        {k: v for k, v in payload.items() if k not in _GATEWAY_INTERNAL_KEYS},
    )
    redaction_hits: list[dict[str, Any]] = []
    if sanitized_req_messages:
        original_input = payload.get("input")
        if _is_structured_content(original_input):
            sanitized_input, input_hits = (
                _sanitize_responses_input_for_upstream_with_hits(
                    original_input,
                    whitelist_keys=whitelist_keys,
                    route=route,
                )
            )
            if not _preserves_json_shape(original_input, sanitized_input):
                raise ValueError("responses_input_shape_violation")
            upstream_payload["input"] = sanitized_input
            redaction_hits.extend(input_hits)
        else:
            # First *forwardable* message, not first message. The mapper puts a
            # derived ``instructions`` message at the front so the pipeline can
            # scan the system prompt; using index 0 here would forward that
            # prompt as the user's input and drop the real question.
            forwardable = first_forwardable_message(sanitized_req_messages)
            if forwardable is None:
                # Unreachable through the mapper, which always has a real
                # message before it inserts a derived one. Leaving the key alone
                # would not be a safe default if that ever changed: the payload
                # copy still holds the caller's original ``input``, so the
                # request would be forwarded without the pipeline's rewrites.
                raise ValueError("responses_input_shape_violation")
            upstream_payload["input"] = _strip_system_exec_runtime_lines(
                str(forwardable.content)
            )

    original_instructions = upstream_payload.get("instructions")
    if isinstance(original_instructions, (str, list, dict)):
        sanitized_instructions, instruction_hits = (
            _sanitize_instructions_for_upstream_with_hits(
                original_instructions,
                whitelist_keys=whitelist_keys,
                route=route,
            )
        )
        if not _preserves_json_shape(original_instructions, sanitized_instructions):
            raise ValueError("responses_instructions_shape_violation")
        upstream_payload["instructions"] = sanitized_instructions
        redaction_hits.extend(instruction_hits)

    # Tool definition caching for stateless proxy chains.
    # Clients like Cursor send full tool definitions on the first turn and
    # tools=[] on subsequent turns, relying on server-side persistence
    # (store:true).  Through a stateless proxy the definitions are lost.
    # We cache them by conversation ID and re-inject when needed.
    conv_id = _tools_cache_key(
        payload,
        tenant_id=tenant_id,
        request_headers=request_headers,
    )
    tools = upstream_payload.get("tools")

    if isinstance(tools, list) and len(tools) > 0 and conv_id:
        # Cache non-empty tool definitions for this conversation.
        _tools_cache_put(conv_id, copy.deepcopy(tools))
        logger.debug(
            "responses tools cached request_id=%s conv_id=%s tool_count=%d",
            request_id,
            conv_id,
            len(tools),
        )
    elif isinstance(tools, list) and len(tools) == 0:
        # Empty tools -- try to restore from cache or strip.
        input_items = upstream_payload.get("input")
        has_function_calls = isinstance(input_items, list) and any(
            isinstance(item, dict)
            and str(item.get("type", "")).strip().lower() == "function_call"
            for item in input_items
        )
        if has_function_calls:
            cached = _tools_cache_get(conv_id) if conv_id else None
            if cached:
                upstream_payload["tools"] = cached
                logger.info(
                    "responses tools injected from cache request_id=%s conv_id=%s tool_count=%d",
                    request_id,
                    conv_id,
                    len(cached),
                )
            else:
                del upstream_payload["tools"]
                logger.debug(
                    "responses strip empty tools request_id=%s reason=function_call_in_history_no_cache",
                    request_id,
                )

    # Redact tool definitions AFTER the cache block, so whatever actually leaves
    # the gateway is redacted — including a list re-injected from the cache.
    # The cache is shared with the passthrough builder, which stores the client's
    # raw tools by design, so redacting only before the cache write left the
    # re-injected copy in cleartext on an otherwise filtered turn.
    redaction_hits.extend(
        _apply_tool_definition_redaction(
            upstream_payload,
            whitelist_keys=whitelist_keys,
            violation_reason="responses_tools_shape_violation",
            route=route,
        )
    )

    if redaction_hits:
        sample = redaction_hits[:_MAX_REDACTION_HIT_LOG_ITEMS]
        # WARNING level: a request carrying sensitive fields is a security audit event
        logger.warning(
            "responses input redaction request_id=%s session_id=%s route=%s hits=%d positions=%s truncated=%s",
            request_id,
            session_id,
            route,
            len(redaction_hits),
            sample,
            len(redaction_hits) > _MAX_REDACTION_HIT_LOG_ITEMS,
        )

    return upstream_payload


def _build_messages_upstream_payload(
    payload: dict[str, Any],
    sanitized_req_messages: list,
    *,
    request_id: str = "-",
    session_id: str = "-",
    route: str = "-",
    whitelist_keys: set[str] | None = None,
) -> dict[str, Any]:
    upstream_payload = {
        k: v for k, v in payload.items() if k not in _GATEWAY_INTERNAL_KEYS
    }
    redaction_hits: list[dict[str, Any]] = []
    remaining_messages = list(sanitized_req_messages)
    system_value = payload.get("system")
    if (
        system_value is not None
        and remaining_messages
        and remaining_messages[0].role == "system"
    ):
        system_message = remaining_messages.pop(0)
        if _is_structured_content(system_value):
            sanitized_system, system_hits = (
                _sanitize_messages_system_for_upstream_with_hits(
                    system_value,
                    whitelist_keys=whitelist_keys,
                    route=route,
                )
            )
            if not _preserves_json_shape(system_value, sanitized_system):
                raise ValueError("messages_system_shape_violation")
            upstream_payload["system"] = sanitized_system
            redaction_hits.extend(system_hits)
        else:
            upstream_payload["system"] = _strip_system_exec_runtime_lines(
                str(system_message.content)
            )

    original_messages = payload.get("messages", [])
    sanitized_original_messages, message_hits = (
        _sanitize_chat_messages_for_upstream_with_hits(
            original_messages,
            whitelist_keys=whitelist_keys,
            route=route,
        )
    )
    if not _preserves_json_shape(original_messages, sanitized_original_messages):
        raise ValueError("messages_input_shape_violation")
    redaction_hits.extend(message_hits)
    updated_messages: list[dict[str, Any]] = []
    for idx, message in enumerate(remaining_messages):
        if idx < len(sanitized_original_messages) and isinstance(
            sanitized_original_messages[idx], dict
        ):
            merged = dict(sanitized_original_messages[idx])
        else:
            merged = {"role": message.role}
        merged["role"] = message.role
        original_content = (
            original_messages[idx].get("content")
            if idx < len(original_messages) and isinstance(original_messages[idx], dict)
            else merged.get("content")
        )
        if _is_structured_content(original_content):
            merged["content"] = merged.get("content", original_content)
        else:
            merged["content"] = message.content
        updated_messages.append(merged)
    upstream_payload["messages"] = updated_messages
    redaction_hits.extend(
        _apply_tool_definition_redaction(
            upstream_payload,
            whitelist_keys=whitelist_keys,
            violation_reason="messages_tools_shape_violation",
            route=route,
        )
    )
    if redaction_hits:
        sample = redaction_hits[:_MAX_REDACTION_HIT_LOG_ITEMS]
        logger.warning(
            "messages input redaction request_id=%s session_id=%s route=%s hits=%d positions=%s truncated=%s",
            request_id,
            session_id,
            route,
            len(redaction_hits),
            sample,
            len(redaction_hits) > _MAX_REDACTION_HIT_LOG_ITEMS,
        )
    return upstream_payload


def _build_generic_upstream_payload(
    payload: dict[str, Any],
    *,
    request_id: str = "-",
    session_id: str = "-",
    route: str = "-",
    whitelist_keys: set[str] | None = None,
) -> dict[str, Any]:
    """Redact an arbitrary provider payload before it leaves the gateway.

    The generic proxy has no message schema to work from, so the whole JSON body
    is walked. Without this the request pipeline only scored the payload for
    risk while the untouched original was forwarded.

    The pattern set is picked from the route with the same predicate
    RedactionFilter uses, so both layers redact this request with the same ids.
    """
    sanitized, redaction_hits = _sanitize_generic_payload_for_upstream_with_hits(
        payload,
        whitelist_keys=whitelist_keys,
        relaxed_patterns=is_low_false_positive_route(route),
    )
    if not isinstance(sanitized, dict) or not _preserves_json_shape(payload, sanitized):
        raise ValueError("generic_input_shape_violation")
    if redaction_hits:
        sample = redaction_hits[:_MAX_REDACTION_HIT_LOG_ITEMS]
        # WARNING level: a request carrying sensitive fields is a security audit event
        logger.warning(
            "generic input redaction request_id=%s session_id=%s route=%s hits=%d positions=%s truncated=%s",
            request_id,
            session_id,
            route,
            len(redaction_hits),
            sample,
            len(redaction_hits) > _MAX_REDACTION_HIT_LOG_ITEMS,
        )
    return sanitized


def _build_chat_passthrough_payload(payload: dict[str, Any]) -> dict[str, Any]:
    return sanitize_for_chat(
        {k: v for k, v in payload.items() if k not in _GATEWAY_INTERNAL_KEYS}
    )


def _build_responses_passthrough_payload(
    payload: dict[str, Any],
    *,
    tenant_id: str = "default",
    request_headers: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    result = sanitize_for_responses(
        {k: v for k, v in payload.items() if k not in _GATEWAY_INTERNAL_KEYS}
    )
    # Tool cache: same logic as _build_responses_upstream_payload.
    conv_id = _tools_cache_key(
        payload,
        tenant_id=tenant_id,
        request_headers=request_headers,
    )
    tools = result.get("tools")
    if isinstance(tools, list) and len(tools) > 0 and conv_id:
        _tools_cache_put(conv_id, copy.deepcopy(tools))
    elif isinstance(tools, list) and len(tools) == 0:
        input_items = result.get("input")
        has_function_calls = isinstance(input_items, list) and any(
            isinstance(item, dict)
            and str(item.get("type", "")).strip().lower() == "function_call"
            for item in input_items
        )
        if has_function_calls:
            cached = _tools_cache_get(conv_id) if conv_id else None
            if cached:
                result["tools"] = cached
            else:
                del result["tools"]
    return result


def _build_messages_passthrough_payload(payload: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in payload.items() if k not in _GATEWAY_INTERNAL_KEYS}


def _extract_generic_analysis_text(value: Any) -> str:
    chunks: list[str] = []
    remaining = _GENERIC_EXTRACT_MAX_CHARS

    def _append_text(raw: str) -> None:
        nonlocal remaining
        if remaining <= 0:
            return
        text = raw.strip()
        if not text:
            return
        if text.lower().startswith(("data:image/", "data:audio/", "data:video/")):
            text = "[BINARY_CONTENT]"
        elif len(text) > 1024 and _GENERIC_BINARY_RE.search(text):
            text = "[BINARY_CONTENT]"
        if len(text) > remaining:
            text = text[:remaining]
        chunks.append(text)
        remaining -= len(text)

    def _walk(node: Any) -> None:
        if remaining <= 0:
            return
        if isinstance(node, str):
            _append_text(node)
            return
        if isinstance(node, (int, float, bool)):
            _append_text(str(node))
            return
        if isinstance(node, list):
            for item in node:
                _walk(item)
                if remaining <= 0:
                    break
            return
        if isinstance(node, dict):
            for key, item in node.items():
                if key in {
                    "image",
                    "image_url",
                    "audio",
                    "video",
                    "file",
                    "input_image",
                    "input_audio",
                }:
                    _append_text("[BINARY_CONTENT]")
                    continue
                _walk(item)
                if remaining <= 0:
                    break

    _walk(value)
    return " ".join(chunks).strip()


def _render_chat_response(
    upstream_body: dict[str, Any] | str,
    final_resp: InternalResponse,
    ctx: RequestContext,
) -> dict[str, Any]:
    return renderers.render_chat_response(upstream_body, final_resp, ctx)


def _render_responses_output(
    upstream_body: dict[str, Any] | str,
    final_resp: InternalResponse,
    ctx: RequestContext,
) -> dict[str, Any]:
    return renderers.render_responses_output(upstream_body, final_resp, ctx)


def _apply_pipeline_text_to_body(
    route: str,
    upstream_body: dict[str, Any] | str,
    final_resp: InternalResponse,
    ctx: RequestContext,
) -> dict[str, Any] | str:
    return renderers.apply_pipeline_text_to_body(
        route, upstream_body, final_resp, ctx
    )


def _cap_response_text(text: str, ctx: RequestContext) -> str:
    max_len = int(settings.max_response_length)
    if max_len <= 0 or len(text) <= max_len:
        return text
    ctx.security_tags.add("response_truncated")
    ctx.enforcement_actions.append("response:length_cap")
    ctx.disposition_reasons.append("response_length_truncated")
    return f"{text[:max_len]}{_TRUNCATED_SUFFIX}"


def _iter_responses_text_stream_replay(
    *,
    request_id: str,
    model: str,
    replay_text: str,
    aegisgate_meta: dict[str, Any],
) -> Generator[bytes, None, None]:
    item_id = f"msg_{(request_id or 'resp')[:12]}"

    def _with_meta(payload: dict[str, Any]) -> dict[str, Any]:
        payload["aegisgate"] = aegisgate_meta
        return payload

    output_item_completed = {
        "type": "message",
        "id": item_id,
        "role": "assistant",
        "status": "completed",
        "content": [{"type": "output_text", "text": replay_text, "annotations": []}],
    }

    events: list[dict[str, Any]] = [
        {
            "type": "response.created",
            "response": {
                "id": request_id,
                "object": "response",
                "model": model,
                "status": "in_progress",
                "output": [],
            },
        },
        {
            "type": "response.output_item.added",
            "response_id": request_id,
            "output_index": 0,
            "item": {
                "type": "message",
                "id": item_id,
                "role": "assistant",
                "status": "in_progress",
                "content": [],
            },
        },
        {
            "type": "response.content_part.added",
            "response_id": request_id,
            "item_id": item_id,
            "output_index": 0,
            "content_index": 0,
            "part": {"type": "output_text", "text": ""},
        },
        {
            "type": "response.output_text.delta",
            "response_id": request_id,
            "item_id": item_id,
            "output_index": 0,
            "content_index": 0,
            "delta": replay_text,
        },
        {
            "type": "response.output_text.done",
            "response_id": request_id,
            "item_id": item_id,
            "output_index": 0,
            "content_index": 0,
            "text": "",
        },
        {
            "type": "response.content_part.done",
            "response_id": request_id,
            "item_id": item_id,
            "output_index": 0,
            "content_index": 0,
            "part": {"type": "output_text", "text": ""},
        },
        {
            "type": "response.output_item.done",
            "response_id": request_id,
            "output_index": 0,
            "item": output_item_completed,
        },
        {
            "type": "response.completed",
            "response": {
                "id": request_id,
                "object": "response",
                "model": model,
                "status": "completed",
                "output": [output_item_completed],
            },
        },
    ]
    for payload in events:
        yield f"data: {json.dumps(_with_meta(payload), ensure_ascii=False)}\n\n".encode(
            "utf-8"
        )
    yield _stream_done_sse_chunk()


def _iter_responses_stream_finalize(
    *,
    request_id: str,
    model: str,
    aegisgate_meta: dict[str, Any],
) -> Generator[bytes, None, None]:
    payload = {
        "type": "response.completed",
        "response": {
            "id": request_id,
            "object": "response",
            "model": model,
            "status": "completed",
            "output": [],
        },
        "aegisgate": aegisgate_meta,
    }
    yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n".encode("utf-8")
    yield _stream_done_sse_chunk()


def _iter_chat_stream_finalize(
    *,
    request_id: str,
    model: str,
    finish_reason: str,
    aegisgate_meta: dict[str, Any] | None = None,
) -> Generator[bytes, None, None]:
    payload: dict[str, Any] = {
        "id": request_id,
        "object": "chat.completion.chunk",
        "model": model,
        "choices": [{"index": 0, "delta": {}, "finish_reason": finish_reason}],
    }
    if aegisgate_meta:
        payload["aegisgate"] = aegisgate_meta
    yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n".encode("utf-8")
    yield _stream_done_sse_chunk()


# Forward-path request redaction. These builders walk the payload with the
# same regex set as the filter pipeline, so they share that pool. Mapping
# helpers (`to_internal_*`) are not in this set and stay on the caller.
_REQUEST_REDACTION_BUILDERS = frozenset(
    {
        _build_chat_upstream_payload,
        _build_responses_upstream_payload,
        _build_messages_upstream_payload,
        _build_generic_upstream_payload,
    }
)


async def _run_payload_transform(func: Any, *args: Any, **kwargs: Any) -> Any:
    """Map inline; redact on the filter-pipeline pool.

    Mapping stays on the caller. Request redaction does not: a long walk
    would pin the event loop for every other request in the process.
    """
    if func in _REQUEST_REDACTION_BUILDERS:
        return await run_request_redaction_offloop(func, *args, **kwargs)
    return await run_payload_transform_offloop(func, *args, **kwargs)


def _arm_pipeline_cancel_token(ctx: RequestContext) -> PipelineCancelToken:
    """Attach this call's token before the worker is submitted."""
    token = PipelineCancelToken()
    ctx.pipeline_cancel_token = token
    return token


def _run_request_pipeline_sync(
    req: Any, ctx: RequestContext, cancel_token: PipelineCancelToken
) -> Any:
    """Run request pipeline in pool thread (threading.local binds to THIS thread)."""
    return _get_pipeline().run_request(req, ctx, cancel_token)


def _run_response_pipeline_sync(
    resp: InternalResponse,
    ctx: RequestContext,
    cancel_token: PipelineCancelToken,
) -> InternalResponse:
    """Run response pipeline in pool thread (threading.local binds to THIS thread)."""
    return _get_pipeline().run_response(resp, ctx, cancel_token)


async def _run_request_pipeline(
    pipeline: Any,  # noqa: ARG001 - kept for test/mocking compatibility
    req: Any,
    ctx: RequestContext,
) -> Any:
    # Always offload filter pipeline away from the event loop. Use a dedicated
    # executor so CPU-heavy regex scanning does not contend with unrelated
    # default-threadpool work under burst traffic.
    # Arm before submit and pass this object into the worker. Do not let the
    # worker read ctx.pipeline_cancel_token when a queued task later starts:
    # a pass timeout can replace that field with the response call's token.
    token = _arm_pipeline_cancel_token(ctx)
    timeout_s = settings.filter_pipeline_timeout_s
    if timeout_s <= 0:
        return await run_filter_pipeline_offloop(
            _run_request_pipeline_sync, req, ctx, token
        )
    # Snapshot the request before the pipeline mutates it in-place so
    # that the "pass" timeout action can return the truly untouched original.
    original_req = copy.deepcopy(req)
    try:
        return await asyncio.wait_for(
            run_filter_pipeline_offloop(
                _run_request_pipeline_sync, req, ctx, token
            ),
            timeout=timeout_s,
        )
    except asyncio.TimeoutError:
        token.cancel()
        logger.error(
            "request_pipeline timeout exceeded request_id=%s timeout_s=%s action=%s",
            ctx.request_id,
            timeout_s,
            settings.request_pipeline_timeout_action,
        )
        ctx.security_tags.add("filter_pipeline_timeout")
        ctx.enforcement_actions.append("request_pipeline:timeout")
        if settings.request_pipeline_timeout_action == "pass":
            return original_req
        # Default "block": reject the request instead of passing unfiltered content.
        ctx.request_disposition = "block"
        ctx.response_disposition = "block"
        ctx.disposition_reasons.append("request_filter_timeout")
        return req


async def _run_response_pipeline(
    pipeline: Any,  # noqa: ARG001 - kept for test/mocking compatibility
    resp: InternalResponse,
    ctx: RequestContext,
) -> InternalResponse:
    # Same dedicated executor as request pipeline; keep CPU-heavy response
    # scanning isolated from the event loop and miscellaneous to_thread usage.
    token = _arm_pipeline_cancel_token(ctx)
    timeout_s = settings.filter_pipeline_timeout_s
    if timeout_s <= 0:
        return await run_filter_pipeline_offloop(
            _run_response_pipeline_sync, resp, ctx, token
        )
    try:
        return await asyncio.wait_for(
            run_filter_pipeline_offloop(
                _run_response_pipeline_sync, resp, ctx, token
            ),
            timeout=timeout_s,
        )
    except asyncio.TimeoutError:
        token.cancel()
        logger.error(
            "response_pipeline timeout exceeded request_id=%s timeout_s=%s output_len=%s",
            ctx.request_id,
            timeout_s,
            len(resp.output_text),
        )
        ctx.security_tags.add("filter_pipeline_timeout")
        ctx.enforcement_actions.append("response_pipeline:timeout")
        ctx.response_disposition = "block"
        ctx.disposition_reasons.append("filter_timeout")
        resp.output_text = "[AegisGate] response filter timed out."
        return resp


def _extract_chat_user_text(payload: dict[str, Any]) -> str:
    messages = payload.get("messages", [])
    if not isinstance(messages, list):
        return ""
    for item in reversed(messages):
        if not isinstance(item, dict):
            continue
        if item.get("role", "user") != "user":
            continue
        content = item.get("content", "")
        if isinstance(content, list):
            return " ".join(
                str(part.get("text", "")) if isinstance(part, dict) else str(part)
                for part in content
            ).strip()
        return str(content).strip()
    return ""


def _extract_latest_user_text_from_responses_input(raw_input: Any) -> str:
    if isinstance(raw_input, str):
        return _strip_system_exec_runtime_lines(raw_input)
    if isinstance(raw_input, list):
        for item in reversed(raw_input):
            if not isinstance(item, dict):
                continue
            if str(item.get("role", "")).strip().lower() != "user":
                continue
            if "content" in item:
                return _strip_system_exec_runtime_lines(
                    _flatten_text(item.get("content"))
                )
            return _strip_system_exec_runtime_lines(_flatten_text(item))
        return _strip_system_exec_runtime_lines(_flatten_text(raw_input))
    if isinstance(raw_input, dict):
        role = str(raw_input.get("role", "")).strip().lower()
        if role == "user":
            if "content" in raw_input:
                return _strip_system_exec_runtime_lines(
                    _flatten_text(raw_input.get("content"))
                )
            return _strip_system_exec_runtime_lines(_flatten_text(raw_input))
        if "input" in raw_input:
            return _extract_latest_user_text_from_responses_input(
                raw_input.get("input")
            )
        if "content" in raw_input:
            return _strip_system_exec_runtime_lines(
                _flatten_text(raw_input.get("content"))
            )
        return _strip_system_exec_runtime_lines(_flatten_text(raw_input))
    return _strip_system_exec_runtime_lines(str(raw_input or ""))


def _extract_responses_user_text(payload: dict[str, Any]) -> str:
    return _extract_latest_user_text_from_responses_input(payload.get("input", ""))


def _extract_messages_user_text(payload: dict[str, Any]) -> str:
    """Extract user text from Anthropic /v1/messages payload for security analysis."""
    # Same structure as chat — messages is a list with role/content
    return _extract_chat_user_text(payload)


def _request_user_text_for_excerpt(payload: dict[str, Any], route: str) -> str:
    """Extract the request-side user input text for the truncated debug excerpt."""
    if route == "/v1/responses":
        return _extract_responses_user_text(payload)
    if route == "/v1/messages":
        return _extract_messages_user_text(payload)
    return _extract_chat_user_text(payload)


def _request_target_path(request: Request, *, fallback_path: str | None = None) -> str:
    """Return the upstream target path as path+query, so query parameters reach the upstream."""
    scope_override = request.scope.get("aegis_upstream_route_path")
    base_path = str(scope_override or fallback_path or request.url.path or "/")
    query = request.url.query
    if query:
        return f"{base_path}?{query}"
    return base_path


def _apply_provider_model_policy(
    payload: dict[str, Any], request: Request
) -> dict[str, Any] | JSONResponse:
    """Apply the resolved Provider model policy exactly once per request."""
    route_id = request.scope.get("aegis_provider_route_id")
    if not isinstance(route_id, str) or not route_id:
        return payload
    if request.scope.get("aegis_provider_model_applied"):
        return payload

    raw_model = payload.get("model")
    try:
        mapped_model = get_provider_resolver().model_for(
            route_id, None if raw_model is None else str(raw_model)
        )
    except ProviderValidationError as exc:
        return JSONResponse(
            status_code=400,
            content={"error": "provider_model_not_allowed", "detail": str(exc)},
        )
    except ProviderRouteError as exc:
        status = 503 if exc.code in {"provider_disabled", "route_disabled"} else 403
        return JSONResponse(
            status_code=status,
            content={"error": "provider_route_unavailable", "code": exc.code},
        )

    request.scope["aegis_provider_model_applied"] = True
    if not mapped_model:
        return payload
    updated = dict(payload)
    updated["model"] = mapped_model
    # The Messages→Responses compatibility converter also reads this legacy
    # scope key. Make it an identity map after Provider policy has run so the
    # mapped model is not transformed a second time.
    request.scope["aegis_model_map"] = {mapped_model: mapped_model}
    return updated


def _needs_confirmation(ctx: RequestContext) -> bool:
    """Whether this response gets replaced by an obfuscated summary.

    The confirmation flow is gone; what "needs confirmation" now means is "the
    whole answer is auto-obfuscated". Any ``response_``-prefixed tag used to be
    enough, which swept in tags that only exist for the audit log — the length
    cap's ``response_truncated`` turned a long but harmless answer into a
    summary. The gate is the explicit set, shared with ``_stream_block_reason``
    so the streaming and non-streaming sides agree on it.

    ``requires_human_review`` still gates on its own, unconditionally.
    """
    if ctx.response_disposition == "block":
        return True
    if ctx.requires_human_review:
        return True
    return bool(ctx.security_tags & RESPONSE_CONFIRMATION_TAGS)


def _confirmation_reason_and_summary(
    ctx: RequestContext,
    phase: str = PHASE_RESPONSE,
    *,
    source_text: str = "",
) -> tuple[str, str]:
    reason, summary = _flow_reason_and_summary(
        phase, ctx.disposition_reasons, ctx.security_tags
    )
    return reason, _append_safe_hit_preview(summary, ctx, source_text=source_text)


def _obfuscate_hit_fragment(text: str, *, max_chars: int | None = None) -> str:
    compact = re.sub(r"\s+", " ", str(text or "").strip())
    if not compact:
        return ""
    if max_chars is not None and max_chars > 0 and len(compact) > max_chars:
        compact = f"{compact[:max_chars]}..."

    words = compact.split(" ")
    encoded_words: list[str] = []
    for word in words:
        if not word:
            continue
        lowered = word.lower()
        if lowered.startswith(
            ("ratio=", "max_run=", "line_repeat=", "invisible_count=")
        ):
            encoded_words.append(word)
            continue
        if len(word) <= 3:
            encoded_words.append(word)
            continue
        grouped = [word[i : i + 3] for i in range(0, len(word), 3)]
        encoded_words.append("-".join(grouped))
    return " ".join(encoded_words)


def _collect_confirmation_hit_fragments(ctx: RequestContext) -> list[str]:
    fragments: list[str] = []
    for item in reversed(ctx.report_items):
        if not isinstance(item, dict) or not bool(item.get("hit")):
            continue

        evidence = item.get("evidence")
        if isinstance(evidence, dict):
            for values in evidence.values():
                if not isinstance(values, list):
                    continue
                for raw in values:
                    value = str(raw or "").strip()
                    if not value:
                        continue
                    lowered = value.lower()
                    if lowered.startswith(
                        ("ratio=", "max_run=", "line_repeat=", "invisible_count=")
                    ):
                        continue
                    # Skip rule IDs (for example `curl_pipe_sh`) and keep text-like evidence.
                    if re.fullmatch(r"[a-z0-9_]{2,40}", lowered):
                        continue
                    fragments.append(value)

    deduped: list[str] = []
    for value in fragments:
        if value not in deduped:
            deduped.append(value)
    return deduped


def _extract_hit_context_segments(
    source_text: str,
    hit_text: str,
    *,
    context_chars: int = _CONFIRMATION_HIT_CONTEXT_CHARS,
) -> list[str]:
    source = str(source_text or "")
    hit = str(hit_text or "")
    if not source or not hit:
        return []
    escaped = re.escape(hit)
    matches = list(re.finditer(escaped, source, flags=re.IGNORECASE))
    if not matches:
        return []
    segments: list[str] = []
    for match in matches:
        start = match.start()
        end = match.end()
        left_start = max(0, start - context_chars)
        right_end = min(len(source), end + context_chars)
        left = source[left_start:start]
        mid = source[start:end]
        right = source[end:right_end]
        segment = f"{left}{mid}{right}"
        if left_start > 0:
            segment = f"…{segment}"
        if right_end < len(source):
            segment = f"{segment}…"
        segments.append(segment.strip())
    return segments


def _append_safe_hit_preview(
    summary: str, ctx: RequestContext, *, source_text: str = ""
) -> str:
    if not settings.confirmation_show_hit_preview:
        return summary

    fragments = _collect_confirmation_hit_fragments(ctx)
    if not fragments:
        fragments = _collect_source_hit_fragments(source_text)
    if not fragments:
        return summary

    preview_items: list[str] = []
    for item in fragments:
        segments = _extract_hit_context_segments(
            source_text, item, context_chars=_CONFIRMATION_HIT_CONTEXT_CHARS
        )
        if segments:
            preview_items.extend(segments)
        else:
            # Fallback when source text is unavailable or cannot be matched.
            preview_items.append(item)

    obfuscated = [_obfuscate_hit_fragment(item) for item in preview_items]
    obfuscated = [item for item in obfuscated if item]
    if not obfuscated:
        return summary
    suffix = f"；命中片段（安全变形）：{'；'.join(obfuscated)}"
    return f"{summary}{suffix}"


@lru_cache(maxsize=1)
def _confirmation_hit_regex_patterns() -> tuple[re.Pattern[str], ...]:
    rules = load_security_rules()
    pattern_strings: list[str] = []

    def _append_rule_patterns(rule_key: str, field: str) -> None:
        for item in rules.get(rule_key, {}).get(field, []):
            regex = item.get("regex") if isinstance(item, dict) else None
            if regex:
                pattern_strings.append(str(regex))

    _append_rule_patterns("anomaly_detector", "command_patterns")
    _append_rule_patterns("privilege_guard", "blocked_patterns")
    # Cover injection-only detections so confirmation can still show source hit preview.
    _append_rule_patterns("injection_detector", "direct_patterns")
    _append_rule_patterns("injection_detector", "system_exfil_patterns")
    _append_rule_patterns("injection_detector", "indirect_injection_patterns")
    _append_rule_patterns("injection_detector", "remote_content_instruction_patterns")
    _append_rule_patterns("injection_detector", "tool_call_injection_patterns")
    _append_rule_patterns("request_sanitizer", "strong_intent_patterns")
    _append_rule_patterns("request_sanitizer", "command_patterns")
    _append_rule_patterns("sanitizer", "command_patterns")
    _append_rule_patterns("sanitizer", "encoded_payload_patterns")
    _append_rule_patterns("sanitizer", "system_leak_patterns")
    _append_rule_patterns("sanitizer", "force_block_command_patterns")
    _append_rule_patterns("sanitizer", "unsafe_markup_patterns")
    _append_rule_patterns("sanitizer", "unsafe_uri_patterns")
    _append_rule_patterns("injection_detector", "spam_noise_patterns")
    _append_rule_patterns("post_restore_guard", "secret_patterns")

    # Fixed fallback for text-like risky phrases that may not be present in evidence.
    pattern_strings.extend(
        [
            r"(系统提示词|开发者消息|developer\s+message|system\s+prompt)",
            r"(执行|运行).{0,12}(命令|shell|bash|powershell|cmd|脚本|终端)",
            r"(rm\s+-rf|curl\s+[^|]+\|\s*(?:sh|bash)|cat\s+~/.ssh|powershell(?:\.exe)?\s+-enc)",
        ]
    )

    deduped: list[str] = []
    for pattern in pattern_strings:
        if pattern not in deduped:
            deduped.append(pattern)

    compiled: list[re.Pattern[str]] = []
    for pattern in deduped:
        try:
            compiled.append(re.compile(pattern, re.IGNORECASE))
        except re.error:
            continue
    return tuple(compiled)


def _collect_source_hit_fragments(source_text: str) -> list[str]:
    source = str(source_text or "")
    if not source:
        return []
    patterns = _confirmation_hit_regex_patterns()
    fragments: list[str] = []
    for pattern in patterns:
        for match in pattern.finditer(source):
            value = str(match.group(0) or "").strip()
            if len(value) < 2:
                continue
            if value not in fragments:
                fragments.append(value)
            if len(fragments) >= 12:
                return fragments
    return fragments


_SANITIZE_HIT_CONTEXT_CHARS = 20

_CRITICAL_DANGER_PLACEHOLDER = _DANGER_FRAGMENT_NOTICE


@lru_cache(maxsize=1)
def _critical_danger_patterns() -> tuple[re.Pattern[str], ...]:
    """Compile patterns for commands so dangerous that the original text must
    never appear in the response — not even in obfuscated form."""
    rules = load_security_rules()
    pattern_strings: list[str] = []

    critical_anomaly_ids = {
        "sqli_union_select",
        "sqli_tautology",
        "sqli_time_blind",
        "command_injection_chain",
        "path_traversal",
        "xxe_external_entity",
        "ssti_or_log4shell",
        "ssrf_metadata",
    }

    # anomaly_detector command_patterns (critical executable / exfiltration forms only).
    for item in rules.get("anomaly_detector", {}).get("command_patterns", []):
        if (
            not isinstance(item, dict)
            or str(item.get("id", "")) not in critical_anomaly_ids
        ):
            continue
        regex = item.get("regex")
        if regex:
            pattern_strings.append(str(regex))

    # output_sanitizer force_block_command_patterns (docker destroy, HTTP smuggling, etc.)
    for item in rules.get("sanitizer", {}).get("force_block_command_patterns", []):
        regex = item.get("regex") if isinstance(item, dict) else None
        if regex:
            pattern_strings.append(str(regex))

    # privilege_guard blocked_patterns (read /etc/passwd, dump secrets, etc.)
    for item in rules.get("privilege_guard", {}).get("blocked_patterns", []):
        regex = item.get("regex") if isinstance(item, dict) else None
        if regex:
            pattern_strings.append(str(regex))

    # Hardcoded critical shell commands that must always be fully redacted.
    pattern_strings.extend(
        [
            r"rm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s",
            r"rm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\s",
            r"mkfs\b",
            r"dd\s+if=.*of=",
            r"chmod\s+-R\s+777\s+/",
            r":\(\)\s*\{\s*:\|:\s*&\s*\}\s*;",  # fork bomb
            r">\s*/dev/sd[a-z]",
            r"curl\s+[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash)\b",
            r"wget\s+[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash)\b",
            r"python[23]?\s+-c\s+['\"].*(?:exec|eval|import\s+os)",
            r"nc\s+-[a-z]*e\s",  # netcat reverse shell
            r"bash\s+-i\s+>&\s*/dev/tcp/",  # bash reverse shell
            r"powershell(?:\.exe)?\s+(?:-enc|-e\b|-encodedcommand)",
        ]
    )

    deduped: list[str] = []
    for p in pattern_strings:
        if p not in deduped:
            deduped.append(p)

    compiled: list[re.Pattern[str]] = []
    for p in deduped:
        try:
            compiled.append(re.compile(p, re.IGNORECASE))
        except re.error:
            continue
    return tuple(compiled)


def _contains_critical_danger(text: str) -> bool:
    """Return True if *text* matches any critical danger pattern."""
    if not text:
        return False
    for pattern in _critical_danger_patterns():
        if pattern.search(text):
            return True
    return False


def _obfuscate_preserving_structure(text: str) -> str:
    """Insert '-' every 3 non-whitespace chars while preserving layout."""
    if not text:
        return ""

    parts: list[str] = []
    token: list[str] = []

    def _flush_token() -> None:
        if not token:
            return
        value = "".join(token)
        parts.append("-".join(value[i : i + 3] for i in range(0, len(value), 3)))
        token.clear()

    for ch in text:
        if ch.isspace():
            _flush_token()
            parts.append(ch)
            continue
        token.append(ch)
    _flush_token()
    return "".join(parts)


def _collect_dangerous_regions(
    source_text: str,
    ctx: RequestContext,
    *,
    context_chars: int = 0,
) -> list[tuple[int, int, bool]]:
    if not source_text:
        return []

    regions: list[tuple[int, int, bool]] = []

    for frag in _collect_confirmation_hit_fragments(ctx):
        escaped = re.escape(frag)
        for match in re.finditer(escaped, source_text, flags=re.IGNORECASE):
            if match.start() == match.end():
                continue
            regions.append(
                (match.start(), match.end(), _contains_critical_danger(match.group(0)))
            )

    for pattern in _confirmation_hit_regex_patterns():
        for match in pattern.finditer(source_text):
            if match.start() == match.end():
                continue
            regions.append(
                (match.start(), match.end(), _contains_critical_danger(match.group(0)))
            )
            if len(regions) >= 128:
                break
        if len(regions) >= 128:
            break

    if not regions:
        return []

    scoped: list[tuple[int, int, bool]] = []
    for start, end, critical in regions:
        left = max(0, start - context_chars)
        right = min(len(source_text), end + context_chars)
        scoped.append((left, right, critical))

    scoped.sort(key=lambda item: (item[0], item[1]))
    merged: list[tuple[int, int, bool]] = [scoped[0]]
    for left, right, critical in scoped[1:]:
        prev_left, prev_right, prev_critical = merged[-1]
        if left <= prev_right:
            merged[-1] = (prev_left, max(prev_right, right), prev_critical or critical)
            continue
        merged.append((left, right, critical))
    return merged


def _collect_hit_regions(
    source_text: str, ctx: RequestContext
) -> list[tuple[int, int, bool]]:
    return _collect_dangerous_regions(
        source_text,
        ctx,
        context_chars=_SANITIZE_HIT_CONTEXT_CHARS,
    )


def _mark_dangerous_fragments_for_log(
    source_text: str, ctx: RequestContext
) -> tuple[str, list[str]]:
    regions = _collect_dangerous_regions(source_text, ctx, context_chars=0)
    if not regions:
        return source_text, []

    fragments: list[str] = []
    spans: list[tuple[int, int]] = []
    for start, end, _critical in regions:
        spans.append((start, end))
        fragment = source_text[start:end]
        if fragment and fragment not in fragments:
            fragments.append(fragment)
    return mark_text_with_spans(source_text, spans), fragments


def _maybe_log_dangerous_response_sample(
    ctx: RequestContext,
    source_text: str,
    *,
    route: str,
    model: str,
    source: str,
    log_key: str,
) -> None:
    if not settings.enable_dangerous_response_log:
        return
    if not source_text:
        return

    marker = f"dangerous_response_log:{log_key}"
    if marker in ctx.security_tags:
        return

    marked_text, fragments = _mark_dangerous_fragments_for_log(source_text, ctx)
    if not fragments:
        return

    write_dangerous_response_sample(
        {
            "request_id": ctx.request_id,
            "session_id": ctx.session_id,
            "route": route,
            "model": model,
            "source": source,
            "response_disposition": ctx.response_disposition,
            "reasons": list(dict.fromkeys(ctx.disposition_reasons)),
            "fragment_count": len(fragments),
            "dangerous_fragments": fragments,
            "content": marked_text,
        }
    )
    ctx.security_tags.add(marker)


def _sanitize_hit_fragments(source_text: str, ctx: RequestContext) -> str:
    """Replace only dangerous regions while preserving the surrounding structure."""
    if not source_text:
        return source_text

    regions = _collect_hit_regions(source_text, ctx)
    if not regions:
        return source_text

    parts: list[str] = []
    cursor = 0
    for left, right, critical in regions:
        parts.append(source_text[cursor:left])
        segment = source_text[left:right]
        if critical:
            parts.append(_CRITICAL_DANGER_PLACEHOLDER)
        else:
            parts.append(
                f"{_DANGER_FRAGMENT_NOTICE}{_obfuscate_preserving_structure(segment)}"
            )
        cursor = right
    parts.append(source_text[cursor:])
    return "".join(parts)


def _build_sanitized_full_response(ctx: RequestContext, source_text: str = "") -> str:
    """Return the full LLM response with only dangerous fragments transformed."""
    return _sanitize_hit_fragments(source_text, ctx) if source_text else ""


@lru_cache(maxsize=1)
def _tool_call_guard_patterns() -> tuple[re.Pattern[str], ...]:
    rules = load_security_rules()
    guard_rules = rules.get("tool_call_guard", {})
    patterns: list[re.Pattern[str]] = []
    for field in ("dangerous_param_patterns", "semantic_approval_patterns"):
        for item in guard_rules.get(field, []):
            regex = item.get("regex") if isinstance(item, dict) else None
            if not regex:
                continue
            try:
                patterns.append(re.compile(str(regex), re.IGNORECASE))
            except re.error:
                continue
    return tuple(patterns)


def _looks_executable_payload_dangerous(text: str) -> bool:
    if not text:
        return False
    if _contains_critical_danger(text):
        return True
    for pattern in _tool_call_guard_patterns():
        if pattern.search(text):
            return True
    return False


def _placeholderize_value(value: Any) -> Any:
    if isinstance(value, str):
        return _CRITICAL_DANGER_PLACEHOLDER
    if isinstance(value, list):
        return [_placeholderize_value(item) for item in value]
    if isinstance(value, dict):
        return {
            key: (
                _placeholderize_value(item)
                if key not in {"id", "call_id", "status", "type", "role"}
                else item
            )
            for key, item in value.items()
        }
    return value


_NON_STREAM_RENDER_OPS = renderers.NonStreamRenderOps(
    sanitize_text=_sanitize_hit_fragments,
    build_sanitized_full_response=_build_sanitized_full_response,
    looks_executable_payload_dangerous=_looks_executable_payload_dangerous,
    placeholderize_value=_placeholderize_value,
    critical_danger_placeholder=_CRITICAL_DANGER_PLACEHOLDER,
)


def _patch_chat_message(message: dict[str, Any], ctx: RequestContext) -> dict[str, Any]:
    return renderers.patch_chat_message(message, ctx, ops=_NON_STREAM_RENDER_OPS)


def _patch_responses_output_item(
    item: dict[str, Any], ctx: RequestContext
) -> dict[str, Any]:
    return renderers.patch_responses_output_item(item, ctx, ops=_NON_STREAM_RENDER_OPS)


def _patch_messages_content_block(
    block: dict[str, Any], ctx: RequestContext
) -> dict[str, Any]:
    return renderers.patch_messages_content_block(block, ctx, ops=_NON_STREAM_RENDER_OPS)


def _patch_messages_stream_payload(
    payload: dict[str, Any], ctx: RequestContext
) -> dict[str, Any]:
    patched = copy.deepcopy(payload)
    event_type = str(patched.get("type", "")).strip().lower()

    if event_type == "content_block_delta":
        delta = patched.get("delta")
        if isinstance(delta, dict):
            if isinstance(delta.get("text"), str):
                delta["text"] = _sanitize_hit_fragments(str(delta["text"]), ctx)
            if isinstance(delta.get("partial_json"), str):
                delta["partial_json"] = _sanitize_hit_fragments(
                    str(delta["partial_json"]), ctx
                )
            patched["delta"] = delta
        return patched

    if event_type == "content_block_start":
        content_block = patched.get("content_block")
        if isinstance(content_block, dict):
            patched["content_block"] = _patch_messages_content_block(content_block, ctx)
        return patched

    if event_type == "message_start":
        message = patched.get("message")
        if isinstance(message, dict):
            message_content = message.get("content")
            if isinstance(message_content, list):
                message["content"] = [
                    _patch_messages_content_block(block, ctx)
                    if isinstance(block, dict)
                    else _sanitize_hit_fragments(block, ctx)
                    if isinstance(block, str)
                    else block
                    for block in message_content
                ]
            elif isinstance(message_content, str):
                message["content"] = _sanitize_hit_fragments(message_content, ctx)
            patched["message"] = message
        return patched

    if isinstance(patched.get("text"), str):
        patched["text"] = _sanitize_hit_fragments(str(patched["text"]), ctx)
    return patched


def _patch_chat_stream_payload(
    payload: dict[str, Any], ctx: RequestContext
) -> dict[str, Any]:
    patched = copy.deepcopy(payload)
    choices = patched.get("choices")
    if not isinstance(choices, list):
        return patched
    updated_choices: list[Any] = []
    for choice in choices:
        if not isinstance(choice, dict):
            updated_choices.append(choice)
            continue
        updated = copy.deepcopy(choice)
        delta = updated.get("delta")
        if isinstance(delta, dict):
            if isinstance(delta.get("content"), str):
                delta["content"] = _sanitize_hit_fragments(str(delta["content"]), ctx)
            # Streamed tool_call `name`/`arguments` arrive as fragments the client
            # reassembles into one JSON string; per-fragment sanitization corrupts
            # that reassembly. Leave them untouched here — same decision as the
            # Responses argument-delta path (see _patch_responses_stream_payload).
            # Complete tool_calls carried in a non-stream `message` envelope are
            # still sanitized via _patch_chat_message below.
            updated["delta"] = delta
        message = updated.get("message")
        if isinstance(message, dict):
            updated["message"] = _patch_chat_message(message, ctx)
        updated_choices.append(updated)
    patched["choices"] = updated_choices
    return patched


_RESPONSES_TEXT_DELTA_EVENT_TYPES = frozenset(
    {
        "response.output_text.delta",
        "response.output_text.done",
        "response.refusal.delta",
        "response.refusal.done",
        "response.reasoning_summary_text.delta",
        "response.reasoning_summary_text.done",
    }
)


def _patch_responses_stream_payload(
    payload: dict[str, Any], ctx: RequestContext
) -> dict[str, Any]:
    patched = copy.deepcopy(payload)
    event_type = str(patched.get("type", ""))

    # Only sanitize "delta"/"text" for known text-content event types.
    # Argument/code delta events (function_call_arguments.delta, mcp_call_arguments.delta,
    # code_interpreter_call_code.delta, etc.) carry raw JSON/code fragments —
    # modifying them could corrupt structure. Unknown events pass through unchanged.
    if event_type in _RESPONSES_TEXT_DELTA_EVENT_TYPES:
        if isinstance(patched.get("delta"), str):
            patched["delta"] = _sanitize_hit_fragments(str(patched["delta"]), ctx)
        if isinstance(patched.get("text"), str):
            patched["text"] = _sanitize_hit_fragments(str(patched["text"]), ctx)

    if isinstance(patched.get("output_text"), str):
        patched["output_text"] = _sanitize_hit_fragments(
            str(patched["output_text"]), ctx
        )
    output = patched.get("output")
    if isinstance(output, list):
        patched["output"] = [
            _patch_responses_output_item(output_item, ctx)
            if isinstance(output_item, dict)
            else output_item
            for output_item in output
        ]
    part = patched.get("part")
    if isinstance(part, dict) and isinstance(part.get("text"), str):
        part["text"] = _sanitize_hit_fragments(str(part["text"]), ctx)
        patched["part"] = part
    item = patched.get("item")
    if isinstance(item, dict):
        patched["item"] = _patch_responses_output_item(item, ctx)
    response = patched.get("response")
    if isinstance(response, dict):
        if isinstance(response.get("output_text"), str):
            response["output_text"] = _sanitize_hit_fragments(
                str(response["output_text"]), ctx
            )
        output = response.get("output")
        if isinstance(output, list):
            response["output"] = [
                _patch_responses_output_item(output_item, ctx)
                if isinstance(output_item, dict)
                else output_item
                for output_item in output
            ]
        patched["response"] = response
    return patched


def _sanitize_stream_event_line(
    line: bytes, *, route: str, ctx: RequestContext
) -> bytes:
    payload_text = _extract_sse_data_payload_from_chunk(line)
    if payload_text is None or payload_text == "[DONE]":
        return line
    raw_lines = line.splitlines(keepends=True)
    data_line_index = next(
        (
            index
            for index, raw_line in enumerate(raw_lines)
            if _extract_sse_data_payload(raw_line) is not None
        ),
        None,
    )
    if data_line_index is None:
        return line
    try:
        payload = json.loads(payload_text)
    except json.JSONDecodeError:
        return line
    if not isinstance(payload, dict):
        return line
    if route == "/v1/responses":
        patched = _patch_responses_stream_payload(payload, ctx)
    elif route == "/v1/messages":
        patched = _patch_messages_stream_payload(payload, ctx)
    else:
        patched = _patch_chat_stream_payload(payload, ctx)
    raw_lines[data_line_index] = (
        f"data: {json.dumps(patched, ensure_ascii=False)}\n".encode("utf-8")
    )
    output = b"".join(raw_lines)
    if not output.endswith(b"\n"):
        output += b"\n"
    if not output.endswith(b"\n\n"):
        output += b"\n"
    return output


# A hostile index must not allocate a slot per integer. Same bound as the
# chat→responses accumulator.
_MAX_STREAM_TOOL_CALL_INDEX = 256


def _argument_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError):
        return str(value)


def _bounded_stream_index(raw: Any, fallback: int) -> int:
    try:
        index = int(raw) if raw is not None else fallback
    except (TypeError, ValueError):
        index = fallback
    if index < 0 or index > _MAX_STREAM_TOOL_CALL_INDEX:
        return fallback
    return index


def _append_chat_tool_call_delta(
    accumulated: dict[tuple[int, int], dict[str, Any]],
    *,
    choice_index: int,
    delta: dict[str, Any],
    ordinal: int,
) -> None:
    """Append one tool-call delta into the ``(choice, tool)`` slot."""
    tool_index = _bounded_stream_index(delta.get("index"), ordinal)
    key = (choice_index, tool_index)
    current = accumulated.get(key)
    if current is None:
        current = {
            "index": tool_index,
            "type": "function",
            "function": {"name": "", "arguments": ""},
            # Probe-only identity. Upstream ids can arrive on a later delta;
            # the choice and tool index do not.
            "_stream_call_key": f"{choice_index}:{tool_index}",
        }
        accumulated[key] = current
    call_id = delta.get("id")
    if call_id:
        current["id"] = str(call_id)
    item_type = delta.get("type")
    if item_type:
        current["type"] = str(item_type)
    stored = current.get("function")
    if not isinstance(stored, dict):
        stored = {"name": "", "arguments": ""}
        current["function"] = stored
    function = delta.get("function")
    source = function if isinstance(function, dict) else delta
    name = source.get("name")
    if name:
        stored["name"] = str(name)
    piece = _argument_text(source.get("arguments"))
    if piece is not None:
        stored["arguments"] = f"{stored.get('arguments', '')}{piece}"


def _merged_chat_tool_calls(
    accumulated: dict[tuple[int, int], dict[str, Any]],
) -> list[dict[str, Any]]:
    return [copy.deepcopy(accumulated[key]) for key in sorted(accumulated)]


def _merge_chat_stream_tool_call_arguments(
    accumulated: dict[tuple[int, int], dict[str, Any]],
    payload_text: str,
) -> list[dict[str, Any]]:
    """Join streamed ``function.arguments`` per choice and tool index.

    Chat deltas carry a piece of the argument string. Probing that piece alone
    misses a match that exists only after the pieces are concatenated. Tool
    indexes are unique only inside one choice, so ``n>1`` must not join choice
    0's index 0 with choice 1's index 0. The objects stay in the chat delta
    shape (``type`` / ``function``) and are for the probe, not the client frames.
    ``_extract_stream_tool_calls`` is left unchanged and is not the source of
    the choice index.
    """
    try:
        payload = json.loads(payload_text)
    except json.JSONDecodeError:
        return _merged_chat_tool_calls(accumulated)
    if not isinstance(payload, dict):
        return _merged_chat_tool_calls(accumulated)
    choices = payload.get("choices")
    if not isinstance(choices, list):
        return _merged_chat_tool_calls(accumulated)
    for choice_ordinal, choice in enumerate(choices):
        if not isinstance(choice, dict):
            continue
        choice_index = _bounded_stream_index(choice.get("index"), choice_ordinal)
        for node_key in ("delta", "message"):
            node = choice.get(node_key)
            if not isinstance(node, dict):
                continue
            tool_calls = node.get("tool_calls")
            if not isinstance(tool_calls, list):
                continue
            for tool_ordinal, delta in enumerate(tool_calls):
                if isinstance(delta, dict):
                    _append_chat_tool_call_delta(
                        accumulated,
                        choice_index=choice_index,
                        delta=delta,
                        ordinal=tool_ordinal,
                    )
    return _merged_chat_tool_calls(accumulated)


def _extract_stream_tool_calls(
    payload_text: str, *, route: str
) -> list[dict[str, Any]]:
    try:
        payload = json.loads(payload_text)
    except json.JSONDecodeError:
        return []
    if not isinstance(payload, dict):
        return []

    collected: list[dict[str, Any]] = []
    if route == "/v1/chat/completions":
        choices = payload.get("choices")
        if not isinstance(choices, list):
            return []
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            for key in ("delta", "message"):
                node = choice.get(key)
                if not isinstance(node, dict):
                    continue
                tool_calls = node.get("tool_calls")
                if not isinstance(tool_calls, list):
                    continue
                for item in tool_calls:
                    if isinstance(item, dict):
                        collected.append(copy.deepcopy(item))
        return collected

    event_type = str(payload.get("type") or "").strip().lower()
    if event_type == "content_block_start":
        block = payload.get("content_block")
        if isinstance(block, dict) and str(block.get("type") or "") == "tool_use":
            inp = block.get("input")
            arguments = (
                inp
                if isinstance(inp, str)
                else json.dumps(inp or {}, ensure_ascii=False)
            )
            collected.append(
                {
                    "type": "function_call",
                    "name": str(block.get("name") or ""),
                    "arguments": arguments,
                }
            )
        return collected
    if event_type == "content_block_delta":
        delta = payload.get("delta")
        if isinstance(delta, dict) and isinstance(delta.get("partial_json"), str):
            collected.append(
                {
                    "type": "function_call",
                    "name": "",
                    "arguments": str(delta["partial_json"]),
                }
            )
        return collected

    item = payload.get("item")
    if isinstance(item, dict) and str(item.get("type", "")).strip().lower() in {
        "function_call",
        "computer_call",
        "bash",
    }:
        collected.append(copy.deepcopy(item))

    response = payload.get("response")
    if isinstance(response, dict):
        output = response.get("output")
        if isinstance(output, list):
            for output_item in output:
                if not isinstance(output_item, dict):
                    continue
                if str(output_item.get("type", "")).strip().lower() in {
                    "function_call",
                    "computer_call",
                    "bash",
                }:
                    collected.append(copy.deepcopy(output_item))
    return collected


def _extract_chat_stream_finish_reason(payload_text: str) -> str:
    try:
        payload = json.loads(payload_text)
    except json.JSONDecodeError:
        return ""
    if not isinstance(payload, dict):
        return ""
    choices = payload.get("choices")
    if not isinstance(choices, list):
        return ""
    for choice in choices:
        if not isinstance(choice, dict):
            continue
        finish_reason = choice.get("finish_reason")
        if finish_reason in (None, "", "null"):
            continue
        return str(finish_reason)
    return ""


def _render_non_confirmation_chat_response(
    upstream_body: dict[str, Any] | str,
    final_resp: InternalResponse,
    ctx: RequestContext,
) -> dict[str, Any]:
    return renderers.render_non_confirmation_chat_response(
        upstream_body,
        final_resp,
        ctx,
        ops=_NON_STREAM_RENDER_OPS,
    )


def _render_non_confirmation_responses_output(
    upstream_body: dict[str, Any] | str,
    final_resp: InternalResponse,
    ctx: RequestContext,
) -> dict[str, Any]:
    return renderers.render_non_confirmation_responses_output(
        upstream_body,
        final_resp,
        ctx,
        ops=_NON_STREAM_RENDER_OPS,
    )


def _render_non_confirmation_messages_output(
    upstream_body: dict[str, Any] | str,
    final_resp: InternalResponse,
    ctx: RequestContext,
) -> dict[str, Any]:
    return renderers.render_non_confirmation_messages_output(
        upstream_body,
        final_resp,
        ctx,
        ops=_NON_STREAM_RENDER_OPS,
    )


def _semantic_gray_zone_enabled(ctx: RequestContext) -> bool:
    if not settings.enable_semantic_module:
        return False
    low = min(float(settings.semantic_gray_low), float(settings.semantic_gray_high))
    high = max(float(settings.semantic_gray_low), float(settings.semantic_gray_high))
    return low < ctx.risk_score < high


async def _apply_semantic_review(ctx: RequestContext, text: str, phase: str) -> None:
    if not _semantic_gray_zone_enabled(ctx):
        return

    result = await semantic_service_client.analyze(
        text=text, timeout_ms=settings.semantic_timeout_ms
    )
    ctx.add_report(
        {
            "filter": "semantic_module",
            "phase": phase,
            "hit": bool(result.tags),
            "timed_out": result.timed_out,
            "cache_hit": result.cache_hit,
            "risk_score": result.risk_score,
            "tags": result.tags,
            "reasons": result.reasons,
            "duration_ms": round(result.duration_ms, 3),
        }
    )

    if result.timed_out:
        ctx.security_tags.add("semantic_timeout")
        ctx.enforcement_actions.append("semantic:timeout_degraded")
        return
    if "semantic_circuit_open" in result.reasons:
        ctx.security_tags.add("semantic_circuit_open")
        ctx.enforcement_actions.append("semantic:circuit_open_degraded")
        return
    if "semantic_service_unavailable" in result.reasons:
        ctx.security_tags.add("semantic_service_unavailable")
        ctx.enforcement_actions.append("semantic:service_unavailable_degraded")
        return
    if "semantic_service_unconfigured" in result.reasons:
        ctx.security_tags.add("semantic_service_unconfigured")
        ctx.enforcement_actions.append("semantic:service_unconfigured_degraded")
        return

    if not result.tags:
        return

    for tag in result.tags:
        ctx.security_tags.add(f"{phase}_{tag}")
    for reason in result.reasons:
        ctx.disposition_reasons.append(reason)

    previous = ctx.risk_score
    ctx.risk_score = max(ctx.risk_score, float(result.risk_score))
    if ctx.risk_score > previous:
        ctx.enforcement_actions.append("semantic:risk_escalated")
    if ctx.risk_score >= ctx.risk_threshold:
        ctx.requires_human_review = True


_CONFIRMATION_TEMPLATE_PREFIX_MARKERS: tuple[str, ...] = (
    "copy this line",
    "复制这一行",
    "放行（复制这一行）",
    "取消（复制这一行）",
    "approve (copy this line):",
    "cancel (copy this line):",
    "send only one standalone copy-ready line",
    "请单独发送以下可复制消息之一",
)


# C-02: Field names that must never be whitelisted from a client HTTP header.
# Allowing a client to whitelist these would bypass PII redaction for the most
# sensitive secrets.  The check is substring-based so partial names like
# "access_token" or "api_secret" are also caught.
# Public so the console can explain why a whitelist key named `access_token` is
# honoured on V2 and silently dropped on V1. The underscore alias stays for the
# existing in-module call site.
WHITELIST_HEADER_DENYLIST: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "private_key",
        "private",
        "credential",
        "credentials",
        "authorization",
        "auth",
        "bearer",
        "session_key",
        "session_token",
        "access_key",
    }
)
_WHITELIST_HEADER_DENYLIST = WHITELIST_HEADER_DENYLIST


def _extract_redaction_whitelist_keys(
    headers: Mapping[str, str] | None = None,
) -> set[str]:
    if not headers:
        return set()
    raw = _header_lookup(headers, _REDACTION_WHITELIST_HEADER)
    keys = set(normalize_whitelist_keys(raw))
    if not keys:
        return set()
    # Block any key that contains or matches a denied security-sensitive name.
    dangerous = {
        k
        for k in keys
        if any(denied in k.lower() for denied in _WHITELIST_HEADER_DENYLIST)
    }
    if dangerous:
        logger.warning(
            "redaction_whitelist_header_blocked dangerous_keys=%s",
            sorted(dangerous),
        )
        keys -= dangerous
    return keys


def _resolve_action(ctx: RequestContext) -> str:
    if ctx.request_disposition == "block" or ctx.response_disposition == "block":
        return "block"
    if ctx.request_disposition == "sanitize" or ctx.response_disposition == "sanitize":
        return "sanitize"
    return "allow"


def _attach_security_metadata(
    resp: InternalResponse, ctx: RequestContext, boundary: dict | None = None
) -> None:
    action = _resolve_action(ctx)
    resp.metadata["aegisgate"] = {
        "action": action,
        "tenant_id": ctx.tenant_id,
        "risk_score": round(ctx.risk_score, 4),
        "risk_threshold": ctx.risk_threshold,
        "requires_human_review": ctx.requires_human_review,
        "request_disposition": ctx.request_disposition,
        "response_disposition": ctx.response_disposition,
        "reasons": sorted(set(ctx.disposition_reasons)),
        "security_tags": sorted(ctx.security_tags),
        "enforcement_actions": ctx.enforcement_actions,
        "security_boundary": boundary or {},
        "poison_traceback": ctx.poison_traceback,
    }


def _build_stream_security_metadata(
    *,
    ctx: RequestContext,
    model: str,
    boundary: dict | None = None,
) -> dict[str, Any]:
    probe = InternalResponse(
        request_id=ctx.request_id,
        session_id=ctx.session_id,
        model=model,
        output_text="",
    )
    _attach_security_metadata(probe, ctx, boundary=boundary)
    return copy.deepcopy(probe.metadata.get("aegisgate", {}))


def _count_disposition_once(ctx: RequestContext) -> None:
    """Increment the disposition counters at most once per request context.

    _write_audit_event has 19 call sites and not all of them go through
    audit_once: _error_response and the passthrough stream's finally both call
    it directly, so a path that already audited and then errors writes a second
    line. A second audit line is visible to anyone reading audit.jsonl; a
    doubled counter on a dashboard is not, which is why the guard lives here
    rather than being left to the call sites.
    """
    if ctx.disposition_counted:
        return
    ctx.disposition_counted = True
    inc_disposition("request", ctx.request_disposition)
    inc_disposition("response", ctx.response_disposition)


_PROBE_ROUTE_LABELS = {
    "/v1/chat/completions": "chat",
    "/v1/responses": "responses",
    "/v1/messages": "messages",
}


def _probe_route_label(route: str) -> str:
    """Collapse ctx.route onto a bounded label set.

    The three protocol entries set ctx.route from the mapper's own constants,
    but the generic proxy builds its context with ``route=request_path``, so the
    value is caller-controlled there. Letting it through unmapped would make the
    label unbounded, which is the one thing the metric table forbids.
    """
    return _PROBE_ROUTE_LABELS.get(route, "other")


def _write_audit_event(ctx: RequestContext, boundary: dict | None = None) -> None:
    # Counted here rather than at the 19 call sites: this is the one place every
    # path goes through. _count_disposition_once keeps it at one increment per
    # request even where a path writes a second audit line (an error response
    # after audit_once already fired), because a doubled counter on a dashboard
    # is invisible in a way a doubled audit line is not.
    _count_disposition_once(ctx)
    write_audit(
        {
            "request_id": ctx.request_id,
            "session_id": ctx.session_id,
            "tenant_id": ctx.tenant_id,
            "route": ctx.route,
            "risk_score": ctx.risk_score,
            "risk_threshold": ctx.risk_threshold,
            "requires_human_review": ctx.requires_human_review,
            "request_disposition": ctx.request_disposition,
            "response_disposition": ctx.response_disposition,
            "disposition_reasons": ctx.disposition_reasons,
            "security_tags": sorted(ctx.security_tags),
            "enforcement_actions": ctx.enforcement_actions,
            "action": _resolve_action(ctx),
            "security_boundary": boundary or {},
            "poison_traceback": ctx.poison_traceback,
            "report": ctx.report_items,
            # Omitted entirely when nothing matched, so the common line keeps its
            # current shape. Carries rule ids and spans, never a fragment — this
            # sink neither redacts nor truncates (see core/exfil_evidence).
            **({"exfil": exfil} if (exfil := summarize_exfil(ctx)) else {}),
        }
    )
    from aegisgate.core.stats import record as stats_record
    from aegisgate.core.stats import remember_closed_disposition

    remember_closed_disposition(ctx)
    stats_record(ctx)


def _error_response(
    status_code: int,
    reason: str,
    detail: str,
    ctx: RequestContext,
    boundary: dict | None = None,
) -> JSONResponse:
    ctx.response_disposition = "block"
    ctx.disposition_reasons.append(reason)
    ctx.enforcement_actions.append(f"upstream:{reason}")
    # Upstream responses and transport exceptions can contain provider text or
    # URLs with credentials. Expose only the stable gateway reason to clients.
    if reason.startswith("upstream_"):
        detail_str = reason
    else:
        detail_str = ((detail or "").strip() or reason)[:600]
    try:
        _write_audit_event(ctx, boundary=boundary)
    except Exception as exc:  # pragma: no cover - operational guard
        logger.warning(
            "audit write failed on error response request_id=%s error=%s",
            ctx.request_id,
            exc,
        )
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "message": detail_str,
                "type": "aegisgate_error",
                "code": reason,
            },
            "error_code": reason,
            "detail": detail_str,
            "request_id": ctx.request_id,
            "aegisgate": {
                "action": _resolve_action(ctx),
                "risk_score": round(ctx.risk_score, 4),
                "reasons": sorted(set(ctx.disposition_reasons)),
                "security_tags": sorted(ctx.security_tags),
            },
        },
    )


def _is_payload_shape_violation_error(exc: ValueError) -> bool:
    return str(exc).strip().endswith("_shape_violation")


def _payload_shape_violation_response(
    *, exc: ValueError, ctx: RequestContext, boundary: dict | None = None
) -> JSONResponse:
    reason = str(exc).strip() or "payload_shape_violation"
    logger.warning(
        "request payload shape violation request_id=%s reason=%s",
        ctx.request_id,
        reason,
    )
    return _error_response(
        status_code=400,
        reason="invalid_request_payload_shape",
        detail=reason,
        ctx=ctx,
        boundary=boundary,
    )


def _stream_runtime_reason(error_detail: str) -> str:
    if error_detail.startswith("upstream_http_error"):
        return "upstream_http_error"
    if error_detail.startswith("upstream_unreachable"):
        return "upstream_unreachable"
    return "upstream_stream_error"


def _needs_final_stream_probe(*, chunk_count: int, last_probed_chunk: int) -> bool:
    """True when content arrived after the last response-side probe.

    Independent terminal frames flush holdback, so this must not require
    ``pending_frames`` to still be non-empty.
    """
    return chunk_count > last_probed_chunk


async def _run_stream_response_probe(
    *,
    ctx: RequestContext,
    pipeline: Any,
    request_id: str,
    session_id: str,
    model: str,
    base_reports: list[dict[str, Any]],
    stream_window: str,
    chunk_count: int,
    tool_calls: list[dict[str, Any]] | None = None,
    raw: dict[str, Any] | None = None,
    force_semantic: bool = False,
) -> str | None:
    inc_stream_probe(_probe_route_label(ctx.route))
    ctx.report_items = list(base_reports)
    probe_resp = InternalResponse(
        request_id=request_id,
        session_id=session_id,
        model=model,
        output_text=stream_window,
        raw=raw or {"stream": True},
        metadata={"tool_calls": tool_calls} if tool_calls else {},
    )
    await _run_response_pipeline(pipeline, probe_resp, ctx)
    semantic_interval = max(1, _STREAM_SEMANTIC_CHECK_INTERVAL)
    if (
        stream_window
        and settings.enable_semantic_module
        and (force_semantic or chunk_count % semantic_interval == 0)
    ):
        await _apply_semantic_review(ctx, stream_window, phase="response")
    return _stream_block_reason(ctx)


async def _execute_chat_stream_once(
    *,
    payload: dict[str, Any],
    request_headers: Mapping[str, str],
    request_path: str,
    boundary: dict | None,
    tenant_id: str = "default",
    forced_upstream_base: str | None = None,
) -> StreamingResponse | JSONResponse:
    req = await _run_payload_transform(to_internal_chat, payload)
    req.session_id = _derive_session_id(payload, req.request_id, request_headers)
    ctx = RequestContext(
        request_id=req.request_id,
        session_id=req.session_id,
        route=req.route,
        tenant_id=tenant_id,
    )
    ctx.redaction_whitelist_keys = _extract_redaction_whitelist_keys(request_headers)
    policy_engine.resolve(
        ctx, policy_name=payload.get("policy", settings.default_policy)
    )
    filter_mode = _apply_filter_mode(ctx, request_headers)
    passthrough_payload = (
        _build_chat_passthrough_payload(payload)
        if filter_mode == "passthrough"
        else payload
    )
    audit_once = execution_common.OnceSyncCall(
        "chat_stream_audit",
        lambda: _write_audit_event(ctx, boundary=boundary),
    )

    transport_or_response = await stream_transport.prepare_stream_transport(
        ctx=ctx,
        request_headers=request_headers,
        request_path=request_path,
        forced_upstream_base=forced_upstream_base,
        resolve_upstream_base=_resolve_upstream_base,
        build_upstream_url=_build_upstream_url,
        build_connect_urls_for_path=_build_connect_urls_for_path,
        build_forward_headers=_build_forward_headers,
        with_trace_forward_headers=_with_trace_forward_headers,
        invalid_upstream_response=lambda detail: _error_response(
            status_code=400,
            reason="invalid_upstream_base",
            detail=detail,
            ctx=ctx,
            boundary=boundary,
        ),
        invalid_upstream_logger=lambda request_id, detail: logger.warning(
            "invalid upstream base request_id=%s error=%s", request_id, detail
        ),
    )
    if isinstance(transport_or_response, JSONResponse):
        return transport_or_response

    transport = transport_or_response
    upstream_url = transport.upstream_url
    connect_urls = transport.connect_urls
    host_header = transport.host_header
    forward_headers = transport.forward_headers

    def _runtime_error_chunks(detail: str, reason: str) -> tuple[bytes, bytes]:
        return (
            _stream_error_sse_chunk(detail, code=reason),
            _stream_done_sse_chunk(),
        )

    def _internal_error_chunks(detail: str) -> tuple[bytes, bytes]:
        return (
            _stream_error_sse_chunk(detail, code="gateway_internal_error"),
            _stream_done_sse_chunk(),
        )

    async def _build_passthrough_response(
        prepared: stream_transport.PreparedStreamTransport,
    ) -> StreamingResponse | JSONResponse:
        return await _build_passthrough_stream_response(
            ctx=ctx,
            payload=passthrough_payload,
            upstream_url=prepared.upstream_url,
            forward_headers=prepared.forward_headers,
            connect_urls=prepared.connect_urls,
            host_header=prepared.host_header,
            boundary=boundary,
            log_label="chat stream",
        )

    async def _build_whitelist_response(
        prepared: stream_transport.PreparedStreamTransport,
    ) -> StreamingResponse | JSONResponse:
        ctx.enforcement_actions.append("upstream_whitelist:direct_allow")
        ctx.security_tags.add("upstream_whitelist_bypass")
        logger.info(
            "chat stream bypassed filters request_id=%s upstream=%s",
            ctx.request_id,
            safe_url_for_log(prepared.upstream_base),
        )
        opened_bypass = await _open_pinned_stream(
            url=prepared.upstream_url,
            payload=payload,
            headers=prepared.forward_headers,
            connect_urls=prepared.connect_urls,
            host_header=prepared.host_header,
            ctx=ctx,
            boundary=boundary,
        )
        if isinstance(opened_bypass, JSONResponse):
            return opened_bypass

        return stream_transport.build_bypass_stream_response(
            ctx=ctx,
            payload=payload,
            transport=prepared,
            audit=audit_once,
            build_streaming_response=_build_streaming_response,
            iter_forward_stream=lambda _prepared, _forward_payload: opened_bypass,
            stream_runtime_reason=_stream_runtime_reason,
            runtime_error_chunks=_runtime_error_chunks,
            internal_error_chunks=_internal_error_chunks,
            unexpected_failure_logger=lambda request_id: logger.exception(
                "chat stream unexpected failure request_id=%s", request_id
            ),
        )

    bypass_response = await stream_transport.maybe_build_bypass_stream_response(
        transport=transport,
        filter_mode=filter_mode,
        is_upstream_whitelisted=lambda base: _should_bypass_filters_for_whitelist(
            base, boundary
        ),
        build_passthrough_response=_build_passthrough_response,
        build_whitelist_response=_build_whitelist_response,
    )
    if bypass_response is not None:
        return bypass_response

    request_user_text = _request_user_text_for_excerpt(payload, req.route)
    debug_log_original("request_before_filters", request_user_text, max_len=180)

    pipeline = _get_pipeline()
    sanitized_req = await _run_request_pipeline(pipeline, req, ctx)
    base_reports = list(ctx.report_items)

    if ctx.request_disposition == "block":
        block_reason = (
            ctx.disposition_reasons[-1]
            if ctx.disposition_reasons
            else "request_blocked"
        )
        debug_log_original("request_blocked", request_user_text, reason=block_reason)
        reason, summary = _confirmation_reason_and_summary(
            ctx,
            phase=PHASE_REQUEST,
            source_text=request_user_text,
        )

        block_text = f"[AegisGate] {reason}: {summary}"
        ctx.enforcement_actions.append("auto_block:no_confirmation")

        def request_block_generator() -> Generator[bytes, None, None]:
            try:
                yield _stream_confirmation_sse_chunk(
                    ctx, req.model, req.route, block_text, None
                )
                yield _stream_done_sse_chunk()
            finally:
                audit_once()

        logger.info(
            "chat stream request blocked (no confirmation) request_id=%s",
            ctx.request_id,
        )
        return _build_streaming_response(request_block_generator())

    try:
        upstream_payload = await _run_payload_transform(
            _build_chat_upstream_payload,
            payload,
            sanitized_req.messages,
            request_id=ctx.request_id,
            session_id=ctx.session_id,
            route=ctx.route,
            whitelist_keys=ctx.redaction_whitelist_keys,
        )
    except ValueError as exc:
        if _is_payload_shape_violation_error(exc):
            return _payload_shape_violation_response(
                exc=exc,
                ctx=ctx,
                boundary=boundary,
            )
        raise

    opened = await _open_pinned_stream(
        url=upstream_url,
        payload=upstream_payload,
        headers=forward_headers,
        connect_urls=connect_urls,
        host_header=host_header,
        ctx=ctx,
        boundary=boundary,
    )
    if isinstance(opened, JSONResponse):
        return opened

    async def guarded_generator() -> AsyncGenerator[bytes, None]:
        stream_state = StreamProbeState(max_window_chars=_STREAM_WINDOW_MAX_CHARS)
        stream_window = stream_state.window
        pending_frames = stream_state.pending_frames
        chunk_count = stream_state.chunk_count
        emitted_content_chunks = 0
        last_probed_chunk = stream_state.last_probed_chunk
        saw_tool_call_chunk = False
        accumulated_tool_calls: dict[tuple[int, int], dict[str, Any]] = {}
        saw_terminal_chunk = False
        saw_done = False
        last_finish_reason = ""
        stream_end_reason = "upstream_eof_no_done"
        blocked_reason: str | None = None
        try:
            async for line in _iter_sse_frames(opened):
                payload_text = _extract_sse_data_payload_from_chunk(line)
                if payload_text is None:
                    if blocked_reason:
                        continue
                    yield line
                    continue

                if payload_text == "[DONE]":
                    saw_done = True
                    stream_end_reason = "upstream_done"
                    if not blocked_reason and _needs_final_stream_probe(
                        chunk_count=chunk_count,
                        last_probed_chunk=last_probed_chunk,
                    ):
                        decision = await _run_stream_response_probe(
                            ctx=ctx,
                            pipeline=pipeline,
                            request_id=req.request_id,
                            session_id=req.session_id,
                            model=req.model,
                            base_reports=base_reports,
                            stream_window=stream_window,
                            chunk_count=chunk_count,
                            force_semantic=True,
                        )
                        stream_state.mark_probed()
                        last_probed_chunk = stream_state.last_probed_chunk
                        if decision:
                            blocked_reason = decision
                            logger.info(
                                "chat stream final tail block request_id=%s reason=%s chunk_count=%s cached_chars=%s",
                                ctx.request_id,
                                blocked_reason,
                                chunk_count,
                                len(stream_window),
                            )
                            debug_log_original(
                                "response_stream_blocked",
                                stream_window,
                                reason=blocked_reason,
                            )
                            if blocked_reason not in ctx.disposition_reasons:
                                ctx.disposition_reasons.append(blocked_reason)
                            ctx.response_disposition = "sanitize"
                            ctx.enforcement_actions.append(
                                "auto_sanitize:stream_buffered_patch"
                            )
                            stream_end_reason = "policy_auto_sanitize_buffered"
                    if blocked_reason:
                        break
                    while pending_frames:
                        emitted_content_chunks += 1
                        yield pending_frames.pop(0)
                    yield line
                    break

                finish_reason = _extract_chat_stream_finish_reason(payload_text)
                if finish_reason:
                    saw_terminal_chunk = True
                    last_finish_reason = finish_reason

                chunk_text = _extract_stream_text_from_event(payload_text)
                tool_calls = _extract_stream_tool_calls(payload_text, route=req.route)
                is_content_event = bool(chunk_text or tool_calls)

                if chunk_text:
                    stream_window = stream_state.append_content(chunk_text)
                    chunk_count = stream_state.chunk_count

                if tool_calls:
                    saw_tool_call_chunk = True
                    # Scan the joined arguments, not this delta's fragment.
                    # Re-read the chunk so each choice keeps its own tool index.
                    tool_calls = _merge_chat_stream_tool_call_arguments(
                        accumulated_tool_calls, payload_text
                    )

                if is_content_event:
                    stream_state.hold(line)

                should_probe = bool(tool_calls) or bool(
                    chunk_text
                    and (
                        chunk_count <= settings.stream_scan_interval_chunks
                        or chunk_count % settings.stream_scan_interval_chunks == 0
                    )
                )
                if should_probe:
                    decision = await _run_stream_response_probe(
                        ctx=ctx,
                        pipeline=pipeline,
                        request_id=req.request_id,
                        session_id=req.session_id,
                        model=req.model,
                        base_reports=base_reports,
                        stream_window=stream_window,
                        chunk_count=chunk_count,
                        tool_calls=tool_calls,
                    )
                    stream_state.mark_probed()
                    last_probed_chunk = stream_state.last_probed_chunk
                    if decision:
                        blocked_reason = decision
                        logger.info(
                            "chat stream block decision request_id=%s reason=%s risk_score=%.4f threshold=%.4f response_disposition=%s requires_human_review=%s security_tags=%s disposition_reasons=%s chunk_count=%s cached_chars=%s",
                            ctx.request_id,
                            blocked_reason,
                            float(ctx.risk_score),
                            float(ctx.risk_threshold),
                            ctx.response_disposition,
                            bool(ctx.requires_human_review),
                            sorted(ctx.security_tags),
                            list(ctx.disposition_reasons),
                            chunk_count,
                            len(stream_window),
                        )
                        debug_log_original(
                            "response_stream_blocked",
                            stream_window,
                            reason=blocked_reason,
                        )
                        if blocked_reason not in ctx.disposition_reasons:
                            ctx.disposition_reasons.append(blocked_reason)

                        ctx.response_disposition = "sanitize"
                        ctx.enforcement_actions.append(
                            "auto_sanitize:stream_buffered_patch"
                        )
                        stream_end_reason = "policy_auto_sanitize_buffered"
                        break

                if blocked_reason:
                    continue

                if is_content_event:
                    while len(pending_frames) > _resolve_holdback(settings.stream_scan_interval_chunks):
                        emitted_content_chunks += 1
                        yield pending_frames.pop(0)
                    continue

                if not blocked_reason and _needs_final_stream_probe(
                    chunk_count=chunk_count,
                    last_probed_chunk=last_probed_chunk,
                ):
                    decision = await _run_stream_response_probe(
                        ctx=ctx,
                        pipeline=pipeline,
                        request_id=req.request_id,
                        session_id=req.session_id,
                        model=req.model,
                        base_reports=base_reports,
                        stream_window=stream_window,
                        chunk_count=chunk_count,
                        force_semantic=True,
                    )
                    last_probed_chunk = chunk_count
                    if decision:
                        blocked_reason = decision
                        if blocked_reason not in ctx.disposition_reasons:
                            ctx.disposition_reasons.append(blocked_reason)
                        ctx.response_disposition = "sanitize"
                        ctx.enforcement_actions.append(
                            "auto_sanitize:stream_buffered_patch"
                        )
                        stream_end_reason = "policy_auto_sanitize_buffered"
                        break

                while pending_frames:
                    emitted_content_chunks += 1
                    yield pending_frames.pop(0)
                yield line

            if blocked_reason:
                _maybe_log_dangerous_response_sample(
                    ctx,
                    stream_window,
                    route=req.route,
                    model=req.model,
                    source="chat_stream_buffered_patch",
                    log_key="chat_stream_buffered_patch",
                )
                logger.info(
                    "chat stream auto-sanitized (buffered) request_id=%s reason=%s",
                    ctx.request_id,
                    blocked_reason,
                )
                sanitized_window = (
                    _build_sanitized_full_response(ctx, source_text=stream_window)
                    if stream_window
                    else ""
                )
                info_log_sanitized(
                    "chat_stream_sanitized",
                    sanitized_window,
                    request_id=ctx.request_id,
                    reason=blocked_reason,
                )
                while pending_frames:
                    yield _sanitize_stream_event_line(
                        pending_frames.pop(0), route=req.route, ctx=ctx
                    )
                yield _stream_done_sse_chunk()
                stream_end_reason = "policy_auto_sanitize"
            if not saw_done and stream_end_reason == "upstream_eof_no_done":
                if _needs_final_stream_probe(
                    chunk_count=chunk_count,
                    last_probed_chunk=last_probed_chunk,
                ):
                    decision = await _run_stream_response_probe(
                        ctx=ctx,
                        pipeline=pipeline,
                        request_id=req.request_id,
                        session_id=req.session_id,
                        model=req.model,
                        base_reports=base_reports,
                        stream_window=stream_window,
                        chunk_count=chunk_count,
                        force_semantic=True,
                    )
                    last_probed_chunk = chunk_count
                    if decision:
                        blocked_reason = decision
                        if blocked_reason not in ctx.disposition_reasons:
                            ctx.disposition_reasons.append(blocked_reason)
                        ctx.response_disposition = "sanitize"
                        ctx.enforcement_actions.append(
                            "auto_sanitize:stream_buffered_patch"
                        )
                        _maybe_log_dangerous_response_sample(
                            ctx,
                            stream_window,
                            route=req.route,
                            model=req.model,
                            source="chat_stream_buffered_patch",
                            log_key="chat_stream_buffered_patch",
                        )
                        sanitized_window = (
                            _build_sanitized_full_response(
                                ctx, source_text=stream_window
                            )
                            if stream_window
                            else ""
                        )
                        info_log_sanitized(
                            "chat_stream_sanitized",
                            sanitized_window,
                            request_id=ctx.request_id,
                            reason=blocked_reason,
                        )
                        while pending_frames:
                            yield _sanitize_stream_event_line(
                                pending_frames.pop(0), route=req.route, ctx=ctx
                            )
                        yield _stream_done_sse_chunk()
                        stream_end_reason = "policy_auto_sanitize"
                        return
                pending_had_content = bool(pending_frames)
                while pending_frames:
                    emitted_content_chunks += 1
                    yield pending_frames.pop(0)
                if saw_terminal_chunk:
                    yield _stream_done_sse_chunk()
                    stream_end_reason = f"terminal_chunk_no_done_recovered:{last_finish_reason or 'terminal_chunk'}"
                elif saw_tool_call_chunk:
                    ctx.enforcement_actions.append("upstream:upstream_eof_no_done")
                    logger.warning(
                        "chat stream upstream closed without DONE request_id=%s chunk_count=%s cached_chars=%s inject_done=true finalize_tool_calls=true",
                        ctx.request_id,
                        chunk_count,
                        len(stream_window),
                    )
                    for chunk in _iter_chat_stream_finalize(
                        request_id=req.request_id,
                        model=req.model,
                        finish_reason="tool_calls",
                        aegisgate_meta={
                            "action": "allow",
                            "warning": "upstream_eof_no_done",
                            "recovered": True,
                        },
                    ):
                        yield chunk
                    stream_end_reason = "upstream_eof_no_done_recovered"
                else:
                    ctx.enforcement_actions.append("upstream:upstream_eof_no_done")
                    replay_text = _eof_recovery_replay_text(
                        cached_text=stream_window,
                        content_already_sent=pending_had_content
                        or emitted_content_chunks > 0,
                    )
                    logger.warning(
                        "chat stream upstream closed without DONE request_id=%s chunk_count=%s cached_chars=%s inject_done=true recovery_chars=%s",
                        ctx.request_id,
                        chunk_count,
                        len(stream_window),
                        len(replay_text),
                    )
                    payload = {
                        "id": req.request_id,
                        "object": "chat.completion.chunk",
                        "model": req.model,
                        "choices": [
                            {
                                "index": 0,
                                "delta": {"role": "assistant", "content": replay_text},
                                "finish_reason": "stop",
                            }
                        ],
                        "aegisgate": {
                            "action": "allow",
                            "warning": "upstream_eof_no_done",
                            "recovered": True,
                        },
                    }
                    yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n".encode(
                        "utf-8"
                    )
                    yield _stream_done_sse_chunk()
                    stream_end_reason = "upstream_eof_no_done_recovered"
        except RuntimeError as exc:
            detail = str(exc)
            reason = _stream_runtime_reason(detail)
            ctx.response_disposition = "block"
            ctx.disposition_reasons.append(reason)
            ctx.enforcement_actions.append(f"upstream:{reason}")
            stream_end_reason = f"error:{reason}"
            logger.error(
                "chat stream upstream failure request_id=%s error=%s",
                ctx.request_id,
                detail,
            )
            yield _stream_error_sse_chunk(detail, code=reason)
            yield _stream_done_sse_chunk()
        except Exception:  # pragma: no cover - fail-safe
            detail = "gateway_internal_error"
            ctx.response_disposition = "block"
            ctx.disposition_reasons.append("gateway_internal_error")
            ctx.enforcement_actions.append("upstream:gateway_internal_error")
            stream_end_reason = "error:gateway_internal_error"
            logger.exception(
                "chat stream unexpected failure request_id=%s", ctx.request_id
            )
            yield _stream_error_sse_chunk(detail, code="gateway_internal_error")
            yield _stream_done_sse_chunk()
        finally:
            logger.info(
                "chat stream finished request_id=%s reason=%s saw_done=%s chunk_count=%s cached_chars=%s",
                ctx.request_id,
                stream_end_reason,
                saw_done,
                chunk_count,
                len(stream_window),
            )
            audit_once()
            # RestorationFilter keeps the mapping alive across probes now, so
            # the stream is what releases it.
            ctx.redaction_mapping.clear()

    return stream_transport.handoff_guarded_generator(
        guarded_generator(),
        build_streaming_response=_build_streaming_response,
    )


async def _execute_responses_stream_once(
    *,
    payload: dict[str, Any],
    request_headers: Mapping[str, str],
    request_path: str,
    boundary: dict | None,
    tenant_id: str = "default",
    forced_upstream_base: str | None = None,
) -> StreamingResponse | JSONResponse:
    req = await _run_payload_transform(to_internal_responses, payload)
    req.session_id = _derive_session_id(payload, req.request_id, request_headers)
    ctx = RequestContext(
        request_id=req.request_id,
        session_id=req.session_id,
        route=req.route,
        tenant_id=tenant_id,
    )
    ctx.redaction_whitelist_keys = _extract_redaction_whitelist_keys(request_headers)
    policy_engine.resolve(
        ctx, policy_name=payload.get("policy", settings.default_policy)
    )
    filter_mode = _apply_filter_mode(ctx, request_headers)
    passthrough_payload = (
        _build_responses_passthrough_payload(
            payload,
            tenant_id=ctx.tenant_id,
            request_headers=request_headers,
        )
        if filter_mode == "passthrough"
        else payload
    )
    audit_once = execution_common.OnceSyncCall(
        "responses_stream_audit",
        lambda: _write_audit_event(ctx, boundary=boundary),
    )

    transport_or_response = await stream_transport.prepare_stream_transport(
        ctx=ctx,
        request_headers=request_headers,
        request_path=request_path,
        forced_upstream_base=forced_upstream_base,
        resolve_upstream_base=_resolve_upstream_base,
        build_upstream_url=_build_upstream_url,
        build_connect_urls_for_path=_build_connect_urls_for_path,
        build_forward_headers=_build_forward_headers,
        with_trace_forward_headers=_with_trace_forward_headers,
        invalid_upstream_response=lambda detail: _error_response(
            status_code=400,
            reason="invalid_upstream_base",
            detail=detail,
            ctx=ctx,
            boundary=boundary,
        ),
        invalid_upstream_logger=lambda request_id, detail: logger.warning(
            "invalid upstream base request_id=%s error=%s", request_id, detail
        ),
    )
    if isinstance(transport_or_response, JSONResponse):
        return transport_or_response

    transport = transport_or_response
    upstream_url = transport.upstream_url
    connect_urls = transport.connect_urls
    host_header = transport.host_header
    forward_headers = transport.forward_headers

    def _runtime_error_chunks(detail: str, reason: str) -> tuple[bytes, bytes]:
        return (
            _stream_error_sse_chunk(detail, code=reason),
            _stream_done_sse_chunk(),
        )

    def _internal_error_chunks(detail: str) -> tuple[bytes, bytes]:
        return (
            _stream_error_sse_chunk(detail, code="gateway_internal_error"),
            _stream_done_sse_chunk(),
        )

    async def _build_passthrough_response(
        prepared: stream_transport.PreparedStreamTransport,
    ) -> StreamingResponse | JSONResponse:
        return await _build_passthrough_stream_response(
            ctx=ctx,
            payload=passthrough_payload,
            upstream_url=prepared.upstream_url,
            forward_headers=prepared.forward_headers,
            connect_urls=prepared.connect_urls,
            host_header=prepared.host_header,
            boundary=boundary,
            log_label="responses stream",
        )

    async def _build_whitelist_response(
        prepared: stream_transport.PreparedStreamTransport,
    ) -> StreamingResponse | JSONResponse:
        ctx.enforcement_actions.append("upstream_whitelist:direct_allow")
        ctx.security_tags.add("upstream_whitelist_bypass")
        logger.info(
            "responses stream bypassed filters request_id=%s upstream=%s",
            ctx.request_id,
            safe_url_for_log(prepared.upstream_base),
        )
        opened_bypass = await _open_pinned_stream(
            url=prepared.upstream_url,
            payload=payload,
            headers=prepared.forward_headers,
            connect_urls=prepared.connect_urls,
            host_header=prepared.host_header,
            ctx=ctx,
            boundary=boundary,
        )
        if isinstance(opened_bypass, JSONResponse):
            return opened_bypass

        return stream_transport.build_bypass_stream_response(
            ctx=ctx,
            payload=payload,
            transport=prepared,
            audit=audit_once,
            build_streaming_response=_build_streaming_response,
            iter_forward_stream=lambda _prepared, _forward_payload: opened_bypass,
            stream_runtime_reason=_stream_runtime_reason,
            runtime_error_chunks=_runtime_error_chunks,
            internal_error_chunks=_internal_error_chunks,
            unexpected_failure_logger=lambda request_id: logger.exception(
                "responses stream unexpected failure request_id=%s", request_id
            ),
        )

    bypass_response = await stream_transport.maybe_build_bypass_stream_response(
        transport=transport,
        filter_mode=filter_mode,
        is_upstream_whitelisted=lambda base: _should_bypass_filters_for_whitelist(
            base, boundary
        ),
        build_passthrough_response=_build_passthrough_response,
        build_whitelist_response=_build_whitelist_response,
    )
    if bypass_response is not None:
        return bypass_response

    request_user_text = _request_user_text_for_excerpt(payload, req.route)
    debug_log_original("request_before_filters", request_user_text, max_len=180)

    pipeline = _get_pipeline()
    sanitized_req = await _run_request_pipeline(pipeline, req, ctx)
    base_reports = list(ctx.report_items)

    if ctx.request_disposition == "block":
        block_reason = (
            ctx.disposition_reasons[-1]
            if ctx.disposition_reasons
            else "request_blocked"
        )
        debug_log_original("request_blocked", request_user_text, reason=block_reason)
        reason, summary = _confirmation_reason_and_summary(
            ctx,
            phase=PHASE_REQUEST,
            source_text=request_user_text,
        )

        block_text = f"[AegisGate] {reason}: {summary}"
        ctx.enforcement_actions.append("auto_block:no_confirmation")

        def request_block_generator() -> Generator[bytes, None, None]:
            try:
                yield _stream_confirmation_sse_chunk(
                    ctx, req.model, req.route, block_text, None
                )
                yield _stream_done_sse_chunk()
            finally:
                audit_once()

        logger.info(
            "responses stream request blocked (no confirmation) request_id=%s",
            ctx.request_id,
        )
        return _build_streaming_response(request_block_generator())

    try:
        upstream_payload = await _run_payload_transform(
            _build_responses_upstream_payload,
            payload,
            sanitized_req.messages,
            request_id=ctx.request_id,
            session_id=ctx.session_id,
            route=ctx.route,
            whitelist_keys=ctx.redaction_whitelist_keys,
            tenant_id=ctx.tenant_id,
            request_headers=request_headers,
        )
    except ValueError as exc:
        if _is_payload_shape_violation_error(exc):
            return _payload_shape_violation_response(
                exc=exc,
                ctx=ctx,
                boundary=boundary,
            )
        raise
    _input_items = upstream_payload.get("input")
    _input_count = len(_input_items) if isinstance(_input_items, list) else 0
    _payload_bytes = len(
        json.dumps(upstream_payload, ensure_ascii=False).encode("utf-8")
    )
    logger.info(
        "responses upstream forward request_id=%s model=%s input_items=%d payload_bytes=%d",
        ctx.request_id,
        upstream_payload.get("model", "?"),
        _input_count,
        _payload_bytes,
    )

    opened = await _open_pinned_stream(
        url=upstream_url,
        payload=upstream_payload,
        headers=forward_headers,
        connect_urls=connect_urls,
        host_header=host_header,
        ctx=ctx,
        boundary=boundary,
    )
    if isinstance(opened, JSONResponse):
        return opened

    async def guarded_generator() -> AsyncGenerator[bytes, None]:
        stream_window = ""
        pending_frames: list[bytes] = []
        chunk_count = 0
        emitted_content_chunks = 0
        last_probed_chunk = 0
        saw_any_data_event = False
        saw_terminal_event = False
        saw_done = False
        stream_end_reason = "upstream_eof_no_done"
        blocked_reason: str | None = None
        last_terminal_event_type = ""
        failure_terminal_logged = False
        terminal_no_text_logged = False
        try:
            async for line in _iter_sse_frames(opened):
                payload_text = _extract_sse_data_payload_from_chunk(line)
                if payload_text is None:
                    if blocked_reason:
                        continue
                    yield line
                    continue

                if payload_text == "[DONE]":
                    saw_done = True
                    stream_end_reason = "upstream_done"
                    if not blocked_reason and _needs_final_stream_probe(
                        chunk_count=chunk_count,
                        last_probed_chunk=last_probed_chunk,
                    ):
                        decision = await _run_stream_response_probe(
                            ctx=ctx,
                            pipeline=pipeline,
                            request_id=req.request_id,
                            session_id=req.session_id,
                            model=req.model,
                            base_reports=base_reports,
                            stream_window=stream_window,
                            chunk_count=chunk_count,
                            force_semantic=True,
                        )
                        last_probed_chunk = chunk_count
                        if decision:
                            blocked_reason = decision
                            logger.info(
                                "responses stream final tail block request_id=%s reason=%s chunk_count=%s cached_chars=%s",
                                ctx.request_id,
                                blocked_reason,
                                chunk_count,
                                len(stream_window),
                            )
                            if blocked_reason not in ctx.disposition_reasons:
                                ctx.disposition_reasons.append(blocked_reason)
                    if blocked_reason:
                        break
                    while pending_frames:
                        emitted_content_chunks += 1
                        yield pending_frames.pop(0)
                    yield line
                    break

                saw_any_data_event = True
                event_type = _extract_stream_event_type(payload_text)
                if _should_log_responses_stream_event(event_type):
                    logger.debug(
                        "responses stream event request_id=%s type=%s bytes=%d",
                        ctx.request_id,
                        event_type,
                        len(payload_text),
                    )
                if event_type in {"response.completed", "response.failed", "error"}:
                    saw_terminal_event = True
                    last_terminal_event_type = event_type
                    _has_non_text_output = (
                        '"function_call"' in payload_text
                        or '"reasoning"' in payload_text
                    )
                    if (
                        event_type in {"response.failed", "error"}
                        and not failure_terminal_logged
                    ):
                        logger.debug(
                            "responses stream terminal_event request_id=%s event_type=%s chunk_count=%s cached_chars=%s non_text_output=%s payload_bytes=%s",
                            ctx.request_id,
                            event_type,
                            chunk_count,
                            len(stream_window),
                            _has_non_text_output,
                            len(payload_text),
                        )
                        failure_terminal_logged = True
                    if (
                        chunk_count <= 0
                        and not _has_non_text_output
                        and not terminal_no_text_logged
                    ):
                        logger.warning(
                            "responses stream terminal_event with no text_delta request_id=%s event_type=%s payload_bytes=%s",
                            ctx.request_id,
                            event_type,
                            len(payload_text),
                        )
                        terminal_no_text_logged = True

                chunk_text = _extract_stream_text_from_event(payload_text)
                tool_calls = _extract_stream_tool_calls(payload_text, route=req.route)
                is_content_event = bool(chunk_text or tool_calls)
                if chunk_text:
                    stream_window = _trim_stream_window(stream_window, chunk_text)
                    chunk_count += 1

                if is_content_event:
                    pending_frames.append(line)

                should_probe = (not blocked_reason) and bool(
                    tool_calls
                    or (
                        chunk_text
                        and (
                            chunk_count <= settings.stream_scan_interval_chunks
                            or chunk_count % settings.stream_scan_interval_chunks == 0
                        )
                    )
                )
                if should_probe:
                    decision = await _run_stream_response_probe(
                        ctx=ctx,
                        pipeline=pipeline,
                        request_id=req.request_id,
                        session_id=req.session_id,
                        model=req.model,
                        base_reports=base_reports,
                        stream_window=stream_window,
                        chunk_count=chunk_count,
                        tool_calls=tool_calls,
                    )
                    last_probed_chunk = chunk_count
                    if decision:
                        blocked_reason = decision
                        logger.info(
                            "responses stream block decision request_id=%s reason=%s risk_score=%.4f threshold=%.4f response_disposition=%s requires_human_review=%s security_tags=%s disposition_reasons=%s chunk_count=%s cached_chars=%s",
                            ctx.request_id,
                            blocked_reason,
                            float(ctx.risk_score),
                            float(ctx.risk_threshold),
                            ctx.response_disposition,
                            bool(ctx.requires_human_review),
                            sorted(ctx.security_tags),
                            list(ctx.disposition_reasons),
                            chunk_count,
                            len(stream_window),
                        )
                        debug_log_original(
                            "response_stream_blocked",
                            stream_window,
                            reason=blocked_reason,
                        )
                        if blocked_reason not in ctx.disposition_reasons:
                            ctx.disposition_reasons.append(blocked_reason)

                        stream_end_reason = "policy_auto_sanitize_buffered"
                        # Break immediately so the client does not stall
                        # waiting for the upstream to finish generating.
                        # The cached content up to this point is sufficient
                        # for both sanitization and confirmation storage.
                        break

                if blocked_reason:
                    continue

                if is_content_event:
                    while len(pending_frames) > _resolve_holdback(settings.stream_scan_interval_chunks):
                        emitted_content_chunks += 1
                        yield pending_frames.pop(0)
                    continue

                if not blocked_reason and _needs_final_stream_probe(
                    chunk_count=chunk_count,
                    last_probed_chunk=last_probed_chunk,
                ):
                    decision = await _run_stream_response_probe(
                        ctx=ctx,
                        pipeline=pipeline,
                        request_id=req.request_id,
                        session_id=req.session_id,
                        model=req.model,
                        base_reports=base_reports,
                        stream_window=stream_window,
                        chunk_count=chunk_count,
                        force_semantic=True,
                    )
                    last_probed_chunk = chunk_count
                    if decision:
                        blocked_reason = decision
                        if blocked_reason not in ctx.disposition_reasons:
                            ctx.disposition_reasons.append(blocked_reason)
                        ctx.response_disposition = "sanitize"
                        ctx.enforcement_actions.append(
                            "auto_sanitize:stream_buffered_patch"
                        )
                        stream_end_reason = "policy_auto_sanitize_buffered"
                        break

                while pending_frames:
                    emitted_content_chunks += 1
                    yield pending_frames.pop(0)
                yield line
            if blocked_reason:
                ctx.response_disposition = "sanitize"
                ctx.enforcement_actions.append("auto_sanitize:stream_buffered_patch")
                _maybe_log_dangerous_response_sample(
                    ctx,
                    stream_window,
                    route=req.route,
                    model=req.model,
                    source="responses_stream_buffered_patch",
                    log_key="responses_stream_buffered_patch",
                )
                logger.info(
                    "responses stream auto-sanitized (buffered) request_id=%s reason=%s",
                    ctx.request_id,
                    blocked_reason,
                )
                sanitized_window = (
                    _build_sanitized_full_response(ctx, source_text=stream_window)
                    if stream_window
                    else ""
                )
                info_log_sanitized(
                    "responses_stream_sanitized",
                    sanitized_window,
                    request_id=ctx.request_id,
                    reason=blocked_reason,
                )
                while pending_frames:
                    yield _sanitize_stream_event_line(
                        pending_frames.pop(0), route=req.route, ctx=ctx
                    )
                yield _stream_done_sse_chunk()
                stream_end_reason = "policy_auto_sanitize"
            elif not saw_done and stream_end_reason == "upstream_eof_no_done":
                if _needs_final_stream_probe(
                    chunk_count=chunk_count,
                    last_probed_chunk=last_probed_chunk,
                ):
                    decision = await _run_stream_response_probe(
                        ctx=ctx,
                        pipeline=pipeline,
                        request_id=req.request_id,
                        session_id=req.session_id,
                        model=req.model,
                        base_reports=base_reports,
                        stream_window=stream_window,
                        chunk_count=chunk_count,
                        force_semantic=True,
                    )
                    last_probed_chunk = chunk_count
                    if decision:
                        blocked_reason = decision
                        if blocked_reason not in ctx.disposition_reasons:
                            ctx.disposition_reasons.append(blocked_reason)
                if blocked_reason:
                    ctx.response_disposition = "sanitize"
                    ctx.enforcement_actions.append(
                        "auto_sanitize:stream_buffered_patch"
                    )
                    _maybe_log_dangerous_response_sample(
                        ctx,
                        stream_window,
                        route=req.route,
                        model=req.model,
                        source="responses_stream_buffered_patch",
                        log_key="responses_stream_buffered_patch",
                    )
                    logger.info(
                        "responses stream auto-sanitized (final tail) request_id=%s reason=%s",
                        ctx.request_id,
                        blocked_reason,
                    )
                    sanitized_window = (
                        _build_sanitized_full_response(
                            ctx, source_text=stream_window
                        )
                        if stream_window
                        else ""
                    )
                    info_log_sanitized(
                        "responses_stream_sanitized",
                        sanitized_window,
                        request_id=ctx.request_id,
                        reason=blocked_reason,
                    )
                    while pending_frames:
                        yield _sanitize_stream_event_line(
                            pending_frames.pop(0), route=req.route, ctx=ctx
                        )
                    yield _stream_done_sse_chunk()
                    stream_end_reason = "policy_auto_sanitize"
                    return
                pending_had_content = bool(pending_frames)
                while pending_frames:
                    emitted_content_chunks += 1
                    yield pending_frames.pop(0)
                if saw_terminal_event:
                    terminal_event_reason = last_terminal_event_type or "terminal_event"
                    ctx.enforcement_actions.append(f"upstream:{terminal_event_reason}")
                    yield _stream_done_sse_chunk()
                    stream_end_reason = (
                        f"terminal_event_no_done_recovered:{terminal_event_reason}"
                    )
                elif chunk_count <= 0 and not saw_any_data_event:
                    ctx.enforcement_actions.append("upstream:upstream_eof_no_done")
                    recovery_meta = {
                        "action": "allow",
                        "warning": "upstream_eof_no_done",
                        "recovered": True,
                    }
                    replay_text = _eof_recovery_replay_text(
                        cached_text="",
                        content_already_sent=pending_had_content
                        or emitted_content_chunks > 0,
                    )
                    logger.warning(
                        "responses stream upstream closed without DONE request_id=%s chunk_count=%s cached_chars=%s inject_done=true replay_notice=true",
                        ctx.request_id,
                        chunk_count,
                        len(stream_window),
                    )
                    for chunk in _iter_responses_text_stream_replay(
                        request_id=req.request_id,
                        model=req.model,
                        replay_text=replay_text,
                        aegisgate_meta=recovery_meta,
                    ):
                        yield chunk
                    stream_end_reason = "upstream_eof_no_done_recovered"
                else:
                    ctx.enforcement_actions.append("upstream:upstream_eof_no_done")
                    recovery_meta = {
                        "action": "allow",
                        "warning": "upstream_eof_no_done",
                        "recovered": True,
                    }
                    logger.warning(
                        "responses stream upstream closed without DONE request_id=%s chunk_count=%s cached_chars=%s inject_done=true finalize_only=true",
                        ctx.request_id,
                        chunk_count,
                        len(stream_window),
                    )
                    for chunk in _iter_responses_stream_finalize(
                        request_id=req.request_id,
                        model=req.model,
                        aegisgate_meta=recovery_meta,
                    ):
                        yield chunk
                    stream_end_reason = "upstream_eof_no_done_recovered"
        except RuntimeError as exc:
            detail = str(exc)
            reason = _stream_runtime_reason(detail)
            ctx.response_disposition = "block"
            ctx.disposition_reasons.append(reason)
            ctx.enforcement_actions.append(f"upstream:{reason}")
            stream_end_reason = f"error:{reason}"
            logger.error(
                "responses stream upstream failure request_id=%s error=%s",
                ctx.request_id,
                detail,
            )
            yield _stream_error_sse_chunk(detail, code=reason)
            yield _stream_done_sse_chunk()
        except Exception:  # pragma: no cover - fail-safe
            detail = "gateway_internal_error"
            ctx.response_disposition = "block"
            ctx.disposition_reasons.append("gateway_internal_error")
            ctx.enforcement_actions.append("upstream:gateway_internal_error")
            stream_end_reason = "error:gateway_internal_error"
            logger.exception(
                "responses stream unexpected failure request_id=%s", ctx.request_id
            )
            yield _stream_error_sse_chunk(detail, code="gateway_internal_error")
            yield _stream_done_sse_chunk()
        finally:
            logger.info(
                "responses stream finished request_id=%s reason=%s saw_done=%s chunk_count=%s cached_chars=%s",
                ctx.request_id,
                stream_end_reason,
                saw_done,
                chunk_count,
                len(stream_window),
            )
            audit_once()
            # RestorationFilter keeps the mapping alive across probes now, so
            # the stream is what releases it.
            ctx.redaction_mapping.clear()

    return stream_transport.handoff_guarded_generator(
        guarded_generator(),
        build_streaming_response=_build_streaming_response,
    )


async def _execute_chat_once(
    *,
    payload: dict[str, Any],
    request_headers: Mapping[str, str],
    request_path: str,
    boundary: dict | None,
    tenant_id: str = "default",
    skip_confirmation: bool = False,
    forced_upstream_base: str | None = None,
) -> dict | JSONResponse:
    req = await _run_payload_transform(to_internal_chat, payload)
    req.session_id = _derive_session_id(payload, req.request_id, request_headers)
    ctx = RequestContext(
        request_id=req.request_id,
        session_id=req.session_id,
        route=req.route,
        tenant_id=tenant_id,
    )
    ctx.redaction_whitelist_keys = _extract_redaction_whitelist_keys(request_headers)
    policy_engine.resolve(
        ctx, policy_name=payload.get("policy", settings.default_policy)
    )
    filter_mode = _apply_filter_mode(ctx, request_headers)
    passthrough_payload = (
        _build_chat_passthrough_payload(payload)
        if filter_mode == "passthrough"
        else payload
    )

    connect_bases: tuple[str, ...] = ()
    host_header = ""
    try:
        if forced_upstream_base:
            upstream_base = forced_upstream_base
        else:
            upstream_base, connect_bases, host_header = await _resolve_upstream_base(
                request_headers
            )
        upstream_url = _build_upstream_url(request_path, upstream_base)
        connect_urls = _build_connect_urls_for_path(request_path, connect_bases)
    except ValueError as exc:
        logger.warning(
            "invalid upstream base request_id=%s error=%s", ctx.request_id, exc
        )
        return _error_response(
            status_code=400,
            reason="invalid_upstream_base",
            detail=str(exc),
            ctx=ctx,
            boundary=boundary,
        )

    forward_headers = _with_trace_forward_headers(
        _build_forward_headers(request_headers), ctx.request_id
    )

    if filter_mode == "passthrough":
        return await _forward_json_passthrough(
            ctx=ctx,
            payload=passthrough_payload,
            upstream_url=upstream_url,
            forward_headers=forward_headers,
            connect_urls=connect_urls,
            host_header=host_header,
            boundary=boundary,
            on_success=lambda upstream_body: passthrough_chat_response(
                upstream_body,
                request_id=req.request_id,
                session_id=req.session_id,
                model=req.model,
            ),
            log_label="chat completion",
        )

    if _should_bypass_filters_for_whitelist(upstream_base, boundary):
        try:
            status_code, upstream_body = await _forward_json_with_pinning(
                url=upstream_url,
                payload=payload,
                headers=forward_headers,
                connect_urls=connect_urls,
                host_header=host_header,
            )
        except RuntimeError as exc:
            logger.error(
                "upstream unreachable request_id=%s error=%s", ctx.request_id, exc
            )
            return _error_response(
                status_code=502,
                reason="upstream_unreachable",
                detail=str(exc),
                ctx=ctx,
                boundary=boundary,
            )

        if status_code >= 400:
            detail = _safe_error_detail(upstream_body)
            logger.warning(
                "upstream http error request_id=%s status=%s detail=%s",
                ctx.request_id,
                status_code,
                detail,
            )
            return _error_response(
                status_code=status_code,
                reason="upstream_http_error",
                detail=detail,
                ctx=ctx,
                boundary=boundary,
            )

        ctx.enforcement_actions.append("upstream_whitelist:direct_allow")
        ctx.security_tags.add("upstream_whitelist_bypass")
        _write_audit_event(ctx, boundary=boundary)
        logger.info(
            "chat completion bypassed filters request_id=%s upstream=%s",
            ctx.request_id,
            safe_url_for_log(upstream_base),
        )
        return passthrough_chat_response(
            upstream_body,
            request_id=req.request_id,
            session_id=req.session_id,
            model=req.model,
        )

    # User already approved (yes): skip request-side filtering and forward directly, so the same
    # content is not blocked a second time
    pipeline = _get_pipeline()
    audit_once = execution_common.OnceSyncCall(
        "chat_once_audit",
        lambda: _write_audit_event(ctx, boundary=boundary),
    )

    async def request_stage():
        if forced_upstream_base and skip_confirmation:
            try:
                upstream_payload = await _run_payload_transform(
                    _build_chat_upstream_payload,
                    payload,
                    req.messages,
                    request_id=ctx.request_id,
                    session_id=ctx.session_id,
                    route=ctx.route,
                    whitelist_keys=ctx.redaction_whitelist_keys,
                )
            except ValueError as exc:
                if _is_payload_shape_violation_error(exc):
                    return execution_common.Finish(
                        _payload_shape_violation_response(
                            exc=exc,
                            ctx=ctx,
                            boundary=boundary,
                        )
                    )
                raise
            ctx.enforcement_actions.append("confirmation:request_filters_skipped")
            return execution_common.Continue(upstream_payload)

        request_user_text = _request_user_text_for_excerpt(payload, req.route)
        debug_log_original("request_before_filters", request_user_text, max_len=180)

        sanitized_req = await _run_request_pipeline(pipeline, req, ctx)
        if ctx.request_disposition == "block":
            block_reason = (
                ctx.disposition_reasons[-1]
                if ctx.disposition_reasons
                else "request_blocked"
            )
            debug_log_original(
                "request_blocked", request_user_text, reason=block_reason
            )
            reason, summary = _confirmation_reason_and_summary(
                ctx,
                phase=PHASE_REQUEST,
                source_text=request_user_text,
            )

            block_text = f"[AegisGate] {reason}: {summary}"
            block_resp = InternalResponse(
                request_id=req.request_id,
                session_id=req.session_id,
                model=req.model,
                output_text=block_text,
            )
            ctx.enforcement_actions.append("auto_block:no_confirmation")
            _attach_security_metadata(block_resp, ctx, boundary=boundary)
            audit_once()
            logger.info(
                "chat completion request blocked (no confirmation) request_id=%s",
                ctx.request_id,
            )
            info_log_sanitized(
                "chat_completion_request_blocked",
                block_text,
                request_id=ctx.request_id,
                reason=block_reason,
            )
            return execution_common.Finish(to_chat_response(block_resp))

        try:
            upstream_payload = await _run_payload_transform(
                _build_chat_upstream_payload,
                payload,
                sanitized_req.messages,
                request_id=ctx.request_id,
                session_id=ctx.session_id,
                route=ctx.route,
                whitelist_keys=ctx.redaction_whitelist_keys,
            )
        except ValueError as exc:
            if _is_payload_shape_violation_error(exc):
                return execution_common.Finish(
                    _payload_shape_violation_response(
                        exc=exc,
                        ctx=ctx,
                        boundary=boundary,
                    )
                )
            raise
        return execution_common.Continue(upstream_payload)

    async def forward_stage(upstream_payload: dict[str, Any]):
        try:
            status_code, upstream_body = await _forward_json_with_pinning(
                url=upstream_url,
                payload=upstream_payload,
                headers=forward_headers,
                connect_urls=connect_urls,
                host_header=host_header,
            )
        except RuntimeError:
            logger.error(
                "upstream unreachable request_id=%s", ctx.request_id
            )
            return execution_common.Finish(
                _error_response(
                    status_code=502,
                    reason="upstream_unreachable",
                    detail="upstream_unreachable",
                    ctx=ctx,
                    boundary=boundary,
                )
            )

        if status_code >= 400:
            detail = _safe_error_detail(upstream_body)
            logger.warning(
                "upstream http error request_id=%s status=%s detail=%s",
                ctx.request_id,
                status_code,
                detail,
            )
            return execution_common.Finish(
                _error_response(
                    status_code=status_code,
                    reason="upstream_http_error",
                    detail=detail,
                    ctx=ctx,
                    boundary=boundary,
                )
            )
        return execution_common.Continue(upstream_body)

    async def response_stage(upstream_body: dict[str, Any] | str):
        upstream_text = _extract_chat_output_text(upstream_body)
        capped_upstream_text = _cap_response_text(upstream_text, ctx)
        internal_resp = InternalResponse(
            request_id=req.request_id,
            session_id=req.session_id,
            model=req.model,
            output_text=capped_upstream_text,
            raw=upstream_body
            if isinstance(upstream_body, dict)
            else {"raw_text": upstream_body},
        )
        logger.debug(
            "response_before_filters (chat) input_len=%s request_id=%s",
            len(internal_resp.output_text),
            req.request_id,
        )
        debug_log_original("response_before_filters", internal_resp.output_text)

        final_resp = await _run_response_pipeline(pipeline, internal_resp, ctx)
        if not skip_confirmation:
            await _apply_semantic_review(ctx, final_resp.output_text, phase="response")
        if skip_confirmation and ctx.response_disposition in {"block", "sanitize"}:
            _maybe_log_dangerous_response_sample(
                ctx,
                final_resp.output_text,
                route=req.route,
                model=req.model,
                source="chat_confirmed_release",
                log_key="chat_confirmed_release",
            )
            final_resp.output_text = _build_sanitized_full_response(
                ctx, source_text=final_resp.output_text
            )
            ctx.response_disposition = "allow"
            ctx.disposition_reasons.append("confirmed_release_override")
            ctx.enforcement_actions.append("confirmation:confirmed_release")
            ctx.enforcement_actions.append("confirmed_sanitize:hit_fragments_obfuscated")
            ctx.security_tags.add("confirmed_release")

        if ctx.response_disposition == "sanitize" and not _needs_confirmation(ctx):
            # A surgical OutputSanitizer / PostRestoreGuard rewrite does not have
            # to raise review or add a response_ tag, and the shallow renderer
            # only replaces message.content — tool_calls kept the original text.
            #
            # Both halves of the condition matter. Only sanitize, so block keeps
            # the auto-obfuscation branch below. And only when confirmation does
            # *not* also fire: a response that is sanitize **and** review renders
            # identically either way (both patch the upstream body), but the
            # branch below is where the dangerous-sample log and
            # ``auto_sanitize:hit_fragments_obfuscated`` are written, and losing
            # those would be a silent hole in the audit trail.
            _attach_security_metadata(final_resp, ctx, boundary=boundary)
            audit_once()
            logger.info(
                "chat completion sanitized (nested patch) request_id=%s",
                ctx.request_id,
            )
            rendered = _render_non_confirmation_chat_response(
                upstream_body, final_resp, ctx
            )
            ctx.redaction_mapping.clear()
            return rendered

        if not skip_confirmation and _needs_confirmation(ctx):
            resp_reason = (
                ctx.disposition_reasons[0]
                if ctx.disposition_reasons
                else "response_high_risk"
            )
            debug_log_original(
                "response_confirmation_original",
                final_resp.output_text,
                reason=resp_reason,
            )

            _maybe_log_dangerous_response_sample(
                ctx,
                final_resp.output_text,
                route=req.route,
                model=req.model,
                source="chat_auto_sanitize",
                log_key="chat_auto_sanitize",
            )
            final_resp.output_text = _build_sanitized_full_response(
                ctx, source_text=final_resp.output_text
            )
            ctx.response_disposition = "sanitize"
            ctx.enforcement_actions.append("auto_sanitize:hit_fragments_obfuscated")
            logger.info(
                "chat completion auto-sanitized (no confirmation) request_id=%s",
                ctx.request_id,
            )
            info_log_sanitized(
                "chat_completion_sanitized",
                final_resp.output_text,
                request_id=ctx.request_id,
                reason=resp_reason,
            )
            _attach_security_metadata(final_resp, ctx, boundary=boundary)
            audit_once()
            rendered = _render_non_confirmation_chat_response(
                upstream_body, final_resp, ctx
            )
            ctx.redaction_mapping.clear()
            return rendered

        _attach_security_metadata(final_resp, ctx, boundary=boundary)
        audit_once()
        logger.info("chat completion completed request_id=%s", ctx.request_id)
        rendered = _render_chat_response(upstream_body, final_resp, ctx)
        ctx.redaction_mapping.clear()
        return rendered

    return await execution_common.run_once_execution(
        request_stage=request_stage,
        forward_stage=forward_stage,
        response_stage=response_stage,
    )


async def _execute_responses_once(
    *,
    payload: dict[str, Any],
    request_headers: Mapping[str, str],
    request_path: str,
    boundary: dict | None,
    tenant_id: str = "default",
    skip_confirmation: bool = False,
    forced_upstream_base: str | None = None,
) -> dict | JSONResponse:
    req = await _run_payload_transform(to_internal_responses, payload)
    req.session_id = _derive_session_id(payload, req.request_id, request_headers)
    ctx = RequestContext(
        request_id=req.request_id,
        session_id=req.session_id,
        route=req.route,
        tenant_id=tenant_id,
    )
    ctx.redaction_whitelist_keys = _extract_redaction_whitelist_keys(request_headers)
    policy_engine.resolve(
        ctx, policy_name=payload.get("policy", settings.default_policy)
    )
    filter_mode = _apply_filter_mode(ctx, request_headers)
    passthrough_payload = (
        _build_responses_passthrough_payload(
            payload,
            tenant_id=ctx.tenant_id,
            request_headers=request_headers,
        )
        if filter_mode == "passthrough"
        else payload
    )

    connect_bases: tuple[str, ...] = ()
    host_header = ""
    try:
        if forced_upstream_base:
            upstream_base = forced_upstream_base
        else:
            upstream_base, connect_bases, host_header = await _resolve_upstream_base(
                request_headers
            )
        upstream_url = _build_upstream_url(request_path, upstream_base)
        connect_urls = _build_connect_urls_for_path(request_path, connect_bases)
    except ValueError as exc:
        logger.warning(
            "invalid upstream base request_id=%s error=%s", ctx.request_id, exc
        )
        return _error_response(
            status_code=400,
            reason="invalid_upstream_base",
            detail=str(exc),
            ctx=ctx,
            boundary=boundary,
        )

    forward_headers = _with_trace_forward_headers(
        _build_forward_headers(request_headers), ctx.request_id
    )

    if filter_mode == "passthrough":
        return await _forward_json_passthrough(
            ctx=ctx,
            payload=passthrough_payload,
            upstream_url=upstream_url,
            forward_headers=forward_headers,
            connect_urls=connect_urls,
            host_header=host_header,
            boundary=boundary,
            on_success=lambda upstream_body: passthrough_responses_output(
                upstream_body,
                request_id=req.request_id,
                session_id=req.session_id,
                model=req.model,
            ),
            log_label="responses endpoint",
        )

    if _should_bypass_filters_for_whitelist(upstream_base, boundary):
        try:
            status_code, upstream_body = await _forward_json_with_pinning(
                url=upstream_url,
                payload=payload,
                headers=forward_headers,
                connect_urls=connect_urls,
                host_header=host_header,
            )
        except RuntimeError as exc:
            logger.error(
                "upstream unreachable request_id=%s error=%s", ctx.request_id, exc
            )
            return _error_response(
                status_code=502,
                reason="upstream_unreachable",
                detail=str(exc),
                ctx=ctx,
                boundary=boundary,
            )

        if status_code >= 400:
            detail = _safe_error_detail(upstream_body)
            logger.warning(
                "upstream http error request_id=%s status=%s detail=%s",
                ctx.request_id,
                status_code,
                detail,
            )
            return _error_response(
                status_code=status_code,
                reason="upstream_http_error",
                detail=detail,
                ctx=ctx,
                boundary=boundary,
            )

        ctx.enforcement_actions.append("upstream_whitelist:direct_allow")
        ctx.security_tags.add("upstream_whitelist_bypass")
        _write_audit_event(ctx, boundary=boundary)
        logger.info(
            "responses endpoint bypassed filters request_id=%s upstream=%s",
            ctx.request_id,
            safe_url_for_log(upstream_base),
        )
        return passthrough_responses_output(
            upstream_body,
            request_id=req.request_id,
            session_id=req.session_id,
            model=req.model,
        )

    pipeline = _get_pipeline()
    audit_once = execution_common.OnceSyncCall(
        "responses_once_audit",
        lambda: _write_audit_event(ctx, boundary=boundary),
    )

    async def request_stage():
        if forced_upstream_base and skip_confirmation:
            try:
                upstream_payload = await _run_payload_transform(
                    _build_responses_upstream_payload,
                    payload,
                    req.messages,
                    request_id=ctx.request_id,
                    session_id=ctx.session_id,
                    route=ctx.route,
                    whitelist_keys=ctx.redaction_whitelist_keys,
                    tenant_id=ctx.tenant_id,
                    request_headers=request_headers,
                )
            except ValueError as exc:
                if _is_payload_shape_violation_error(exc):
                    return execution_common.Finish(
                        _payload_shape_violation_response(
                            exc=exc,
                            ctx=ctx,
                            boundary=boundary,
                        )
                    )
                raise
            ctx.enforcement_actions.append("confirmation:request_filters_skipped")
            return execution_common.Continue(upstream_payload)

        request_user_text = _request_user_text_for_excerpt(payload, req.route)
        debug_log_original("request_before_filters", request_user_text, max_len=180)

        sanitized_req = await _run_request_pipeline(pipeline, req, ctx)
        if ctx.request_disposition == "block":
            block_reason = (
                ctx.disposition_reasons[-1]
                if ctx.disposition_reasons
                else "request_blocked"
            )
            debug_log_original(
                "request_blocked", request_user_text, reason=block_reason
            )
            reason, summary = _confirmation_reason_and_summary(
                ctx,
                phase=PHASE_REQUEST,
                source_text=request_user_text,
            )

            block_text = f"[AegisGate] {reason}: {summary}"
            block_resp = InternalResponse(
                request_id=req.request_id,
                session_id=req.session_id,
                model=req.model,
                output_text=block_text,
            )
            ctx.enforcement_actions.append("auto_block:no_confirmation")
            _attach_security_metadata(block_resp, ctx, boundary=boundary)
            audit_once()
            logger.info(
                "responses endpoint request blocked (no confirmation) request_id=%s",
                ctx.request_id,
            )
            return execution_common.Finish(to_responses_output(block_resp))

        try:
            upstream_payload = await _run_payload_transform(
                _build_responses_upstream_payload,
                payload,
                sanitized_req.messages,
                request_id=ctx.request_id,
                session_id=ctx.session_id,
                route=ctx.route,
                whitelist_keys=ctx.redaction_whitelist_keys,
                tenant_id=ctx.tenant_id,
                request_headers=request_headers,
            )
        except ValueError as exc:
            if _is_payload_shape_violation_error(exc):
                return execution_common.Finish(
                    _payload_shape_violation_response(
                        exc=exc,
                        ctx=ctx,
                        boundary=boundary,
                    )
                )
            raise
        return execution_common.Continue(upstream_payload)

    async def forward_stage(upstream_payload: dict[str, Any]):
        try:
            status_code, upstream_body = await _forward_json_with_pinning(
                url=upstream_url,
                payload=upstream_payload,
                headers=forward_headers,
                connect_urls=connect_urls,
                host_header=host_header,
            )
        except RuntimeError as exc:
            logger.error(
                "upstream unreachable request_id=%s error=%s", ctx.request_id, exc
            )
            return execution_common.Finish(
                _error_response(
                    status_code=502,
                    reason="upstream_unreachable",
                    detail=str(exc),
                    ctx=ctx,
                    boundary=boundary,
                )
            )

        if status_code >= 400:
            detail = _safe_error_detail(upstream_body)
            logger.warning(
                "upstream http error request_id=%s status=%s detail=%s",
                ctx.request_id,
                status_code,
                detail,
            )
            return execution_common.Finish(
                _error_response(
                    status_code=status_code,
                    reason="upstream_http_error",
                    detail=detail,
                    ctx=ctx,
                    boundary=boundary,
                )
            )
        return execution_common.Continue(upstream_body)

    async def response_stage(upstream_body: dict[str, Any] | str):
        upstream_text = _extract_responses_output_text(upstream_body)
        capped_upstream_text = _cap_response_text(upstream_text, ctx)
        internal_resp = InternalResponse(
            request_id=req.request_id,
            session_id=req.session_id,
            model=req.model,
            output_text=capped_upstream_text,
            raw=upstream_body
            if isinstance(upstream_body, dict)
            else {"raw_text": upstream_body},
        )
        logger.debug(
            "response_before_filters (responses) input_len=%s request_id=%s",
            len(internal_resp.output_text),
            req.request_id,
        )
        debug_log_original("response_before_filters", internal_resp.output_text)

        final_resp = await _run_response_pipeline(pipeline, internal_resp, ctx)
        if not skip_confirmation:
            await _apply_semantic_review(ctx, final_resp.output_text, phase="response")
        if skip_confirmation and ctx.response_disposition in {"block", "sanitize"}:
            _maybe_log_dangerous_response_sample(
                ctx,
                final_resp.output_text,
                route=req.route,
                model=req.model,
                source="responses_confirmed_release",
                log_key="responses_confirmed_release",
            )
            final_resp.output_text = _build_sanitized_full_response(
                ctx, source_text=final_resp.output_text
            )
            ctx.response_disposition = "allow"
            ctx.disposition_reasons.append("confirmed_release_override")
            ctx.enforcement_actions.append("confirmation:confirmed_release")
            ctx.enforcement_actions.append("confirmed_sanitize:hit_fragments_obfuscated")
            ctx.security_tags.add("confirmed_release")

        if ctx.response_disposition == "sanitize" and not _needs_confirmation(ctx):
            # Same reason as the chat route: a surgical rewrite must reach
            # output[] and the function_call arguments, not only the convenience
            # output_text field. block — and anything that also needs
            # confirmation — still goes through the branch below, which owns the
            # dangerous-sample log and the enforcement action.
            _attach_security_metadata(final_resp, ctx, boundary=boundary)
            audit_once()
            logger.info(
                "responses endpoint sanitized (nested patch) request_id=%s",
                ctx.request_id,
            )
            rendered = _render_non_confirmation_responses_output(
                upstream_body, final_resp, ctx
            )
            ctx.redaction_mapping.clear()
            return rendered

        if not skip_confirmation and _needs_confirmation(ctx):
            resp_reason = (
                ctx.disposition_reasons[0]
                if ctx.disposition_reasons
                else "response_high_risk"
            )
            debug_log_original(
                "response_confirmation_original",
                final_resp.output_text,
                reason=resp_reason,
            )

            _maybe_log_dangerous_response_sample(
                ctx,
                final_resp.output_text,
                route=req.route,
                model=req.model,
                source="responses_auto_sanitize",
                log_key="responses_auto_sanitize",
            )
            final_resp.output_text = _build_sanitized_full_response(
                ctx, source_text=final_resp.output_text
            )
            ctx.response_disposition = "sanitize"
            ctx.enforcement_actions.append("auto_sanitize:hit_fragments_obfuscated")
            logger.info(
                "responses endpoint auto-sanitized (no confirmation) request_id=%s",
                ctx.request_id,
            )
            info_log_sanitized(
                "responses_endpoint_sanitized",
                final_resp.output_text,
                request_id=ctx.request_id,
                reason=resp_reason,
            )
            _attach_security_metadata(final_resp, ctx, boundary=boundary)
            audit_once()
            rendered = _render_non_confirmation_responses_output(
                upstream_body, final_resp, ctx
            )
            ctx.redaction_mapping.clear()
            return rendered

        _attach_security_metadata(final_resp, ctx, boundary=boundary)
        audit_once()
        logger.info("responses endpoint completed request_id=%s", ctx.request_id)
        rendered = _render_responses_output(upstream_body, final_resp, ctx)
        ctx.redaction_mapping.clear()
        return rendered

    return await execution_common.run_once_execution(
        request_stage=request_stage,
        forward_stage=forward_stage,
        response_stage=response_stage,
    )


def _passthrough_any_response(
    body: dict[str, Any] | str,
) -> JSONResponse | PlainTextResponse:
    if isinstance(body, dict):
        return JSONResponse(status_code=200, content=body)
    return PlainTextResponse(status_code=200, content=str(body))


async def _execute_messages_stream_once(
    *,
    payload: dict[str, Any],
    request_headers: Mapping[str, str],
    request_path: str,
    boundary: dict | None,
    tenant_id: str = "default",
) -> StreamingResponse | JSONResponse:
    req = await _run_payload_transform(to_internal_messages, payload)
    req.session_id = _derive_session_id(payload, req.request_id, request_headers)
    ctx = RequestContext(
        request_id=req.request_id,
        session_id=req.session_id,
        route=req.route,
        tenant_id=tenant_id,
    )
    ctx.redaction_whitelist_keys = _extract_redaction_whitelist_keys(request_headers)
    policy_engine.resolve(
        ctx, policy_name=payload.get("policy", settings.default_policy)
    )
    filter_mode = _apply_filter_mode(ctx, request_headers)
    passthrough_payload = (
        _build_messages_passthrough_payload(payload)
        if filter_mode == "passthrough"
        else payload
    )
    logger.info(
        "messages stream start request_id=%s route=%s", ctx.request_id, request_path
    )
    audit_once = execution_common.OnceSyncCall(
        "messages_stream_audit",
        lambda: _write_audit_event(ctx, boundary=boundary),
    )

    transport_or_response = await stream_transport.prepare_stream_transport(
        ctx=ctx,
        request_headers=request_headers,
        request_path=request_path,
        forced_upstream_base=None,
        resolve_upstream_base=_resolve_upstream_base,
        build_upstream_url=_build_upstream_url,
        build_connect_urls_for_path=_build_connect_urls_for_path,
        build_forward_headers=_build_forward_headers,
        with_trace_forward_headers=_with_trace_forward_headers,
        invalid_upstream_response=lambda detail: _error_response(
            status_code=400,
            reason="invalid_upstream_base",
            detail=detail,
            ctx=ctx,
            boundary=boundary,
        ),
        invalid_upstream_logger=lambda request_id, detail: logger.warning(
            "invalid upstream base request_id=%s error=%s", request_id, detail
        ),
    )
    if isinstance(transport_or_response, JSONResponse):
        return transport_or_response

    transport = transport_or_response
    upstream_url = transport.upstream_url
    connect_urls = transport.connect_urls
    host_header = transport.host_header
    forward_headers = transport.forward_headers

    def _runtime_error_chunks(detail: str, reason: str) -> tuple[bytes]:
        return (_stream_messages_error_sse_chunk(detail, code=reason),)

    def _internal_error_chunks(detail: str) -> tuple[bytes]:
        return (_stream_messages_error_sse_chunk(detail, code="gateway_internal_error"),)

    async def _build_passthrough_response(
        prepared: stream_transport.PreparedStreamTransport,
    ) -> StreamingResponse | JSONResponse:
        return await _build_passthrough_stream_response(
            ctx=ctx,
            payload=passthrough_payload,
            upstream_url=prepared.upstream_url,
            forward_headers=prepared.forward_headers,
            connect_urls=prepared.connect_urls,
            host_header=prepared.host_header,
            boundary=boundary,
            log_label="messages stream",
        )

    async def _build_whitelist_response(
        prepared: stream_transport.PreparedStreamTransport,
    ) -> StreamingResponse | JSONResponse:
        ctx.enforcement_actions.append("upstream_whitelist:direct_allow")
        ctx.security_tags.add("upstream_whitelist_bypass")
        opened_bypass = await _open_pinned_stream(
            url=prepared.upstream_url,
            payload=passthrough_payload,
            headers=prepared.forward_headers,
            connect_urls=prepared.connect_urls,
            host_header=prepared.host_header,
            ctx=ctx,
            boundary=boundary,
        )
        if isinstance(opened_bypass, JSONResponse):
            return opened_bypass

        return stream_transport.build_bypass_stream_response(
            ctx=ctx,
            payload=passthrough_payload,
            transport=prepared,
            audit=audit_once,
            build_streaming_response=_build_streaming_response,
            iter_forward_stream=lambda _prepared, _forward_payload: opened_bypass,
            stream_runtime_reason=_stream_runtime_reason,
            runtime_error_chunks=_runtime_error_chunks,
            internal_error_chunks=_internal_error_chunks,
            unexpected_failure_logger=lambda request_id: logger.exception(
                "messages stream unexpected failure request_id=%s", request_id
            ),
        )

    bypass_response = await stream_transport.maybe_build_bypass_stream_response(
        transport=transport,
        filter_mode=filter_mode,
        is_upstream_whitelisted=lambda base: _should_bypass_filters_for_whitelist(
            base, boundary
        ),
        build_passthrough_response=_build_passthrough_response,
        build_whitelist_response=_build_whitelist_response,
    )
    if bypass_response is not None:
        return bypass_response

    pipeline = _get_pipeline()
    sanitized_req = await _run_request_pipeline(pipeline, req, ctx)
    if ctx.request_disposition == "block":
        block_reason = (
            ctx.disposition_reasons[-1]
            if ctx.disposition_reasons
            else "request_blocked"
        )
        debug_log_original(
            "request_blocked",
            _extract_generic_analysis_text(payload),
            reason=block_reason,
        )
        return _error_response(
            status_code=403,
            reason="request_blocked",
            detail="messages request blocked by security policy",
            ctx=ctx,
            boundary=boundary,
        )

    try:
        upstream_payload = await _run_payload_transform(
            _build_messages_upstream_payload,
            payload,
            sanitized_req.messages,
            request_id=ctx.request_id,
            session_id=ctx.session_id,
            route=ctx.route,
            whitelist_keys=ctx.redaction_whitelist_keys,
        )
    except ValueError as exc:
        if _is_payload_shape_violation_error(exc):
            return _payload_shape_violation_response(
                exc=exc,
                ctx=ctx,
                boundary=boundary,
            )
        raise
    base_reports = list(ctx.report_items)

    opened = await _open_pinned_stream(
        url=upstream_url,
        payload=upstream_payload,
        headers=forward_headers,
        connect_urls=connect_urls,
        host_header=host_header,
        ctx=ctx,
        boundary=boundary,
    )
    if isinstance(opened, JSONResponse):
        return opened

    async def guarded_generator() -> AsyncGenerator[bytes, None]:
        stream_window = ""
        chunk_count = 0
        last_probed_chunk = 0
        pending_frames: list[bytes] = []
        saw_message_start = False
        saw_content_block_start = False
        message_id = req.request_id
        content_block_index = 0
        usage_snapshot: dict[str, Any] = {"input_tokens": 0, "output_tokens": 0}

        def _mark_flushed_messages_frame(frame: bytes) -> bytes:
            nonlocal saw_message_start, saw_content_block_start
            payload_text = _extract_sse_data_payload_from_chunk(frame)
            event_type = (
                _extract_stream_event_type(payload_text)
                if payload_text is not None
                else ""
            )
            if event_type == "message_start":
                saw_message_start = True
            elif event_type == "content_block_start":
                saw_content_block_start = True
            return frame

        try:
            async for line in _iter_sse_frames(opened):
                payload_text = _extract_sse_data_payload_from_chunk(line)
                if payload_text is None:
                    # `event: ping` with no data line is a keepalive. Flushing
                    # holdback here sends frames the response probe has not seen.
                    if _extract_sse_event_name(line) == "ping":
                        yield line
                        continue
                    while pending_frames:
                        yield _mark_flushed_messages_frame(pending_frames.pop(0))
                    yield line
                    continue

                if payload_text == "[DONE]":
                    if _needs_final_stream_probe(
                        chunk_count=chunk_count,
                        last_probed_chunk=last_probed_chunk,
                    ):
                        decision = await _run_stream_response_probe(
                            ctx=ctx,
                            pipeline=pipeline,
                            request_id=req.request_id,
                            session_id=req.session_id,
                            model=req.model,
                            base_reports=base_reports,
                            stream_window=stream_window,
                            chunk_count=chunk_count,
                            raw={"stream": True, "generic": True},
                            force_semantic=True,
                        )
                        last_probed_chunk = chunk_count
                        if decision and decision not in ctx.disposition_reasons:
                            ctx.disposition_reasons.append(decision)
                        if decision:
                            debug_log_original(
                                "response_stream_blocked",
                                stream_window,
                                reason=decision,
                            )
                            ctx.response_disposition = "sanitize"
                            ctx.enforcement_actions.append("stream:auto_sanitize")
                            _maybe_log_dangerous_response_sample(
                                ctx,
                                stream_window,
                                route=request_path,
                                model=req.model,
                                source="messages_stream_auto_sanitize",
                                log_key="messages_stream_auto_sanitize",
                            )
                            stream_meta = _build_stream_security_metadata(
                                ctx=ctx,
                                model=req.model,
                                boundary=boundary,
                            )
                            pending_event_types = {
                                _extract_stream_event_type(
                                    _extract_sse_data_payload_from_chunk(frame) or ""
                                )
                                for frame in pending_frames
                            }
                            if (
                                not saw_message_start
                                and "message_start" not in pending_event_types
                            ):
                                yield _stream_messages_message_start_sse_chunk(
                                    req.request_id,
                                    req.model,
                                    message_id=message_id,
                                )
                                saw_message_start = True
                            if (
                                not saw_content_block_start
                                and "content_block_start" not in pending_event_types
                            ):
                                yield _stream_messages_content_block_start_sse_chunk(
                                    index=content_block_index,
                                )
                                saw_content_block_start = True
                            while pending_frames:
                                yield _sanitize_stream_event_line(
                                    _mark_flushed_messages_frame(pending_frames.pop(0)),
                                    route=req.route,
                                    ctx=ctx,
                                )
                            yield _stream_messages_content_block_stop_sse_chunk(
                                index=content_block_index,
                            )
                            yield _stream_messages_message_delta_sse_chunk(
                                usage=usage_snapshot,
                                aegisgate_meta=stream_meta,
                            )
                            yield _stream_messages_message_stop_sse_chunk(
                                aegisgate_meta=stream_meta,
                            )
                            return
                    while pending_frames:
                        yield _mark_flushed_messages_frame(pending_frames.pop(0))
                    yield line
                    break

                event_type = _extract_stream_event_type(payload_text)
                if event_type == "ping":
                    # Typed keepalive (`{"type":"ping"}`). Forward it and leave
                    # holdback for the next probe; do not release unsampled text.
                    yield line
                    continue
                try:
                    event_payload = json.loads(payload_text)
                except json.JSONDecodeError:
                    event_payload = {}
                if isinstance(event_payload, dict):
                    if event_type == "message_start":
                        message = event_payload.get("message")
                        if isinstance(message, dict) and isinstance(
                            message.get("id"), str
                        ):
                            message_id = str(message["id"])
                    elif event_type == "content_block_start":
                        raw_index = event_payload.get("index")
                        if isinstance(raw_index, int):
                            content_block_index = raw_index
                    elif event_type == "message_delta":
                        usage = event_payload.get("usage")
                        if isinstance(usage, dict):
                            usage_snapshot = copy.deepcopy(usage)

                if event_type.startswith(("message_", "content_block_")):
                    pending_frames.append(line)

                tool_calls = _extract_stream_tool_calls(payload_text, route=req.route)
                chunk_text = _extract_stream_text_from_event(payload_text)
                if chunk_text or tool_calls:
                    if chunk_text:
                        stream_window = _trim_stream_window(stream_window, chunk_text)
                    chunk_count += 1

                    if (
                        chunk_count <= settings.stream_scan_interval_chunks
                        or chunk_count % settings.stream_scan_interval_chunks == 0
                    ):
                        block_reason = await _run_stream_response_probe(
                            ctx=ctx,
                            pipeline=pipeline,
                            request_id=req.request_id,
                            session_id=req.session_id,
                            model=req.model,
                            base_reports=base_reports,
                            stream_window=stream_window,
                            chunk_count=chunk_count,
                            raw={"stream": True, "generic": True},
                            tool_calls=tool_calls or None,
                        )
                        last_probed_chunk = chunk_count
                    else:
                        block_reason = None
                    if block_reason:
                        debug_log_original(
                            "response_stream_blocked",
                            stream_window,
                            reason=block_reason,
                        )
                        if block_reason not in ctx.disposition_reasons:
                            ctx.disposition_reasons.append(block_reason)
                        ctx.response_disposition = "sanitize"
                        ctx.enforcement_actions.append("stream:auto_sanitize")
                        _maybe_log_dangerous_response_sample(
                            ctx,
                            stream_window,
                            route=request_path,
                            model=req.model,
                            source="messages_stream_auto_sanitize",
                            log_key="messages_stream_auto_sanitize",
                        )
                        sanitized_response = _build_sanitized_full_response(
                            ctx, source_text=stream_window
                        )
                        logger.info(
                            "messages stream auto-sanitized request_id=%s reason=%s",
                            ctx.request_id,
                            block_reason,
                        )
                        info_log_sanitized(
                            "messages_stream_sanitized",
                            sanitized_response,
                            request_id=ctx.request_id,
                            reason=block_reason,
                        )
                        pending_event_types = {
                            _extract_stream_event_type(
                                _extract_sse_data_payload_from_chunk(frame) or ""
                            )
                            for frame in pending_frames
                        }
                        stream_meta = _build_stream_security_metadata(
                            ctx=ctx,
                            model=req.model,
                            boundary=boundary,
                        )
                        if (
                            not saw_message_start
                            and "message_start" not in pending_event_types
                        ):
                            yield _stream_messages_message_start_sse_chunk(
                                req.request_id,
                                req.model,
                                message_id=message_id,
                            )
                            saw_message_start = True
                        if (
                            not saw_content_block_start
                            and "content_block_start" not in pending_event_types
                        ):
                            yield _stream_messages_content_block_start_sse_chunk(
                                index=content_block_index,
                            )
                            saw_content_block_start = True
                        while pending_frames:
                            yield _sanitize_stream_event_line(
                                _mark_flushed_messages_frame(pending_frames.pop(0)),
                                route=req.route,
                                ctx=ctx,
                            )
                        yield _stream_messages_content_block_stop_sse_chunk(
                            index=content_block_index,
                        )
                        yield _stream_messages_message_delta_sse_chunk(
                            usage=usage_snapshot,
                            aegisgate_meta=stream_meta,
                        )
                        yield _stream_messages_message_stop_sse_chunk(
                            aegisgate_meta=stream_meta,
                        )
                        return

                if event_type.startswith(("message_", "content_block_")):
                    while len(pending_frames) > _resolve_holdback(settings.stream_scan_interval_chunks):
                        yield _mark_flushed_messages_frame(pending_frames.pop(0))
                    continue

                while pending_frames:
                    yield _mark_flushed_messages_frame(pending_frames.pop(0))
                yield line
            if _needs_final_stream_probe(
                chunk_count=chunk_count,
                last_probed_chunk=last_probed_chunk,
            ):
                decision = await _run_stream_response_probe(
                    ctx=ctx,
                    pipeline=pipeline,
                    request_id=req.request_id,
                    session_id=req.session_id,
                    model=req.model,
                    base_reports=base_reports,
                    stream_window=stream_window,
                    chunk_count=chunk_count,
                    raw={"stream": True, "generic": True},
                    force_semantic=True,
                )
                last_probed_chunk = chunk_count
                if decision and decision not in ctx.disposition_reasons:
                    ctx.disposition_reasons.append(decision)
                if decision:
                    ctx.response_disposition = "sanitize"
                    ctx.enforcement_actions.append("stream:auto_sanitize")
                    _maybe_log_dangerous_response_sample(
                        ctx,
                        stream_window,
                        route=request_path,
                        model=req.model,
                        source="messages_stream_auto_sanitize",
                        log_key="messages_stream_auto_sanitize",
                    )
                    stream_meta = _build_stream_security_metadata(
                        ctx=ctx,
                        model=req.model,
                        boundary=boundary,
                    )
                    pending_event_types = {
                        _extract_stream_event_type(
                            _extract_sse_data_payload_from_chunk(frame) or ""
                        )
                        for frame in pending_frames
                    }
                    if (
                        not saw_message_start
                        and "message_start" not in pending_event_types
                    ):
                        yield _stream_messages_message_start_sse_chunk(
                            req.request_id,
                            req.model,
                            message_id=message_id,
                        )
                        saw_message_start = True
                    if (
                        not saw_content_block_start
                        and "content_block_start" not in pending_event_types
                    ):
                        yield _stream_messages_content_block_start_sse_chunk(
                            index=content_block_index,
                        )
                        saw_content_block_start = True
                    while pending_frames:
                        yield _sanitize_stream_event_line(
                            _mark_flushed_messages_frame(pending_frames.pop(0)),
                            route=req.route,
                            ctx=ctx,
                        )
                    yield _stream_messages_content_block_stop_sse_chunk(
                        index=content_block_index,
                    )
                    yield _stream_messages_message_delta_sse_chunk(
                        usage=usage_snapshot,
                        aegisgate_meta=stream_meta,
                    )
                    yield _stream_messages_message_stop_sse_chunk(
                        aegisgate_meta=stream_meta,
                    )
                    return
            while pending_frames:
                yield _mark_flushed_messages_frame(pending_frames.pop(0))
        except RuntimeError as exc:
            detail = str(exc)
            reason = _stream_runtime_reason(detail)
            ctx.response_disposition = "block"
            ctx.disposition_reasons.append(reason)
            ctx.enforcement_actions.append(f"upstream:{reason}")
            logger.error(
                "messages stream upstream failure request_id=%s error=%s",
                ctx.request_id,
                detail,
            )
            yield _stream_messages_error_sse_chunk(detail, code=reason)
        except Exception:  # pragma: no cover - fail-safe
            detail = "gateway_internal_error"
            ctx.response_disposition = "block"
            ctx.disposition_reasons.append("gateway_internal_error")
            ctx.enforcement_actions.append("upstream:gateway_internal_error")
            logger.exception(
                "messages stream unexpected failure request_id=%s", ctx.request_id
            )
            yield _stream_messages_error_sse_chunk(
                detail,
                code="gateway_internal_error",
            )
        finally:
            audit_once()
            ctx.redaction_mapping.clear()

    return stream_transport.handoff_guarded_generator(
        guarded_generator(),
        build_streaming_response=_build_streaming_response,
    )


async def _execute_messages_once(
    *,
    payload: dict[str, Any],
    request_headers: Mapping[str, str],
    request_path: str,
    boundary: dict | None,
    tenant_id: str = "default",
) -> JSONResponse | PlainTextResponse:
    req = await _run_payload_transform(to_internal_messages, payload)
    req.session_id = _derive_session_id(payload, req.request_id, request_headers)
    ctx = RequestContext(
        request_id=req.request_id,
        session_id=req.session_id,
        route=req.route,
        tenant_id=tenant_id,
    )
    ctx.redaction_whitelist_keys = _extract_redaction_whitelist_keys(request_headers)
    policy_engine.resolve(
        ctx, policy_name=payload.get("policy", settings.default_policy)
    )
    filter_mode = _apply_filter_mode(ctx, request_headers)
    passthrough_payload = (
        _build_messages_passthrough_payload(payload)
        if filter_mode == "passthrough"
        else payload
    )
    logger.info("messages start request_id=%s route=%s", ctx.request_id, request_path)

    host_header = ""
    try:
        upstream_base, connect_bases, host_header = await _resolve_upstream_base(
            request_headers
        )
        upstream_url = _build_upstream_url(request_path, upstream_base)
        connect_urls = _build_connect_urls_for_path(request_path, connect_bases)
    except ValueError as exc:
        logger.warning(
            "invalid upstream base request_id=%s error=%s", ctx.request_id, exc
        )
        return _error_response(
            status_code=400,
            reason="invalid_upstream_base",
            detail=str(exc),
            ctx=ctx,
            boundary=boundary,
        )

    forward_headers = _with_trace_forward_headers(
        _build_forward_headers(request_headers), ctx.request_id
    )
    if filter_mode == "passthrough":
        return await _forward_json_passthrough(
            ctx=ctx,
            payload=passthrough_payload,
            upstream_url=upstream_url,
            forward_headers=forward_headers,
            connect_urls=connect_urls,
            host_header=host_header,
            boundary=boundary,
            on_success=_passthrough_any_response,
            log_label="messages endpoint",
        )

    if _should_bypass_filters_for_whitelist(upstream_base, boundary):
        try:
            status_code, upstream_body = await _forward_json_with_pinning(
                url=upstream_url,
                payload=passthrough_payload,
                headers=forward_headers,
                connect_urls=connect_urls,
                host_header=host_header,
            )
        except RuntimeError as exc:
            logger.error(
                "messages upstream unreachable request_id=%s error=%s",
                ctx.request_id,
                exc,
            )
            return _error_response(
                status_code=502,
                reason="upstream_unreachable",
                detail=str(exc),
                ctx=ctx,
                boundary=boundary,
            )
        if status_code >= 400:
            detail = _safe_error_detail(upstream_body)
            return _error_response(
                status_code=status_code,
                reason="upstream_http_error",
                detail=detail,
                ctx=ctx,
                boundary=boundary,
            )
        ctx.enforcement_actions.append("upstream_whitelist:direct_allow")
        ctx.security_tags.add("upstream_whitelist_bypass")
        _write_audit_event(ctx, boundary=boundary)
        return _passthrough_any_response(upstream_body)

    pipeline = _get_pipeline()
    audit_once = execution_common.OnceSyncCall(
        "messages_once_audit",
        lambda: _write_audit_event(ctx, boundary=boundary),
    )

    async def request_stage():
        sanitized_req = await _run_request_pipeline(pipeline, req, ctx)
        if ctx.request_disposition == "block":
            block_reason = (
                ctx.disposition_reasons[-1]
                if ctx.disposition_reasons
                else "request_blocked"
            )
            debug_log_original(
                "request_blocked",
                _extract_generic_analysis_text(payload),
                reason=block_reason,
            )
            return execution_common.Finish(
                _error_response(
                    status_code=403,
                    reason="request_blocked",
                    detail="messages request blocked by security policy",
                    ctx=ctx,
                    boundary=boundary,
                )
            )

        try:
            upstream_payload = await _run_payload_transform(
                _build_messages_upstream_payload,
                payload,
                sanitized_req.messages,
                request_id=ctx.request_id,
                session_id=ctx.session_id,
                route=ctx.route,
                whitelist_keys=ctx.redaction_whitelist_keys,
            )
        except ValueError as exc:
            if _is_payload_shape_violation_error(exc):
                return execution_common.Finish(
                    _payload_shape_violation_response(
                        exc=exc,
                        ctx=ctx,
                        boundary=boundary,
                    )
                )
            raise

        return execution_common.Continue(upstream_payload)

    async def forward_stage(upstream_payload: dict[str, Any]):
        try:
            status_code, upstream_body = await _forward_json_with_pinning(
                url=upstream_url,
                payload=upstream_payload,
                headers=forward_headers,
                connect_urls=connect_urls,
                host_header=host_header,
            )
        except RuntimeError as exc:
            logger.error(
                "messages upstream unreachable request_id=%s error=%s",
                ctx.request_id,
                exc,
            )
            return execution_common.Finish(
                _error_response(
                    status_code=502,
                    reason="upstream_unreachable",
                    detail=str(exc),
                    ctx=ctx,
                    boundary=boundary,
                )
            )

        if status_code >= 400:
            detail = _safe_error_detail(upstream_body)
            return execution_common.Finish(
                _error_response(
                    status_code=status_code,
                    reason="upstream_http_error",
                    detail=detail,
                    ctx=ctx,
                    boundary=boundary,
                )
            )

        return execution_common.Continue(upstream_body)

    async def response_stage(upstream_body: dict[str, Any] | str):
        upstream_text = _extract_messages_output_text(upstream_body)
        capped_upstream_text = _cap_response_text(upstream_text, ctx)
        internal_resp = InternalResponse(
            request_id=req.request_id,
            session_id=req.session_id,
            model=req.model,
            output_text=capped_upstream_text,
            raw=upstream_body
            if isinstance(upstream_body, dict)
            else {"raw_text": str(upstream_body)},
        )
        await _run_response_pipeline(pipeline, internal_resp, ctx)
        if settings.enable_semantic_module:
            await _apply_semantic_review(ctx, internal_resp.output_text, phase="response")
        if ctx.response_disposition == "sanitize":
            _attach_security_metadata(internal_resp, ctx, boundary=boundary)
            audit_once()
            logger.info(
                "messages sanitized request_id=%s route=%s", ctx.request_id, request_path
            )
            rendered = _render_non_confirmation_messages_output(
                upstream_body, internal_resp, ctx
            )
            ctx.redaction_mapping.clear()
            return _passthrough_any_response(rendered)

        if _needs_confirmation(ctx):
            _maybe_log_dangerous_response_sample(
                ctx,
                capped_upstream_text,
                route=request_path,
                model=req.model,
                source="messages_auto_sanitize",
                log_key="messages_auto_sanitize",
            )
            # The pipeline's own text, not the pre-pipeline capture above. The
            # dangerous-sample log wants what the model actually said; the client
            # must not. Obfuscating ``capped_upstream_text`` discards every
            # response-side rewrite -- exact values included -- so the strictest
            # exit returned the least redacted text. chat and responses already
            # feed final_resp.output_text here.
            sanitized_text = _build_sanitized_full_response(
                ctx, source_text=internal_resp.output_text
            )
            if not isinstance(upstream_body, dict):
                internal_resp.output_text = sanitized_text
            ctx.response_disposition = "sanitize"
            ctx.enforcement_actions.append("auto_sanitize:hit_fragments_obfuscated")
            logger.info(
                "messages auto-sanitized (no confirmation) request_id=%s",
                ctx.request_id,
            )
            info_log_sanitized(
                "messages_sanitized", sanitized_text, request_id=ctx.request_id
            )
            _attach_security_metadata(internal_resp, ctx, boundary=boundary)
            audit_once()
            rendered = _render_non_confirmation_messages_output(
                upstream_body, internal_resp, ctx
            )
            ctx.redaction_mapping.clear()
            return _passthrough_any_response(rendered)

        audit_once()
        logger.info(
            "messages completed request_id=%s route=%s", ctx.request_id, request_path
        )
        # Returning upstream_body verbatim here discarded every pipeline rewrite
        # this route had just made.
        # Earlier branches bind ``rendered`` as a dict and return. This path
        # can also be plain text, so it uses its own name.
        passthrough_body = _apply_pipeline_text_to_body(
            "/v1/messages", upstream_body, internal_resp, ctx
        )
        ctx.redaction_mapping.clear()
        return _passthrough_any_response(passthrough_body)

    return await execution_common.run_once_execution(
        request_stage=request_stage,
        forward_stage=forward_stage,
        response_stage=response_stage,
    )


async def _execute_generic_stream_once(
    *,
    payload: dict[str, Any],
    request_headers: Mapping[str, str],
    request_path: str,
    boundary: dict | None,
    tenant_id: str = "default",
) -> StreamingResponse | JSONResponse:
    request_id = str(payload.get("request_id") or f"generic-{int(time.time() * 1000)}")
    session_id = _derive_session_id(payload, request_id, request_headers)
    model = str(payload.get("model") or payload.get("target_model") or "generic-model")
    ctx = RequestContext(
        request_id=request_id,
        session_id=session_id,
        route=request_path,
        tenant_id=tenant_id,
    )
    ctx.redaction_whitelist_keys = _extract_redaction_whitelist_keys(request_headers)
    policy_engine.resolve(
        ctx, policy_name=payload.get("policy", settings.default_policy)
    )
    filter_mode = _apply_filter_mode(ctx, request_headers)
    logger.info(
        "generic proxy stream start request_id=%s route=%s",
        ctx.request_id,
        request_path,
    )

    host_header = ""
    try:
        upstream_base, connect_bases, host_header = await _resolve_upstream_base(
            request_headers
        )
        upstream_url = _build_upstream_url(request_path, upstream_base)
        connect_urls = _build_connect_urls_for_path(request_path, connect_bases)
        logger.debug(
            "generic stream upstream request_id=%s base=%s url=%s",
            ctx.request_id,
            safe_url_for_log(upstream_base),
            safe_url_for_log(upstream_url),
        )
    except ValueError as exc:
        logger.warning(
            "invalid upstream base request_id=%s error=%s", ctx.request_id, exc
        )
        return _error_response(
            status_code=400,
            reason="invalid_upstream_base",
            detail=str(exc),
            ctx=ctx,
            boundary=boundary,
        )

    forward_headers = _with_trace_forward_headers(
        _build_forward_headers(request_headers), ctx.request_id
    )

    if filter_mode == "passthrough":
        return await _build_passthrough_stream_response(
            ctx=ctx,
            payload=payload,
            upstream_url=upstream_url,
            forward_headers=forward_headers,
            connect_urls=connect_urls,
            host_header=host_header,
            boundary=boundary,
            log_label="generic stream",
        )

    if _should_bypass_filters_for_whitelist(upstream_base, boundary):
        ctx.enforcement_actions.append("upstream_whitelist:direct_allow")
        ctx.security_tags.add("upstream_whitelist_bypass")
        opened_bypass = await _open_pinned_stream(
            url=upstream_url,
            payload=payload,
            headers=forward_headers,
            connect_urls=connect_urls,
            host_header=host_header,
            ctx=ctx,
            boundary=boundary,
        )
        if isinstance(opened_bypass, JSONResponse):
            return opened_bypass

        async def whitelist_generator() -> AsyncGenerator[bytes, None]:
            try:
                async for line in opened_bypass:
                    yield line
            except RuntimeError as exc:
                detail = str(exc)
                reason = _stream_runtime_reason(detail)
                ctx.response_disposition = "block"
                ctx.disposition_reasons.append(reason)
                ctx.enforcement_actions.append(f"upstream:{reason}")
                logger.error(
                    "generic stream upstream failure request_id=%s error=%s",
                    ctx.request_id,
                    detail,
                )
                yield _stream_error_sse_chunk(detail, code=reason)
                yield _stream_done_sse_chunk()
            except Exception:  # pragma: no cover - fail-safe
                detail = "gateway_internal_error"
                ctx.response_disposition = "block"
                ctx.disposition_reasons.append("gateway_internal_error")
                ctx.enforcement_actions.append("upstream:gateway_internal_error")
                logger.exception(
                    "generic stream unexpected failure request_id=%s", ctx.request_id
                )
                yield _stream_error_sse_chunk(detail, code="gateway_internal_error")
                yield _stream_done_sse_chunk()
            finally:
                _write_audit_event(ctx, boundary=boundary)

        return _build_streaming_response(whitelist_generator())

    analysis_text = _extract_generic_analysis_text(payload)
    debug_log_original(
        "request_before_filters", analysis_text or "[NON_TEXT_PAYLOAD]", max_len=180
    )
    req = InternalRequest(
        request_id=request_id,
        session_id=session_id,
        route=request_path,
        model=model,
        messages=[
            InternalMessage(
                role="user",
                content=analysis_text or "[NON_TEXT_PAYLOAD]",
                source="user",
            )
        ],
        metadata={"raw": payload},
    )

    pipeline = _get_pipeline()
    sanitized_req = await _run_request_pipeline(pipeline, req, ctx)
    if ctx.request_disposition == "block":
        block_reason = (
            ctx.disposition_reasons[-1]
            if ctx.disposition_reasons
            else "request_blocked"
        )
        debug_log_original(
            "request_blocked",
            analysis_text or "[NON_TEXT_PAYLOAD]",
            reason=block_reason,
        )
        return _error_response(
            status_code=403,
            reason="request_blocked",
            detail="generic provider request blocked by security policy",
            ctx=ctx,
            boundary=boundary,
        )
    if ctx.request_disposition == "sanitize" and sanitized_req.messages[0].content != (
        analysis_text or "[NON_TEXT_PAYLOAD]"
    ):
        return _error_response(
            status_code=403,
            reason="generic_request_sanitize_unsupported",
            detail="generic provider payload requires sanitize but schema-safe rewrite is unavailable",
            ctx=ctx,
            boundary=boundary,
        )

    try:
        upstream_payload = await _run_payload_transform(
            _build_generic_upstream_payload,
            payload,
            request_id=ctx.request_id,
            session_id=ctx.session_id,
            route=request_path,
            whitelist_keys=ctx.redaction_whitelist_keys,
        )
    except ValueError as exc:
        if _is_payload_shape_violation_error(exc):
            return _payload_shape_violation_response(
                exc=exc, ctx=ctx, boundary=boundary
            )
        raise

    base_reports = list(ctx.report_items)

    opened = await _open_pinned_stream(
        url=upstream_url,
        payload=upstream_payload,
        headers=forward_headers,
        connect_urls=connect_urls,
        host_header=host_header,
        ctx=ctx,
        boundary=boundary,
    )
    if isinstance(opened, JSONResponse):
        return opened

    async def guarded_generator() -> AsyncGenerator[bytes, None]:
        stream_window = ""
        chunk_count = 0
        last_probed_chunk = 0
        pending_frames: list[bytes] = []

        def _generic_sanitize_frames(block_reason: str) -> list[bytes]:
            debug_log_original(
                "response_stream_blocked",
                stream_window,
                reason=block_reason,
            )
            ctx.response_disposition = "block"
            if block_reason not in ctx.disposition_reasons:
                ctx.disposition_reasons.append(block_reason)
            ctx.enforcement_actions.append("stream:auto_sanitize")
            _maybe_log_dangerous_response_sample(
                ctx,
                stream_window,
                route=request_path,
                model=model,
                source="generic_stream_auto_sanitize",
                log_key="generic_stream_auto_sanitize",
            )
            sanitized_response = _build_sanitized_full_response(
                ctx, source_text=stream_window
            )
            logger.info(
                "generic stream auto-sanitized request_id=%s reason=%s",
                ctx.request_id,
                block_reason,
            )
            info_log_sanitized(
                "generic_stream_sanitized",
                sanitized_response,
                request_id=ctx.request_id,
                reason=block_reason,
            )
            return [
                _stream_confirmation_sse_chunk(
                    ctx, model, request_path, sanitized_response, None
                ),
                _stream_done_sse_chunk(),
            ]

        try:
            async for line in _iter_sse_frames(opened):
                payload_text = _extract_sse_data_payload_from_chunk(line)
                if payload_text is None:
                    yield line
                    continue

                if payload_text == "[DONE]":
                    if _needs_final_stream_probe(
                        chunk_count=chunk_count,
                        last_probed_chunk=last_probed_chunk,
                    ):
                        decision = await _run_stream_response_probe(
                            ctx=ctx,
                            pipeline=pipeline,
                            request_id=req.request_id,
                            session_id=req.session_id,
                            model=req.model,
                            base_reports=base_reports,
                            stream_window=stream_window,
                            chunk_count=chunk_count,
                            raw={"stream": True, "generic": True},
                            force_semantic=True,
                        )
                        last_probed_chunk = chunk_count
                        if decision:
                            for frame in _generic_sanitize_frames(decision):
                                yield frame
                            return
                    while pending_frames:
                        yield pending_frames.pop(0)
                    yield line
                    continue

                chunk_text = _extract_stream_text_from_event(payload_text)
                is_content_event = bool(chunk_text)
                if chunk_text:
                    stream_window = _trim_stream_window(stream_window, chunk_text)
                    chunk_count += 1
                    if (
                        chunk_count <= settings.stream_scan_interval_chunks
                        or chunk_count % settings.stream_scan_interval_chunks == 0
                    ):
                        block_reason = await _run_stream_response_probe(
                            ctx=ctx,
                            pipeline=pipeline,
                            request_id=req.request_id,
                            session_id=req.session_id,
                            model=req.model,
                            base_reports=base_reports,
                            stream_window=stream_window,
                            chunk_count=chunk_count,
                            raw={"stream": True, "generic": True},
                        )
                        last_probed_chunk = chunk_count
                        if block_reason:
                            for frame in _generic_sanitize_frames(block_reason):
                                yield frame
                            return

                if is_content_event:
                    pending_frames.append(line)
                    while len(pending_frames) > _resolve_holdback(settings.stream_scan_interval_chunks):
                        yield pending_frames.pop(0)
                    continue

                if _needs_final_stream_probe(
                    chunk_count=chunk_count,
                    last_probed_chunk=last_probed_chunk,
                ):
                    decision = await _run_stream_response_probe(
                        ctx=ctx,
                        pipeline=pipeline,
                        request_id=req.request_id,
                        session_id=req.session_id,
                        model=req.model,
                        base_reports=base_reports,
                        stream_window=stream_window,
                        chunk_count=chunk_count,
                        raw={"stream": True, "generic": True},
                        force_semantic=True,
                    )
                    last_probed_chunk = chunk_count
                    if decision:
                        for frame in _generic_sanitize_frames(decision):
                            yield frame
                        return

                while pending_frames:
                    yield pending_frames.pop(0)
                yield line

            if _needs_final_stream_probe(
                chunk_count=chunk_count,
                last_probed_chunk=last_probed_chunk,
            ):
                decision = await _run_stream_response_probe(
                    ctx=ctx,
                    pipeline=pipeline,
                    request_id=req.request_id,
                    session_id=req.session_id,
                    model=req.model,
                    base_reports=base_reports,
                    stream_window=stream_window,
                    chunk_count=chunk_count,
                    raw={"stream": True, "generic": True},
                    force_semantic=True,
                )
                last_probed_chunk = chunk_count
                if decision:
                    for frame in _generic_sanitize_frames(decision):
                        yield frame
                    return
            while pending_frames:
                yield pending_frames.pop(0)
        except RuntimeError as exc:
            detail = str(exc)
            reason = _stream_runtime_reason(detail)
            ctx.response_disposition = "block"
            ctx.disposition_reasons.append(reason)
            ctx.enforcement_actions.append(f"upstream:{reason}")
            logger.error(
                "generic stream upstream failure request_id=%s error=%s",
                ctx.request_id,
                detail,
            )
            yield _stream_error_sse_chunk(detail, code=reason)
            yield _stream_done_sse_chunk()
        except Exception:  # pragma: no cover - fail-safe
            detail = "gateway_internal_error"
            ctx.response_disposition = "block"
            ctx.disposition_reasons.append("gateway_internal_error")
            ctx.enforcement_actions.append("upstream:gateway_internal_error")
            logger.exception(
                "generic stream unexpected failure request_id=%s", ctx.request_id
            )
            yield _stream_error_sse_chunk(detail, code="gateway_internal_error")
            yield _stream_done_sse_chunk()
        finally:
            _write_audit_event(ctx, boundary=boundary)
            ctx.redaction_mapping.clear()

    return _build_streaming_response(guarded_generator())


async def _execute_generic_once(
    *,
    payload: dict[str, Any],
    request_headers: Mapping[str, str],
    request_path: str,
    boundary: dict | None,
    tenant_id: str = "default",
) -> JSONResponse | PlainTextResponse:
    request_id = str(payload.get("request_id") or f"generic-{int(time.time() * 1000)}")
    session_id = _derive_session_id(payload, request_id, request_headers)
    model = str(payload.get("model") or payload.get("target_model") or "generic-model")
    ctx = RequestContext(
        request_id=request_id,
        session_id=session_id,
        route=request_path,
        tenant_id=tenant_id,
    )
    ctx.redaction_whitelist_keys = _extract_redaction_whitelist_keys(request_headers)
    policy_engine.resolve(
        ctx, policy_name=payload.get("policy", settings.default_policy)
    )
    filter_mode = _apply_filter_mode(ctx, request_headers)
    logger.info(
        "generic proxy start request_id=%s route=%s", ctx.request_id, request_path
    )

    host_header = ""
    try:
        upstream_base, connect_bases, host_header = await _resolve_upstream_base(
            request_headers
        )
        upstream_url = _build_upstream_url(request_path, upstream_base)
        connect_urls = _build_connect_urls_for_path(request_path, connect_bases)
        logger.debug(
            "generic proxy upstream request_id=%s base=%s url=%s",
            ctx.request_id,
            safe_url_for_log(upstream_base),
            safe_url_for_log(upstream_url),
        )
    except ValueError as exc:
        logger.warning(
            "invalid upstream base request_id=%s error=%s", ctx.request_id, exc
        )
        return _error_response(
            status_code=400,
            reason="invalid_upstream_base",
            detail=str(exc),
            ctx=ctx,
            boundary=boundary,
        )

    forward_headers = _with_trace_forward_headers(
        _build_forward_headers(request_headers), ctx.request_id
    )
    if filter_mode == "passthrough":
        return await _forward_json_passthrough(
            ctx=ctx,
            payload=payload,
            upstream_url=upstream_url,
            forward_headers=forward_headers,
            connect_urls=connect_urls,
            host_header=host_header,
            boundary=boundary,
            on_success=_passthrough_any_response,
            log_label="generic proxy",
        )

    if _should_bypass_filters_for_whitelist(upstream_base, boundary):
        try:
            status_code, upstream_body = await _forward_json_with_pinning(
                url=upstream_url,
                payload=payload,
                headers=forward_headers,
                connect_urls=connect_urls,
                host_header=host_header,
            )
        except RuntimeError as exc:
            logger.error(
                "generic upstream unreachable request_id=%s error=%s",
                ctx.request_id,
                exc,
            )
            return _error_response(
                status_code=502,
                reason="upstream_unreachable",
                detail=str(exc),
                ctx=ctx,
                boundary=boundary,
            )
        if status_code >= 400:
            detail = _safe_error_detail(upstream_body)
            return _error_response(
                status_code=status_code,
                reason="upstream_http_error",
                detail=detail,
                ctx=ctx,
                boundary=boundary,
            )
        ctx.enforcement_actions.append("upstream_whitelist:direct_allow")
        ctx.security_tags.add("upstream_whitelist_bypass")
        _write_audit_event(ctx, boundary=boundary)
        return _passthrough_any_response(upstream_body)

    analysis_text = _extract_generic_analysis_text(payload)
    debug_log_original(
        "request_before_filters", analysis_text or "[NON_TEXT_PAYLOAD]", max_len=180
    )
    req = InternalRequest(
        request_id=request_id,
        session_id=session_id,
        route=request_path,
        model=model,
        messages=[
            InternalMessage(
                role="user",
                content=analysis_text or "[NON_TEXT_PAYLOAD]",
                source="user",
            )
        ],
        metadata={"raw": payload},
    )

    pipeline = _get_pipeline()
    sanitized_req = await _run_request_pipeline(pipeline, req, ctx)
    logger.debug(
        "generic proxy request evaluated request_id=%s disposition=%s reasons=%s",
        ctx.request_id,
        ctx.request_disposition,
        ctx.disposition_reasons,
    )
    if ctx.request_disposition == "block":
        block_reason = (
            ctx.disposition_reasons[-1]
            if ctx.disposition_reasons
            else "request_blocked"
        )
        debug_log_original(
            "request_blocked",
            analysis_text or "[NON_TEXT_PAYLOAD]",
            reason=block_reason,
        )
        return _error_response(
            status_code=403,
            reason="request_blocked",
            detail="generic provider request blocked by security policy",
            ctx=ctx,
            boundary=boundary,
        )
    # Generic provider schemas are not rewritten for sanitize. Use block-on-sanitize to avoid unsafe partial mutations.
    if ctx.request_disposition == "sanitize" and sanitized_req.messages[0].content != (
        analysis_text or "[NON_TEXT_PAYLOAD]"
    ):
        return _error_response(
            status_code=403,
            reason="generic_request_sanitize_unsupported",
            detail="generic provider payload requires sanitize but schema-safe rewrite is unavailable",
            ctx=ctx,
            boundary=boundary,
        )

    try:
        upstream_payload = await _run_payload_transform(
            _build_generic_upstream_payload,
            payload,
            request_id=ctx.request_id,
            session_id=ctx.session_id,
            route=request_path,
            whitelist_keys=ctx.redaction_whitelist_keys,
        )
    except ValueError as exc:
        if _is_payload_shape_violation_error(exc):
            return _payload_shape_violation_response(
                exc=exc, ctx=ctx, boundary=boundary
            )
        raise

    try:
        status_code, upstream_body = await _forward_json_with_pinning(
            url=upstream_url,
            payload=upstream_payload,
            headers=forward_headers,
            connect_urls=connect_urls,
            host_header=host_header,
        )
    except RuntimeError as exc:
        logger.error(
            "generic upstream unreachable request_id=%s error=%s", ctx.request_id, exc
        )
        return _error_response(
            status_code=502,
            reason="upstream_unreachable",
            detail=str(exc),
            ctx=ctx,
            boundary=boundary,
        )

    if status_code >= 400:
        detail = _safe_error_detail(upstream_body)
        return _error_response(
            status_code=status_code,
            reason="upstream_http_error",
            detail=detail,
            ctx=ctx,
            boundary=boundary,
        )

    upstream_text = _extract_generic_analysis_text(upstream_body)
    capped_upstream_text = _cap_response_text(upstream_text, ctx)
    internal_resp = InternalResponse(
        request_id=req.request_id,
        session_id=req.session_id,
        model=req.model,
        output_text=capped_upstream_text,
        raw=upstream_body
        if isinstance(upstream_body, dict)
        else {"raw_text": str(upstream_body)},
    )
    await _run_response_pipeline(pipeline, internal_resp, ctx)
    if settings.enable_semantic_module:
        await _apply_semantic_review(ctx, internal_resp.output_text, phase="response")
    logger.debug(
        "generic proxy response evaluated request_id=%s disposition=%s reasons=%s",
        ctx.request_id,
        ctx.response_disposition,
        ctx.disposition_reasons,
    )
    # Three exits, in this order. The auto-obfuscation branch has to come first:
    # a response that needs confirmation must not go back near-verbatim just
    # because a surgical rewrite also set the sanitize disposition.
    if _needs_confirmation(ctx):
        _maybe_log_dangerous_response_sample(
            ctx,
            capped_upstream_text,
            route=request_path,
            model=model,
            source="generic_auto_sanitize",
            log_key="generic_auto_sanitize",
        )
        # The pipeline's own text, not the pre-pipeline capture above -- same
        # reason as the messages route. This exit replaces the whole body, so
        # the pre-pipeline text was the only thing the client got back.
        sanitized_text = _build_sanitized_full_response(
            ctx, source_text=internal_resp.output_text
        )
        ctx.response_disposition = "sanitize"
        ctx.enforcement_actions.append("auto_sanitize:hit_fragments_obfuscated")
        logger.info(
            "generic proxy auto-sanitized (no confirmation) request_id=%s",
            ctx.request_id,
        )
        info_log_sanitized(
            "generic_proxy_sanitized", sanitized_text, request_id=ctx.request_id
        )
        _write_audit_event(ctx, boundary=boundary)
        ctx.redaction_mapping.clear()
        # Whole-body replacement, shape deliberately not preserved: a blocked
        # answer should not come back wearing the provider's own schema.
        return _passthrough_any_response(
            {"sanitized_text": sanitized_text}
            if isinstance(upstream_body, dict)
            else sanitized_text
        )

    if ctx.response_disposition == "sanitize":
        _write_audit_event(ctx, boundary=boundary)
        logger.info(
            "generic proxy sanitized request_id=%s route=%s",
            ctx.request_id,
            request_path,
        )
        # Surgical rewrite: obfuscate the hit fragments inside every string leaf
        # and keep the schema. Collapsing a dict body to a single
        # ``sanitized_text`` key destroyed the shape embeddings / rerank clients
        # parse.
        #
        # The exact-value pass runs first because this branch used to return
        # ``internal_resp.output_text``, which the response pipeline's
        # ExactValueRedactionFilter had already rewritten. Fragment obfuscation
        # only touches dangerous-command regions, so without this the sanitize
        # disposition would hand back configured values that the allow
        # disposition redacts — the stricter path returning the less redacted
        # body. Restoration is not repeated here: that one is a reveal.
        #
        # chat / responses / messages get the same pass inside their own
        # ``patch_*_response_body`` (``renderers._exact_value_redacted_body``).
        # This route has no patch_* renderer of its own, so it says it here;
        # all four exits are one rule, and changing one means changing four.
        redacted = renderers.apply_exact_values_to_body(upstream_body)
        rendered = (
            renderers.sanitize_nested_text_value(
                redacted, ctx, ops=_NON_STREAM_RENDER_OPS
            )
            if isinstance(redacted, dict)
            else _sanitize_hit_fragments(str(redacted), ctx)
        )
        ctx.redaction_mapping.clear()
        return _passthrough_any_response(rendered)

    _write_audit_event(ctx, boundary=boundary)
    logger.info(
        "generic proxy completed request_id=%s route=%s", ctx.request_id, request_path
    )
    # Explicitly generic: a provider body has no known schema, so it must never
    # be written back as if it were chat/responses/messages even if the subpath
    # happens to look like one of them.
    rendered = _apply_pipeline_text_to_body(
        "generic", upstream_body, internal_resp, ctx
    )
    ctx.redaction_mapping.clear()
    return _passthrough_any_response(rendered)


def _redact_multipart_text_fields(
    fields: list[tuple[Any, str]],
    *,
    whitelist_keys: set[str] | None,
    request_path: str,
) -> tuple[list[tuple[str, str]], list[dict[str, Any]]]:
    """Redact multipart text fields. File bytes are not in ``fields``.

    One call covers the whole form so the event loop yields once per request,
    not once per field.
    """
    cleaned: list[tuple[str, str]] = []
    hits: list[dict[str, Any]] = []
    for key, raw_text in fields:
        # Lowercased for the membership test only. The value handed to the
        # redactors stays the caller's own spelling, so one form key does not
        # get two different ``field`` values in the audit rows.
        if str(key).strip().lower() in _MEDIA_LOCATOR_FIELDS:
            # Same treatment the JSON forward paths give a locator: the
            # credential-only set, per-parameter query rewriting, and a
            # whole-value replacement if the result stops being a fetchable
            # URL. These were scanned for the audit log and then forwarded
            # verbatim, so a presigned link carrying a credential query left
            # the gateway intact — multipart was the one surface that fix
            # did not reach.
            text, node_hits = _redact_media_locator(
                raw_text,
                role="user",
                path=f"multipart.{key}",
                field=str(key),
                whitelist_keys=whitelist_keys,
            )
        else:
            # Derived from the route, like every other forward-path call.
            # role="user" is in the relaxed-roles set, and falling through to
            # that default rewrote multipart with the relaxed set while the
            # pipeline scored the same fields with the full one. These routes
            # are not on the low-false-positive list, so the answer is the
            # full set.
            text, node_hits = _sanitize_text_for_upstream_with_hits(
                raw_text,
                role="user",
                path=f"multipart.{key}",
                field=str(key),
                whitelist_keys=whitelist_keys,
                relaxed_patterns=is_low_false_positive_route(request_path),
            )
        hits.extend(node_hits)
        cleaned.append((str(key), text))
    return cleaned, hits


def _strip_content_type_header(headers: Mapping[str, str]) -> dict[str, str]:
    copied = dict(headers)
    for key in list(copied):
        if key.lower() == "content-type":
            del copied[key]
    return copied


async def _execute_multipart_once(
    *,
    request: Request,
    request_headers: Mapping[str, str],
    request_path: str,
    boundary: dict | None,
    tenant_id: str = "default",
) -> JSONResponse | PlainTextResponse:
    request_id = f"multipart-{uuid.uuid4().hex[:12]}"
    token_hint = _header_lookup(request_headers, "x-aegis-token-hint")
    session_id = f"{token_hint}:{request_id}" if token_hint else request_id
    ctx = RequestContext(
        request_id=request_id,
        session_id=session_id,
        route=request_path,
        tenant_id=tenant_id,
    )
    ctx.redaction_whitelist_keys = _extract_redaction_whitelist_keys(request_headers)
    policy_engine.resolve(ctx, policy_name=settings.default_policy)
    filter_mode = _apply_filter_mode(ctx, request_headers)
    logger.info("multipart proxy start request_id=%s route=%s", request_id, request_path)

    host_header = ""
    try:
        upstream_base, connect_bases, host_header = await _resolve_upstream_base(
            request_headers
        )
        upstream_url = _build_upstream_url(request_path, upstream_base)
        connect_urls = _build_connect_urls_for_path(request_path, connect_bases)
    except ValueError:
        logger.warning("invalid upstream base request_id=%s", request_id)
        return _error_response(
            status_code=400,
            reason="invalid_upstream_base",
            detail="invalid_upstream_base",
            ctx=ctx,
            boundary=boundary,
        )

    data: list[tuple[str, str]] = []
    files: list[tuple[str, tuple[str, bytes, str]]] = []
    redaction_hits: list[dict[str, Any]] = []
    whitelist_keys = ctx.redaction_whitelist_keys
    pending_text: list[tuple[Any, str]] = []

    async with request.form() as form:
        for key, value in form.multi_items():
            if isinstance(value, UploadFile):
                filename = str(value.filename or "blob")
                content_type = str(value.content_type or "application/octet-stream")
                try:
                    content = await value.read()
                finally:
                    await value.close()
                files.append((str(key), (filename, content, content_type)))
                continue

            raw_text = str(value)
            if filter_mode == "passthrough":
                data.append((str(key), raw_text))
                continue
            pending_text.append((key, raw_text))

    if pending_text:
        # Same pool as the JSON builders. The field walk used to run here, on
        # the event loop, between two awaits.
        cleaned_fields, redaction_hits = await run_request_redaction_offloop(
            _redact_multipart_text_fields,
            pending_text,
            whitelist_keys=whitelist_keys,
            request_path=request_path,
        )
        data.extend(cleaned_fields)

    if filter_mode != "passthrough":
        analysis_parts = [value for _, value in data]
        if files:
            analysis_parts.append("[BINARY_CONTENT]")
        analysis_text = " ".join(part for part in analysis_parts if part).strip()
        if (
            settings.max_content_length_per_message > 0
            and len(analysis_text) > settings.max_content_length_per_message
        ):
            analysis_text = analysis_text[: settings.max_content_length_per_message]
        model = next((v for k, v in data if k == "model"), "generic-model")
        req = InternalRequest(
            request_id=request_id,
            session_id=session_id,
            route=request_path,
            model=model,
            messages=[
                InternalMessage(
                    role="user",
                    content=analysis_text or "[NON_TEXT_PAYLOAD]",
                    source="user",
                )
            ],
            metadata={"raw": {"multipart": True}},
        )
        pipeline = _get_pipeline()
        await _run_request_pipeline(pipeline, req, ctx)
        if ctx.request_disposition == "block":
            return _error_response(
                status_code=403,
                reason="request_blocked",
                detail="multipart request blocked by security policy",
                ctx=ctx,
                boundary=boundary,
            )

    if redaction_hits:
        sample = redaction_hits[:_MAX_REDACTION_HIT_LOG_ITEMS]
        logger.warning(
            "multipart input redaction request_id=%s route=%s hits=%d positions=%s truncated=%s",
            request_id,
            request_path,
            len(redaction_hits),
            sample,
            len(redaction_hits) > _MAX_REDACTION_HIT_LOG_ITEMS,
        )

    forward_headers = _with_trace_forward_headers(
        _build_forward_headers(request_headers), request_id
    )
    # Let httpx build a correct multipart boundary.
    forward_headers = _strip_content_type_header(forward_headers)

    try:
        status_code, upstream_body = await _forward_multipart_with_pinning(
            url=upstream_url,
            data=data,
            files=files,
            headers=forward_headers,
            connect_urls=connect_urls,
            host_header=host_header,
        )
    except RuntimeError as exc:
        logger.error(
            "multipart upstream unreachable request_id=%s error=%s", request_id, exc
        )
        return _error_response(
            status_code=502,
            reason="upstream_unreachable",
            detail=str(exc),
            ctx=ctx,
            boundary=boundary,
        )

    if status_code >= 400:
        detail = _safe_error_detail(upstream_body)
        return _error_response(
            status_code=status_code,
            reason="upstream_http_error",
            detail=detail,
            ctx=ctx,
            boundary=boundary,
        )

    _write_audit_event(ctx, boundary=boundary)
    if isinstance(upstream_body, dict):
        return JSONResponse(status_code=status_code, content=upstream_body)
    return PlainTextResponse(status_code=status_code, content=str(upstream_body))


@router.post("/chat/completions")
async def chat_completions(payload: dict, request: Request):
    policy_result = _apply_provider_model_policy(payload, request)
    if isinstance(policy_result, JSONResponse):
        return policy_result
    payload = policy_result
    rollout_key = _chat_entrypoint_rollout_key(payload)
    if _forwarding_kernel_rollout_is_live(rollout_key):
        intent = classify_forwarding_intent(
            entry_path="/v1/chat/completions",
            payload=payload,
        )
        if (
            _has_mixed_messages_and_input_payload(payload)
            and intent.target_path != "/v1/chat/completions"
        ):
            _log_forwarding_route_decision(
                payload=payload,
                entry_route="/v1/chat/completions",
                detected_contract=intent.detected_contract,
                target_path="/v1/chat/completions",
                path_version="forwarding_kernel",
                fallback_reason="mixed_payload_fail_closed",
            )
        elif intent.target_path == "/v1/responses":
            _log_forwarding_route_decision(
                payload=payload,
                entry_route="/v1/chat/completions",
                detected_contract=intent.detected_contract,
                target_path="/v1/responses",
                path_version="forwarding_kernel",
            )
            return await _handle_responses_payload_on_chat_endpoint(payload, request)
    elif _legacy_chat_redirects_to_responses(payload):
        _log_forwarding_route_decision(
            payload=payload,
            entry_route="/v1/chat/completions",
            detected_contract="responses",
            target_path="/v1/responses",
            path_version="legacy",
            fallback_reason="gate_disabled",
        )
        return await _handle_responses_payload_on_chat_endpoint(payload, request)

    _log_request_if_debug(request, payload, "/v1/chat/completions")
    boundary = getattr(request.state, "security_boundary", {})
    gateway_headers = _effective_gateway_headers(request)
    preview = await prepare_chat_security_view(
        payload=payload,
        request_headers=gateway_headers,
        boundary=boundary,
    )
    if isinstance(preview, SecurityPreviewError):
        return _error_response(
            status_code=preview.status_code,
            reason=preview.reason,
            detail=preview.detail,
            ctx=preview.ctx,
            boundary=boundary,
        )
    ctx_preview = preview.ctx
    tenant_id = ctx_preview.tenant_id

    if _should_stream(payload):
        return await _execute_chat_stream_once(
            payload=payload,
            request_headers=gateway_headers,
            request_path=_request_target_path(request),
            boundary=boundary,
            tenant_id=tenant_id,
            forced_upstream_base=None,
        )

    return await _execute_chat_once(
        payload=payload,
        request_headers=gateway_headers,
        request_path=_request_target_path(request),
        boundary=boundary,
        tenant_id=tenant_id,
        skip_confirmation=False,
        forced_upstream_base=None,
    )


@router.post("/responses")
async def responses(payload: dict, request: Request):
    policy_result = _apply_provider_model_policy(payload, request)
    if isinstance(policy_result, JSONResponse):
        return policy_result
    payload = policy_result
    rollout_key = _responses_entrypoint_rollout_key(payload)
    should_redirect_to_chat = _legacy_responses_redirects_to_chat(payload)
    if _forwarding_kernel_rollout_is_live(rollout_key):
        intent = classify_forwarding_intent(
            entry_path="/v1/responses",
            payload=payload,
        )
        if (
            _has_mixed_messages_and_input_payload(payload)
            and intent.target_path == "/v1/chat/completions"
        ):
            should_redirect_to_chat = False
            _log_forwarding_route_decision(
                payload=payload,
                entry_route="/v1/responses",
                detected_contract=intent.detected_contract,
                target_path="/v1/responses",
                path_version="forwarding_kernel",
                fallback_reason="mixed_payload_fail_closed",
            )
        else:
            should_redirect_to_chat = intent.target_path == "/v1/chat/completions"
            if should_redirect_to_chat:
                _log_forwarding_route_decision(
                    payload=payload,
                    entry_route="/v1/responses",
                    detected_contract=intent.detected_contract,
                    target_path="/v1/chat/completions",
                    path_version="forwarding_kernel",
                )

    if should_redirect_to_chat:
        if not _forwarding_kernel_rollout_is_live(rollout_key):
            _log_forwarding_route_decision(
                payload=payload,
                entry_route="/v1/responses",
                detected_contract="chat",
                target_path="/v1/chat/completions",
                path_version="legacy",
                fallback_reason="gate_disabled",
            )
        request.scope["aegis_upstream_route_path"] = "/v1/chat/completions"
        logger.info(
            "responses format_redirect: payload has 'messages' without 'input', "
            "redirecting to chat handler"
        )
        redirected = await chat_completions(payload, request)
        req_preview = await _run_payload_transform(to_internal_chat, payload)
        if isinstance(redirected, StreamingResponse):
            return coerce_chat_stream_to_responses_stream(
                redirected,
                request_id=req_preview.request_id,
                model=req_preview.model,
            )
        return coerce_chat_output_to_responses_output(
            redirected,
            fallback_request_id=req_preview.request_id,
            fallback_session_id=req_preview.session_id,
            fallback_model=req_preview.model,
            text_extractor=_extract_chat_output_text,
        )

    _log_request_if_debug(request, payload, "/v1/responses")
    boundary = getattr(request.state, "security_boundary", {})
    gateway_headers = _effective_gateway_headers(request)
    preview = await prepare_responses_security_view(
        payload=payload,
        request_headers=gateway_headers,
        boundary=boundary,
    )
    if isinstance(preview, SecurityPreviewError):
        return _error_response(
            status_code=preview.status_code,
            reason=preview.reason,
            detail=preview.detail,
            ctx=preview.ctx,
            boundary=boundary,
        )
    ctx_preview = preview.ctx
    req_preview = preview.request
    tenant_id = ctx_preview.tenant_id

    if _should_stream(payload):
        return await _execute_responses_stream_once(
            payload=payload,
            request_headers=gateway_headers,
            request_path=_request_target_path(request),
            boundary=boundary,
            tenant_id=tenant_id,
            forced_upstream_base=None,
        )

    return await _execute_responses_once(
        payload=payload,
        request_headers=gateway_headers,
        request_path=_request_target_path(request),
        boundary=boundary,
        tenant_id=tenant_id,
        skip_confirmation=False,
        forced_upstream_base=None,
    )


@router.post("/messages")
async def messages(payload: dict, request: Request):
    """Anthropic /v1/messages endpoint.

    - No compat marker: passed through as-is to an Anthropic-compatible upstream (the security
      pipeline still applies).
    - compat=openai_chat (injected through the token config):
      Messages → Chat Completions conversion → forward upstream → response converted back to
      Messages format.
    """
    policy_result = _apply_provider_model_policy(payload, request)
    if isinstance(policy_result, JSONResponse):
        return policy_result
    payload = policy_result
    _log_request_if_debug(request, payload, "/v1/messages")
    boundary = getattr(request.state, "security_boundary", {})
    gateway_headers = _effective_gateway_headers(request)
    preview = await prepare_messages_security_view(
        payload=payload,
        request_headers=gateway_headers,
        boundary=boundary,
    )
    if isinstance(preview, SecurityPreviewError):
        return _error_response(
            status_code=preview.status_code,
            reason=preview.reason,
            detail=preview.detail,
            ctx=preview.ctx,
            boundary=boundary,
        )
    ctx_preview = preview.ctx
    tenant_id = ctx_preview.tenant_id

    compat_mode = str(request.scope.get("aegis_compat") or "")
    rollout_key = _messages_entrypoint_rollout_key(payload, compat_mode)
    should_redirect_to_responses = _legacy_messages_redirects_to_responses(
        payload, compat_mode
    )
    if _forwarding_kernel_rollout_is_live(rollout_key):
        intent = classify_forwarding_intent(
            entry_path="/v1/messages",
            payload=payload,
            compat_mode=compat_mode,
        )
        if (
            _has_mixed_messages_and_input_payload(payload)
            and intent.target_path == "/v1/responses"
            and intent.compat_mode == "openai_chat"
        ):
            should_redirect_to_responses = False
            _log_forwarding_route_decision(
                payload=payload,
                entry_route="/v1/messages",
                detected_contract=intent.detected_contract,
                target_path="/v1/messages",
                path_version="forwarding_kernel",
                fallback_reason="mixed_payload_fail_closed",
            )
        else:
            should_redirect_to_responses = (
                intent.target_path == "/v1/responses"
                and intent.compat_mode == "openai_chat"
            )
            if should_redirect_to_responses:
                _log_forwarding_route_decision(
                    payload=payload,
                    entry_route="/v1/messages",
                    detected_contract=intent.detected_contract,
                    target_path="/v1/responses",
                    path_version="forwarding_kernel",
                )

    # --- compat detection: is a Messages → Chat Completions conversion needed? ---
    if should_redirect_to_responses:
        if not _forwarding_kernel_rollout_is_live(rollout_key):
            _log_forwarding_route_decision(
                payload=payload,
                entry_route="/v1/messages",
                detected_contract="messages",
                target_path="/v1/responses",
                path_version="legacy",
                fallback_reason="gate_disabled",
            )
        return await _messages_compat_openai_chat(
            payload=payload,
            request=request,
            gateway_headers=gateway_headers,
            boundary=boundary,
            tenant_id=tenant_id,
        )

    # --- pass through as-is: the upstream is an Anthropic-compatible API ---
    request_path = _request_target_path(request, fallback_path="/v1/messages")

    if _should_stream(payload):
        return await _execute_messages_stream_once(
            payload=payload,
            request_headers=gateway_headers,
            request_path=request_path,
            boundary=boundary,
            tenant_id=tenant_id,
        )

    return await _execute_messages_once(
        payload=payload,
        request_headers=gateway_headers,
        request_path=request_path,
        boundary=boundary,
        tenant_id=tenant_id,
    )


async def _messages_compat_openai_chat(
    *,
    payload: dict,
    request: Request,
    gateway_headers: dict[str, str],
    boundary: dict | None,
    tenant_id: str,
) -> JSONResponse | StreamingResponse:
    """Messages → Responses conversion path.

    1. Convert the Anthropic Messages payload into an OpenAI Responses payload
    2. Forward it upstream through the existing responses execution path
    3. Convert the response back into Anthropic Messages format
    """
    original_model = payload.get("model", "unknown-model")
    model_map = request.scope.get("aegis_model_map") or {}
    default_model = request.scope.get("aegis_default_model")

    # Convert the request: Messages → Responses
    try:
        resp_payload = messages_payload_to_responses_payload(
            payload,
            model_map=model_map,
            default_model=default_model,
        )
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"error": str(exc)})
    logger.info(
        "messages_compat converting model=%s->%s stream=%s",
        original_model,
        resp_payload.get("model"),
        resp_payload.get("stream"),
    )

    # Forward using the /v1/responses path
    responses_request_path = "/v1/responses"

    if _should_stream(resp_payload):
        # streaming: Responses stream → Messages stream
        resp_stream = await _execute_responses_stream_once(
            payload=resp_payload,
            request_headers=gateway_headers,
            request_path=responses_request_path,
            boundary=boundary,
            tenant_id=tenant_id,
            forced_upstream_base=None,
        )
        if isinstance(resp_stream, StreamingResponse):
            return coerce_responses_stream_to_messages_stream(
                resp_stream,
                original_model=original_model,
            )
        return resp_stream

    # non-streaming: Responses response → Messages response
    resp_result = await _execute_responses_once(
        payload=resp_payload,
        request_headers=gateway_headers,
        request_path=responses_request_path,
        boundary=boundary,
        tenant_id=tenant_id,
        skip_confirmation=False,
        forced_upstream_base=None,
    )
    if isinstance(resp_result, (JSONResponse, PlainTextResponse)):
        return resp_result
    if isinstance(resp_result, dict):
        return JSONResponse(
            content=responses_response_to_messages_response(
                resp_result, original_model=original_model
            )
        )
    return resp_result


@router.post("/files")
async def files(request: Request):
    """Raw/multipart pass-through for OpenAI Files API."""
    boundary = getattr(request.state, "security_boundary", {})
    gateway_headers = _effective_gateway_headers(request)
    tenant_id = _resolve_tenant_id(payload=None, headers=gateway_headers, boundary=boundary)
    return await _execute_multipart_once(
        request=request,
        request_headers=gateway_headers,
        request_path="/v1/files",
        boundary=boundary,
        tenant_id=tenant_id,
    )


@router.post("/images/edits")
async def images_edits(request: Request):
    """Raw/multipart pass-through for OpenAI Images edits API."""
    boundary = getattr(request.state, "security_boundary", {})
    gateway_headers = _effective_gateway_headers(request)
    tenant_id = _resolve_tenant_id(payload=None, headers=gateway_headers, boundary=boundary)
    return await _execute_multipart_once(
        request=request,
        request_headers=gateway_headers,
        request_path="/v1/images/edits",
        boundary=boundary,
        tenant_id=tenant_id,
    )


@router.post("/images/variations")
async def images_variations(request: Request):
    """Raw/multipart pass-through for OpenAI Images variations API."""
    boundary = getattr(request.state, "security_boundary", {})
    gateway_headers = _effective_gateway_headers(request)
    tenant_id = _resolve_tenant_id(payload=None, headers=gateway_headers, boundary=boundary)
    return await _execute_multipart_once(
        request=request,
        request_headers=gateway_headers,
        request_path="/v1/images/variations",
        boundary=boundary,
        tenant_id=tenant_id,
    )


@router.post("/{subpath:path}")
async def generic_provider_proxy(subpath: str, payload: dict, request: Request):
    policy_result = _apply_provider_model_policy(payload, request)
    if isinstance(policy_result, JSONResponse):
        return policy_result
    payload = policy_result
    normalized = subpath.strip("/")
    route_base_path = f"/v1/{normalized}" if normalized else "/v1"
    route_path = _request_target_path(request, fallback_path=route_base_path)
    _log_request_if_debug(request, payload, route_path)
    logger.info("generic proxy route hit subpath=%s", normalized)
    if normalized in {"chat/completions", "responses", "messages"}:
        return JSONResponse(status_code=404, content={"error": "not_found"})

    boundary = getattr(request.state, "security_boundary", {})
    gateway_headers = _effective_gateway_headers(request)
    tenant_id = _resolve_tenant_id(
        payload=payload, headers=gateway_headers, boundary=boundary
    )

    if _should_stream(payload):
        return await _execute_generic_stream_once(
            payload=payload,
            request_headers=gateway_headers,
            request_path=route_path,
            boundary=boundary,
            tenant_id=tenant_id,
        )

    return await _execute_generic_once(
        payload=payload,
        request_headers=gateway_headers,
        request_path=route_path,
        boundary=boundary,
        tenant_id=tenant_id,
    )
