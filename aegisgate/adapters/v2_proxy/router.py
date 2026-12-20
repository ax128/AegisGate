"""v2 generic HTTP proxy with independent request/response safety chain."""

from __future__ import annotations

import asyncio
import codecs
from dataclasses import dataclass
import json
import logging
import re
from contextlib import AsyncExitStack
from functools import lru_cache
from typing import Any, AsyncGenerator, Mapping
from urllib.parse import urlparse

import ipaddress

import httpx
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from aegisgate.config.field_patterns import compile_field_value_patterns
from aegisgate.config.security_rules import (
    load_security_rules,
    merged_builtin_rule_section,
    pii_validator_names,
    rule_enabled,
    select_relaxed_pii_patterns,
)
from aegisgate.util.checksums import enforced_validator_rejects, pattern_keeps_a_match
from aegisgate.util.ip_safety import (
    resolve_public_ips,
    bound_connect_url,
    request_host_header,
)
from aegisgate.config.redact_values import load_redact_values, replace_exact_values
from aegisgate.config.settings import settings
from aegisgate.util.base64_detect import looks_like_base64_blob
from aegisgate.util.logger import logger
from aegisgate.util.masking import (
    NORMALIZED_MATCH_MASK,
    mask_for_log,
    redact_payload_for_log,
)
from aegisgate.core.request_limits import (
    RequestBodyLimitError,
    read_request_body_limited,
)
from aegisgate.util.safe_logging import safe_url_for_log
from aegisgate.util.rule_regex import RulePattern, compile_rule_regex
from aegisgate.util.redaction_whitelist import (
    normalize_whitelist_keys,
    protected_spans_for_text,
    range_overlaps_protected,
)
from aegisgate.util.text_normalize import (
    build_haystacks,
    strip_invisibles,
)

router = APIRouter()

_ALL_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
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
_V2_MAX_MATCH_IDS = 24
_DEBUG_REQUEST_BODY_MAX_CHARS = 32000
_STREAM_FLAG_DETECT_MAX_BYTES = 16_384
_V2_STREAM_PROBE_WINDOW_CHARS = 8_192
_SSE_DONE_RECOVERY_CHUNK = b"data: [DONE]\n\n"
_SSE_DONE_DETECT_TAIL_CHARS = 64
_REDACTION_WHITELIST_HEADER = "x-aegis-redaction-whitelist"
_DEBUG_HEADERS_REDACT = frozenset(
    {
        "authorization",
        "gateway-key",
        "x-aegis-signature",
        "x-aegis-timestamp",
        "x-aegis-nonce",
    }
)
# The V2 PII id set is no longer declared here. It was a hard-coded frozenset of
# 15 ids that shadowed ``redaction.relaxed_pii_ids``: editing the YAML changed
# V1 and left V2 alone, with nothing in the config surface to reveal it. The
# split turned out to be one id wide on the PII layer — V2 additionally ran
# COOKIE_SESSION, and V1 ran nothing V2 did not — plus FIELD_SECRET/AUTH_BEARER,
# which are ``field_value_patterns`` ids that all three layers now compile from
# ``aegisgate.config.field_patterns``. COOKIE_SESSION moved into the shared
# default so the convergence cost no coverage on either side. See
# _v2_relaxed_redaction_patterns.
_V2_NON_CONTENT_KEYS = frozenset(
    {"id", "call_id", "tool_call_id", "type", "role", "name", "status"}
)
_V2_SKIP_REDACTION_FIELDS = frozenset(
    {
        # encryption/cipher blobs should be forwarded as-is to avoid breaking payload semantics
        "encrypted_content",
        "encrypted_payload",
        "encrypted_text",
        "ciphertext",
        "cipher",
        "iv",
        "nonce",
        "tag",
        "auth_tag",
        "mac",
        "hmac",
        "signature",
        "sig",
        "ephemeral_key",
        "ephemeral_public_key",
    }
)
_V2_HTTP_ATTACK_REASON_MAP: dict[str, str] = {
    "web_sqli_union_select": "检测到 SQL 注入特征（UNION SELECT）",
    "web_sqli_tautology": "检测到 SQL 注入特征（恒真条件）",
    "web_sqli_time_blind": "检测到 SQL 注入特征（时间盲注）",
    "web_xss": "检测到 XSS/脚本注入特征",
    "web_xss_script_event": "检测到 XSS/脚本注入特征",
    "web_command_injection_chain": "检测到命令注入链特征",
    "web_path_traversal": "检测到路径穿越特征",
    "web_xxe_external_entity": "检测到 XXE 外部实体注入特征",
    "web_ssti_or_log4shell": "检测到 SSTI/Log4Shell 注入特征",
    "web_ssrf_metadata": "检测到 SSRF 元数据访问特征",
    "web_crlf_header_injection": "检测到 CRLF 头注入特征",
    "web_http_smuggling_cl_te": "检测到响应正文中嵌入的 HTTP 走私特征（CL.TE）",
    "web_http_smuggling_te_cl": "检测到响应正文中嵌入的 HTTP 走私特征（TE.CL）",
    "web_http_smuggling_te_te": "检测到响应正文中嵌入的 HTTP 走私特征（TE.TE）",
    "web_http_response_splitting": "检测到响应正文中嵌入的 HTTP 响应拆分特征",
    "web_http_obs_fold_header": "检测到响应正文中嵌入的 HTTP 头折叠/混淆特征",
}
_V2_DANGER_FRAGMENT_NOTICE = "【AegisGate已处理危险疑似片段】"
_V2_SENSITIVE_QUERY_KEY_PARTS = (
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "token",
    "password",
    "passwd",
    "secret",
    "signature",
    "credential",
)

_v2_async_client: httpx.AsyncClient | None = None
_v2_client_lock = asyncio.Lock()
# Only connection failures before request transmission are safe to retry on a
# different resolved IP. Read/write/protocol errors may happen after the
# upstream already performed a non-idempotent operation.
_V2_FAILOVER_ERRORS = (httpx.ConnectError, httpx.ConnectTimeout)


@dataclass(frozen=True)
class _V2ValidatedTarget:
    original_url: str
    connect_urls: tuple[str, ...]
    request_host: str
    sni_hostname: str | None


def _parse_host_allowlist(raw: str) -> tuple[set[str], tuple[str, ...]]:
    exact: set[str] = set()
    suffixes: list[str] = []
    seen_suffixes: set[str] = set()
    for token in raw.split(","):
        value = token.strip().lower()
        if not value:
            continue
        if value.startswith("*."):
            value = value[2:]
        elif value.startswith("."):
            value = value[1:]
        if not value:
            continue
        if value.startswith("*"):
            value = value.lstrip("*").lstrip(".")
        if not value:
            continue
        if token.strip().startswith("*.") or token.strip().startswith("."):
            if value not in seen_suffixes:
                seen_suffixes.add(value)
                suffixes.append(value)
            continue
        exact.add(value)
    return exact, tuple(suffixes)


def _host_matches_allowlist(
    host: str, *, exact: set[str], suffixes: tuple[str, ...]
) -> bool:
    if host in exact:
        return True
    return any(host.endswith(f".{suffix}") for suffix in suffixes)


@lru_cache(maxsize=64)
def _response_filter_bypass_host_rules(raw: str) -> tuple[set[str], tuple[str, ...]]:
    return _parse_host_allowlist(raw)


@lru_cache(maxsize=64)
def _v2_target_allowlist_rules(raw: str) -> tuple[set[str], tuple[str, ...]]:
    return _parse_host_allowlist(raw)


def _target_host(target_url: str) -> str:
    try:
        return (urlparse(target_url).hostname or "").strip().lower()
    except (ValueError, AttributeError):
        return ""


def _is_sensitive_query_key(name: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "_", str(name or "").strip().lower())
    return any(part in normalized for part in _V2_SENSITIVE_QUERY_KEY_PARTS)


def _redact_v2_target_url_for_log(target_url: str) -> str:
    # Keep the historical helper name for callers/tests; URL masking is shared
    # with the v1 upstream and strips userinfo plus every query value.
    return safe_url_for_log(target_url)


def _v2_exact_value_tail_chars() -> int:
    try:
        values = load_redact_values()
    except Exception as exc:
        logger.warning("v2 exact-value redaction values unavailable error=%s", exc)
        return 0
    max_len = max((len(value) for value in values if isinstance(value, str)), default=0)
    return max(0, max_len - 1)


def _redact_v2_exact_stream_text(
    text_piece: str,
    pending_text: str,
    *,
    tail_chars: int,
) -> tuple[list[bytes], str]:
    text = pending_text + text_piece
    replaced, _count = replace_exact_values(text)
    if tail_chars <= 0:
        return ([replaced.encode("utf-8")] if replaced else []), ""
    if len(replaced) <= tail_chars:
        return [], replaced
    emit_text = replaced[:-tail_chars]
    next_pending = replaced[-tail_chars:]
    return ([emit_text.encode("utf-8")] if emit_text else []), next_pending


def _should_bypass_v2_response_filter(target_url: str) -> bool:
    raw = (settings.v2_response_filter_bypass_hosts or "").strip()
    if not raw:
        return False
    host = _target_host(target_url)
    if not host:
        return False
    exact, suffixes = _response_filter_bypass_host_rules(raw)
    return _host_matches_allowlist(host, exact=exact, suffixes=suffixes)


def _is_v2_target_allowlisted(hostname: str) -> bool:
    raw = (settings.v2_target_allowlist or "").strip()
    # M-03: Empty allowlist = deny-all (fail-closed) rather than allow-all.
    # Operators must explicitly list permitted hostnames in AEGIS_V2_TARGET_ALLOWLIST.
    if not raw:
        return False
    host = (hostname or "").strip().lower()
    if not host:
        return False
    exact, suffixes = _v2_target_allowlist_rules(raw)
    return _host_matches_allowlist(host, exact=exact, suffixes=suffixes)


def _v2_http_limits() -> httpx.Limits:
    return httpx.Limits(
        max_connections=max(10, int(settings.upstream_max_connections)),
        max_keepalive_connections=max(
            5, int(settings.upstream_max_keepalive_connections)
        ),
    )


def _v2_http_timeout() -> httpx.Timeout:
    timeout = float(settings.upstream_timeout_seconds)
    # Connection acquisition is a separate short queue budget. Long-running
    # streaming reads must never make later requests wait for minutes.
    connect = min(timeout, 30.0)
    pool_timeout = min(float(settings.v2_pool_timeout_seconds), 60.0)
    return httpx.Timeout(connect=connect, read=timeout, write=timeout, pool=pool_timeout)


async def _get_v2_async_client() -> httpx.AsyncClient:
    global _v2_async_client
    if _v2_async_client is not None:
        return _v2_async_client
    async with _v2_client_lock:
        if _v2_async_client is None:
            _v2_async_client = httpx.AsyncClient(
                follow_redirects=False,
                http2=False,
                timeout=_v2_http_timeout(),
                limits=_v2_http_limits(),
            )
    return _v2_async_client


async def close_v2_async_client() -> None:
    global _v2_async_client
    if _v2_async_client is not None:
        await _v2_async_client.aclose()
        _v2_async_client = None


def _compile_patterns(
    items: list[Any] | None,
    fallback: tuple[tuple[str, str], ...],
    *,
    legacy_string_ids: bool = False,
    honour_enabled: bool = False,
) -> list[tuple[str, RulePattern]]:
    """Compile *fallback* plus the configured *items*.

    ``items`` comes straight from YAML, so an entry is not guaranteed to be a
    mapping: ``field_value_patterns`` has always accepted the legacy bare-string
    form, which both the V1 pipeline and the V1 forward path still compile. This
    function used to call ``item.get("regex")`` unconditionally, so one such
    entry raised ``AttributeError`` out of ``_v2_redaction_patterns()`` — and
    because ``lru_cache`` does not cache a raising call, it raised again on every
    single V2 request instead of failing once. Field compilation now lives in
    ``aegisgate.config.field_patterns``; this loop still compiles PII (and
    ``sanitizer.command_patterns``) and keeps the bare-string branch for any
    caller that sets ``legacy_string_ids``.

    ``honour_enabled`` is opt-in for the same reason: the redaction lists have a
    runtime ``enabled`` flag and the caller that compiles them says so, while
    ``sanitizer.command_patterns`` shares this loop and has no such flag on the
    V1 side. Field lists no longer go through this function.
    """
    compiled: list[tuple[str, RulePattern]] = []
    for pattern_id, regex in fallback:
        try:
            compiled.append((pattern_id, compile_rule_regex(regex, re.IGNORECASE)))
        except re.error:
            continue
    for index, item in enumerate(items or [], start=1):
        if isinstance(item, dict):
            # Only the redaction lists honour ``enabled``. This same loop also
            # compiles ``sanitizer.command_patterns``, where the three V1 filters
            # ignore the flag entirely — honouring it here would switch a
            # dangerous-command rule off on V2 while it stayed on for V1.
            if honour_enabled and not rule_enabled(item):
                continue
            regex_value = item.get("regex")
            pattern_id = str(item.get("id") or "RULE").strip().lower() or "rule"
        elif legacy_string_ids and isinstance(item, str):
            regex_value = item
            pattern_id = f"field_secret_{index}"
        else:
            continue
        if not isinstance(regex_value, str) or not regex_value.strip():
            continue
        try:
            compiled.append((pattern_id, compile_rule_regex(regex_value, re.IGNORECASE)))
        except re.error as exc:
            logger.warning("v2 pattern compile skipped id=%s error=%s", pattern_id, exc)
    return compiled


@lru_cache(maxsize=1)
def _v2_redaction_patterns() -> list[tuple[str, RulePattern]]:
    rules = load_security_rules().get("redaction", {})
    pii_patterns = rules.get("pii_patterns")
    compiled = _compile_patterns(
        pii_patterns if isinstance(pii_patterns, list) else None,
        fallback=(),
        honour_enabled=True,
    )
    compiled.extend(compile_field_value_patterns(rules))
    return compiled


def _normalize_pattern_id(pattern_id: str) -> str:
    return str(pattern_id or "").strip().upper()


@lru_cache(maxsize=1)
def _v2_relaxed_redaction_patterns() -> list[tuple[str, RulePattern]]:
    """The patterns V2 request redaction actually runs.

    Two layers, and they are gated differently — the same split V1 uses:

    * ``pii_patterns`` go through ``redaction.relaxed_pii_ids``, the one
      configurable set. This used to be a hard-coded 15-id frozenset that
      ignored the YAML entirely, so editing ``relaxed_pii_ids`` silently did
      nothing on V2 and the docs' "every other route runs the full set" was
      wrong in a way an operator could not discover from configuration.
    * ``field_value_patterns`` always run, matching ``RedactionFilter`` and
      ``sanitize``. The three layers share ``compile_field_value_patterns``.
    """
    pii_ids = _pii_pattern_ids()
    pii_layer: list[tuple[str, RulePattern]] = []
    field_layer: list[tuple[str, RulePattern]] = []
    for pattern_id, pattern in _v2_redaction_patterns():
        target = pii_layer if _normalize_pattern_id(pattern_id) in pii_ids else field_layer
        target.append((pattern_id, pattern))

    # ``_compile_patterns`` lowercases ids while ``relaxed_pii_ids`` is compared
    # upper-cased, so the shared resolver has to see normalised ids or it selects
    # nothing. Ask it which ids survive, then keep the original entries — that
    # way the membership rule still has exactly one implementation.
    allowed = {
        pattern_id
        for pattern_id, _ in select_relaxed_pii_patterns(
            [(_normalize_pattern_id(pid), pat) for pid, pat in pii_layer]
        )
    }
    selected_pii = [
        (pattern_id, pattern)
        for pattern_id, pattern in pii_layer
        if _normalize_pattern_id(pattern_id) in allowed
    ]
    return selected_pii + field_layer


@lru_cache(maxsize=1)
def _pii_pattern_ids() -> frozenset[str]:
    """Ids that came from ``redaction.pii_patterns``, normalised.

    ``_v2_redaction_patterns`` concatenates the two layers into one list, so the
    only way to tell them apart afterwards is to ask the rules which ids the PII
    list declared.
    """
    rules = load_security_rules().get("redaction", {})
    patterns = rules.get("pii_patterns")
    if not isinstance(patterns, list):
        return frozenset()
    return frozenset(
        _normalize_pattern_id(str(item.get("id", "")))
        for item in patterns
        if isinstance(item, dict) and item.get("id")
    )


def v2_effective_pii_ids() -> frozenset[str]:
    """Ids V2 request redaction runs right now, for the console to render.

    Resolved rather than declared: it follows ``relaxed_pii_ids`` and the
    ``enabled`` flag on each rule, so the panel shows what the request path will
    actually do instead of a constant that used to be able to disagree with it.
    """
    return frozenset(
        _normalize_pattern_id(pattern_id)
        for pattern_id, _ in _v2_relaxed_redaction_patterns()
    )


@lru_cache(maxsize=1)
def _v2_dangerous_command_patterns() -> list[tuple[str, RulePattern]]:
    sanitizer_rules = merged_builtin_rule_section(load_security_rules(), "sanitizer")
    command_rules = sanitizer_rules.get("command_patterns")
    return _compile_patterns(command_rules if isinstance(command_rules, list) else None, fallback=())


@lru_cache(maxsize=1)
def _v2_response_guard_rules() -> dict[str, Any]:
    return merged_builtin_rule_section(load_security_rules(), "v2_response_guard")


@lru_cache(maxsize=1)
def _v2_xss_high_confidence_patterns() -> tuple[RulePattern, ...]:
    raw = _v2_response_guard_rules().get("xss_high_confidence_patterns")
    if not isinstance(raw, list):
        return ()
    return tuple(pattern for _pattern_id, pattern in _compile_patterns(raw, fallback=()))


def _v2_http_attack_reasons(matches: list[str]) -> list[str]:
    reasons: list[str] = []
    seen: set[str] = set()
    for match_id in matches:
        reason = _V2_HTTP_ATTACK_REASON_MAP.get(match_id, "检测到可疑注入攻击特征")
        key = f"{reason}|{match_id}"
        if key in seen:
            continue
        seen.add(key)
        reasons.append(f"{reason}（规则: {match_id}）")
    return reasons[:_V2_MAX_MATCH_IDS]


def _should_skip_v2_field_redaction(field: str) -> bool:
    normalized = str(field or "").strip().lower()
    if not normalized:
        return False
    if normalized in _V2_NON_CONTENT_KEYS:
        return True
    if normalized in _V2_SKIP_REDACTION_FIELDS:
        return True
    return normalized.endswith(
        (
            "_ciphertext",
            "_encrypted",
            "_encrypted_content",
            "_auth_tag",
            "_nonce",
            "_iv",
            "_mac",
            "_signature",
        )
    )


def _redact_text(
    text: str,
    *,
    field: str = "",
    whitelist_keys: set[str] | None = None,
) -> tuple[str, int, list[str], list[dict[str, str]]]:
    """Returns (redacted_text, replacement_count, hit_ids, markers).

    markers contains {kind, masked_value} for unique pattern hits (capped at _V2_MAX_MATCH_IDS).
    """
    if _should_skip_v2_field_redaction(field):
        return text, 0, [], []
    # Detection copy only: a zero-width character inserted into a credential
    # otherwise makes the leaf look base64-ish enough to be waved through.
    if looks_like_base64_blob(strip_invisibles(text)):
        return text, 0, [], []
    value = text
    whitelist = set(normalize_whitelist_keys(whitelist_keys))
    normalized_field = str(field or "").strip().lower()
    if normalized_field and normalized_field in whitelist:
        return value, 0, [], []
    replacement_count = 0
    hit_ids: list[str] = []
    hit_set: set[str] = set()
    markers: list[dict[str, str]] = []
    # Built on the first raw miss, reused across rules, dropped when the text
    # moves. Plain ASCII normalizes back to itself, so it comes out empty and no
    # rule pays for a second search.
    normalized_forms: tuple[str, ...] | None = None
    validators = pii_validator_names()

    def _record(pattern_id: str, *, masked: str) -> None:
        if pattern_id in hit_set or len(hit_ids) >= _V2_MAX_MATCH_IDS:
            return
        hit_set.add(pattern_id)
        hit_ids.append(pattern_id)
        markers.append({"kind": pattern_id, "masked_value": masked})

    for pattern_id, pattern in _v2_relaxed_redaction_patterns():
        replacement = f"[REDACTED:{pattern_id}]"
        protected_spans = protected_spans_for_text(value, whitelist)
        matched_here = 0
        protected_here = 0
        validator_name = validators.get(str(pattern_id).upper())

        def _repl(
            m: re.Match[str],
            _pid: str = pattern_id,
            _validator: str | None = validator_name,
        ) -> str:
            nonlocal replacement_count, matched_here, protected_here
            if protected_spans and range_overlaps_protected(
                protected_spans,
                start=m.start(),
                end=m.end(),
            ):
                protected_here += 1
                return m.group(0)
            # Same gate as the V1 filter and the forward path. Not counted, so
            # a rejected luhn match cannot become a whole-leaf replacement.
            if enforced_validator_rejects(_validator, m.group(0)):
                return m.group(0)
            replacement_count += 1
            matched_here += 1
            _record(_pid, masked=mask_for_log(m.group(0)))
            return replacement

        value = pattern.sub(_repl, value)
        if matched_here > 0:
            normalized_forms = None  # the text moved; the old forms are stale
            continue

        if protected_here:
            # The rule did match; every match sat inside a span the caller asked
            # to keep. Falling through would let the normalized probe below find
            # that same protected text and, having no span it may substitute,
            # replace the *whole leaf* -- so "protect this field" would become
            # "delete this message" for any leaf that also happens to contain a
            # newline or a full-width character. Same guard the V1 path has.
            continue

        # Same contract as the V1 forward path: detect on the normalized copies,
        # never write NFKC/lowercased text back into a forwarded body. A hit that
        # exists only there has no span in the original to substitute, so the
        # whole leaf is replaced.
        if normalized_forms is None:
            normalized_forms = tuple(
                form for form in build_haystacks(value) if form != value
            )
        if not normalized_forms:
            continue
        if not pattern_keeps_a_match(pattern, validator_name, normalized_forms):
            continue
        # Not ``mask_for_log(value)``: there is no fragment to mask, and the
        # leaf is unbounded. See util.masking.NORMALIZED_MATCH_MASK.
        _record(pattern_id, masked=NORMALIZED_MATCH_MASK)
        replacement_count += 1
        return replacement, replacement_count, hit_ids, markers
    return value, replacement_count, hit_ids, markers


def _sanitize_json_value(
    value: Any,
    *,
    field: str = "",
    whitelist_keys: set[str] | None = None,
) -> tuple[Any, int, list[str], list[dict[str, str]]]:
    """Recursively sanitize a JSON-decoded value; returns (result, count, hit_ids, markers)."""
    if isinstance(value, str):
        return _redact_text(value, field=field, whitelist_keys=whitelist_keys)
    if isinstance(value, list):
        total = 0
        hit_ids: list[str] = []
        hit_set: set[str] = set()
        markers: list[dict[str, str]] = []
        out: list[Any] = []
        for item in value:
            next_item, next_count, next_hits, next_markers = _sanitize_json_value(
                item,
                field=field,
                whitelist_keys=whitelist_keys,
            )
            total += next_count
            out.append(next_item)
            for hit in next_hits:
                if hit not in hit_set and len(hit_ids) < _V2_MAX_MATCH_IDS:
                    hit_set.add(hit)
                    hit_ids.append(hit)
            markers.extend(next_markers)
        return out, total, hit_ids, markers
    if isinstance(value, dict):
        total = 0
        dict_hit_ids: list[str] = []
        dict_hit_set: set[str] = set()
        dict_markers: list[dict[str, str]] = []
        dict_out: dict[str, Any] = {}
        for key, item in value.items():
            next_item, next_count, next_hits, next_markers = _sanitize_json_value(
                item,
                field=str(key),
                whitelist_keys=whitelist_keys,
            )
            total += next_count
            dict_out[key] = next_item
            for hit in next_hits:
                if hit not in dict_hit_set and len(dict_hit_ids) < _V2_MAX_MATCH_IDS:
                    dict_hit_set.add(hit)
                    dict_hit_ids.append(hit)
            dict_markers.extend(next_markers)
        return dict_out, total, dict_hit_ids, dict_markers
    return value, 0, [], []


def _looks_textual_content_type(content_type: str) -> bool:
    lowered = content_type.lower()
    return (
        lowered.startswith("text/")
        or "json" in lowered
        or "xml" in lowered
        or "x-www-form-urlencoded" in lowered
        or "javascript" in lowered
        or "graphql" in lowered
    )


def _sanitize_request_body(
    body: bytes,
    content_type: str,
    *,
    whitelist_keys: set[str] | None = None,
) -> tuple[bytes, int, list[str], list[dict[str, str]]]:
    """Returns (sanitized_body, replacement_count, hit_ids, markers)."""
    if not body or not _looks_textual_content_type(content_type):
        return body, 0, [], []

    # Exact-value redaction runs first (highest priority).
    ev_count = 0
    if settings.enable_exact_value_redaction:
        text = body.decode("utf-8", errors="replace")
        replaced, ev_count = replace_exact_values(text)
        if ev_count > 0:
            body = replaced.encode("utf-8")

    if "json" in content_type.lower():
        try:
            raw = body.decode("utf-8")
            parsed = json.loads(raw)
            sanitized, count, hits, markers = _sanitize_json_value(
                parsed, whitelist_keys=whitelist_keys
            )
            total = ev_count + count
            if total <= 0:
                return body, 0, [], []
            out_body = (
                json.dumps(sanitized, ensure_ascii=False).encode("utf-8")
                if count > 0
                else body
            )
            return out_body, total, hits, markers
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError, ValueError):
            pass

    text = body.decode("utf-8", errors="replace")
    sanitized, count, hits, markers = _redact_text(text, whitelist_keys=whitelist_keys)
    total = ev_count + count
    if total <= 0:
        return body, 0, [], []
    out_body = sanitized.encode("utf-8") if count > 0 else body
    return out_body, total, hits, markers


def _detect_dangerous_commands(text: str) -> list[str]:
    return [
        pattern_id for pattern_id, _pattern in _matching_v2_dangerous_patterns(text)
    ]


def _matching_v2_dangerous_patterns(text: str) -> list[tuple[str, RulePattern]]:
    raw_matches: list[str] = []
    raw_patterns: list[tuple[str, RulePattern]] = []
    seen: set[str] = set()
    for pattern_id, pattern in _v2_dangerous_command_patterns():
        if pattern.search(text):
            if pattern_id not in seen:
                seen.add(pattern_id)
                raw_matches.append(pattern_id)
                raw_patterns.append((pattern_id, pattern))
            if len(raw_matches) >= _V2_MAX_MATCH_IDS:
                break
    if not raw_matches:
        return []

    guard_rules = _v2_response_guard_rules()
    raw_hints = guard_rules.get("xss_rule_id_hints")
    xss_hints = (
        tuple(str(hint).strip().lower() for hint in raw_hints if str(hint).strip())
        if isinstance(raw_hints, list)
        else ()
    )
    xss_matches = [
        match_id
        for match_id in raw_matches
        if any(hint in match_id.lower() for hint in xss_hints)
    ]
    if xss_matches:
        high_conf_xss = any(
            pattern.search(text) for pattern in _v2_xss_high_confidence_patterns()
        )
        if not high_conf_xss:
            # Ordinary web pages often contain markup such as <script>; only high-confidence
            # payload shapes are blocked as injection.
            raw_patterns = [
                (match_id, pattern)
                for match_id, pattern in raw_patterns
                if match_id not in xss_matches
            ]

    if not raw_patterns:
        return []

    if settings.v2_response_filter_obvious_only:
        # Strictly block only the most dangerous protocol-level signatures.
        raw_patterns = [
            (match_id, pattern)
            for match_id, pattern in raw_patterns
            if match_id in {
                str(rule_id).strip()
                for rule_id in guard_rules.get("obvious_only_rule_ids", [])
                if str(rule_id).strip()
            }
        ]
        if not raw_patterns:
            return []

    return raw_patterns[:_V2_MAX_MATCH_IDS]


def _sanitize_v2_response_text(text: str) -> tuple[str, int, list[str]]:
    sanitized = text
    replacements = 0
    matched_rules: list[str] = []

    for pattern_id, pattern in _matching_v2_dangerous_patterns(text):
        rule_replacements = 0

        def _replace(_match: re.Match[str]) -> str:
            nonlocal replacements, rule_replacements
            replacements += 1
            rule_replacements += 1
            return _V2_DANGER_FRAGMENT_NOTICE

        sanitized = pattern.sub(_replace, sanitized)
        if rule_replacements > 0:
            matched_rules.append(pattern_id)

    return sanitized, replacements, matched_rules


def _sanitize_v2_response_json_value(value: Any) -> tuple[Any, int, list[str]]:
    if isinstance(value, str):
        sanitized, replacements, matched_rules = _sanitize_v2_response_text(value)
        return sanitized, replacements, matched_rules
    if isinstance(value, list):
        out_list: list[Any] = []
        total = 0
        list_matched_rules: list[str] = []
        list_seen_rules: set[str] = set()
        for item in value:
            next_value, next_count, next_rules = _sanitize_v2_response_json_value(item)
            out_list.append(next_value)
            total += next_count
            for rule in next_rules:
                if rule not in list_seen_rules:
                    list_seen_rules.add(rule)
                    list_matched_rules.append(rule)
        return out_list, total, list_matched_rules
    if isinstance(value, dict):
        out_dict: dict[str, Any] = {}
        total = 0
        dict_matched_rules: list[str] = []
        dict_seen_rules: set[str] = set()
        for key, item in value.items():
            next_value, next_count, next_rules = _sanitize_v2_response_json_value(item)
            out_dict[key] = next_value
            total += next_count
            for rule in next_rules:
                if rule not in dict_seen_rules:
                    dict_seen_rules.add(rule)
                    dict_matched_rules.append(rule)
        return out_dict, total, dict_matched_rules
    return value, 0, []


def _sanitize_v2_response_body(
    body: bytes,
    content_type: str,
    *,
    max_chars: int | None = None,
) -> tuple[bytes, int, list[str]]:
    if not body or not _looks_textual_content_type(content_type):
        return body, 0, []
    if max_chars is not None:
        text = body.decode("utf-8", errors="replace")
        prefix = text[: max(0, int(max_chars))]
        sanitized_prefix, replacements, matched_rules = _sanitize_v2_response_text(prefix)
        if replacements <= 0:
            return body, 0, []
        return (
            f"{sanitized_prefix}{text[len(prefix):]}".encode("utf-8"),
            replacements,
            matched_rules,
        )

    lowered = content_type.lower()
    if "json" in lowered:
        try:
            parsed = json.loads(body.decode("utf-8"))
            sanitized, replacements, matched_rules = _sanitize_v2_response_json_value(
                parsed
            )
            if replacements <= 0:
                return body, 0, []
            return (
                json.dumps(sanitized, ensure_ascii=False).encode("utf-8"),
                replacements,
                matched_rules,
            )
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError, ValueError):
            pass

    text = body.decode("utf-8", errors="replace")
    sanitized_text, replacements, matched_rules = _sanitize_v2_response_text(text)
    if replacements <= 0:
        return body, 0, []
    return sanitized_text.encode("utf-8"), replacements, matched_rules


def _sanitize_v2_response_body_bounded(
    body: bytes,
    content_type: str,
    *,
    max_chars: int,
) -> tuple[bytes, int, list[str]]:
    """Sanitize only the first ``max_chars`` decoded Unicode characters."""
    if (
        not body
        or max_chars <= 0
        or not _looks_textual_content_type(content_type)
    ):
        return body, 0, []
    text = body.decode("utf-8", errors="replace")
    prefix = text[:max_chars]
    sanitized_prefix, replacements, matched_rules = _sanitize_v2_response_text(prefix)
    if replacements <= 0:
        return body, 0, []
    return (
        f"{sanitized_prefix}{text[max_chars:]}".encode("utf-8"),
        replacements,
        matched_rules,
    )


def _apply_v2_response_sanitize_headers(
    response_headers: dict[str, str],
    *,
    replacements: int,
    matched_rules: list[str],
) -> None:
    if replacements <= 0:
        return
    response_headers["x-aegis-v2-response-sanitized"] = "true"
    response_headers["x-aegis-v2-response-sanitized-count"] = str(replacements)
    response_headers["x-aegis-v2-response-rule-count"] = str(len(matched_rules))
    if matched_rules:
        response_headers["x-aegis-v2-response-rule-ids"] = ",".join(
            matched_rules[:_V2_MAX_MATCH_IDS]
        )


def _extend_stream_probe_window(
    probe_window: str,
    piece: str,
    *,
    inspected_chars: int,
    max_chars: int,
    max_window_chars: int,
) -> tuple[str, int, list[str]]:
    """Incrementally scan a bounded tail window instead of rescanning the full probe text."""
    if not piece or inspected_chars >= max_chars:
        return probe_window, inspected_chars, []

    remain = max_chars - inspected_chars
    if remain <= 0:
        return probe_window, inspected_chars, []

    capped_piece = piece[:remain]
    if not capped_piece:
        return probe_window, inspected_chars, []

    inspected_chars += len(capped_piece)
    probe_window = f"{probe_window}{capped_piece}"
    if len(probe_window) > max_window_chars:
        probe_window = probe_window[-max_window_chars:]

    return probe_window, inspected_chars, _detect_dangerous_commands(probe_window)


_V2_TARGET_URL_HEADER = "x-target-url"


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        return False
    return True


async def _resolve_public_target_ips(
    hostname: str,
) -> tuple[tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...], str | None]:
    """Resolve target hostname via shared async DNS with SSRF protection."""
    return await resolve_public_ips(hostname)


async def _extract_target_url(
    request: Request,
) -> tuple[_V2ValidatedTarget | None, str | None]:
    value = request.headers.get(_V2_TARGET_URL_HEADER, "").strip()
    if not value:
        return None, f"missing required header: {_V2_TARGET_URL_HEADER}"
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return (
            None,
            f"invalid target url in header {_V2_TARGET_URL_HEADER}: scheme must be http/https",
        )
    if parsed.username or parsed.password:
        return None, "target url userinfo is not allowed"
    hostname = (parsed.hostname or "").strip().lower()
    if not _is_v2_target_allowlisted(hostname):
        return None, "target url host is not in v2 target allowlist"
    connect_urls: tuple[str, ...] = (value,)
    sni_hostname: str | None = None
    if settings.v2_block_internal_targets:
        resolved, error = await _resolve_public_target_ips(hostname)
        if error is not None:
            return None, error
        if resolved and not _is_ip_literal(hostname):
            connect_urls = tuple(bound_connect_url(parsed, addr) for addr in resolved)
            if parsed.scheme == "https":
                sni_hostname = hostname
    return (
        _V2ValidatedTarget(
            original_url=value,
            connect_urls=connect_urls,
            request_host=request_host_header(parsed),
            sni_hostname=sni_hostname,
        ),
        None,
    )


def _bound_request_headers(
    headers: Mapping[str, str],
    *,
    request_host: str,
) -> dict[str, str]:
    bound_headers = dict(headers)
    if request_host:
        bound_headers["Host"] = request_host
    return bound_headers


def _bound_request_extensions(
    *,
    sni_hostname: str | None,
) -> dict[str, str] | None:
    if not sni_hostname:
        return None
    return {"sni_hostname": sni_hostname}


class _V2UpstreamResponseTooLarge(RuntimeError):
    """Raised before a non-streaming upstream body is fully buffered."""


async def _request_v2_upstream(
    *,
    client: httpx.AsyncClient,
    method: str,
    target: _V2ValidatedTarget,
    headers: Mapping[str, str],
    content: bytes,
) -> httpx.Response:
    last_error: httpx.HTTPError | None = None
    bound_headers = _bound_request_headers(headers, request_host=target.request_host)
    extensions = _bound_request_extensions(sni_hostname=target.sni_hostname)
    configured_limits = (
        int(settings.v2_max_response_body_bytes),
        int(settings.max_response_length),
    )
    max_response_bytes = min(max(1, value) for value in configured_limits if value > 0)
    for connect_url in target.connect_urls:
        try:
            async with client.stream(
                method,
                url=connect_url,
                headers=bound_headers,
                content=content,
                extensions=extensions,
            ) as response:
                declared_length = response.headers.get("content-length", "").strip()
                if declared_length:
                    try:
                        if int(declared_length) > max_response_bytes:
                            raise _V2UpstreamResponseTooLarge
                    except ValueError:
                        # Ignore malformed metadata and enforce the actual byte
                        # count below instead of trusting the header.
                        pass

                chunks: list[bytes] = []
                total = 0
                async for chunk in response.aiter_bytes():
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_response_bytes:
                        raise _V2UpstreamResponseTooLarge
                    chunks.append(chunk)
                return httpx.Response(
                    status_code=response.status_code,
                    headers=response.headers,
                    content=b"".join(chunks),
                    request=response.request,
                    extensions=response.extensions,
                )
        except _V2UpstreamResponseTooLarge:
            raise
        except httpx.HTTPError as exc:
            if not isinstance(exc, _V2_FAILOVER_ERRORS):
                raise
            last_error = exc
    assert last_error is not None
    raise last_error


async def _open_v2_stream(
    *,
    client: httpx.AsyncClient,
    method: str,
    target: _V2ValidatedTarget,
    headers: Mapping[str, str],
    content: bytes,
) -> tuple[AsyncExitStack, httpx.Response]:
    last_error: httpx.HTTPError | None = None
    bound_headers = _bound_request_headers(headers, request_host=target.request_host)
    extensions = _bound_request_extensions(sni_hostname=target.sni_hostname)
    for connect_url in target.connect_urls:
        exit_stack = AsyncExitStack()
        try:
            response = await exit_stack.enter_async_context(
                client.stream(
                    method,
                    connect_url,
                    headers=bound_headers,
                    content=content,
                    extensions=extensions,
                )
            )
            return exit_stack, response
        except httpx.HTTPError as exc:
            if not isinstance(exc, _V2_FAILOVER_ERRORS):
                await exit_stack.aclose()
                raise
            last_error = exc
            await exit_stack.aclose()
    assert last_error is not None
    raise last_error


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


def _build_forward_headers(request: Request) -> dict[str, str]:
    connection_scoped = _connection_scoped_headers(request.headers)
    excluded = {
        "host",
        "content-length",
        _V2_TARGET_URL_HEADER,
        settings.upstream_base_header.lower(),
        settings.upstream_base_header.replace("-", "_").lower(),
        settings.gateway_key_header.lower(),
        settings.gateway_key_header.replace("-", "_").lower(),
        *_HOP_BY_HOP_HEADERS,
    }
    headers: dict[str, str] = {}
    for key, value in request.headers.items():
        lowered = key.lower()
        if lowered in excluded:
            continue
        if lowered in connection_scoped:
            continue
        if lowered.startswith("x-aegis-") or lowered.startswith("x_aegis_"):
            continue
        headers[key] = value
    # V2 never went through the host-forward strip. A console session cookie
    # still on Path=/ (or attached by the client) must not reach the target.
    from aegisgate.core.forward_routes import strip_gateway_cookies

    strip_gateway_cookies(headers)
    return headers


def _build_client_response_headers(headers: Mapping[str, str]) -> dict[str, str]:
    connection_scoped = _connection_scoped_headers(headers)
    excluded = {
        "content-length",
        "content-encoding",
        "set-cookie",
        "set-cookie2",
        *_HOP_BY_HOP_HEADERS,
    }
    out: dict[str, str] = {}
    for key, value in headers.items():
        lowered = key.lower()
        if lowered in excluded:
            continue
        if lowered in connection_scoped:
            continue
        out[key] = value
    return out


def _extract_redaction_whitelist_keys(request: Request) -> set[str]:
    # Security default: only allow whitelist keys injected by the gateway token middleware.
    # Ignore any client-supplied x-aegis-redaction-whitelist header.
    keys = normalize_whitelist_keys(request.scope.get("aegis_redaction_whitelist_keys"))
    return set(keys)


def _request_prefers_streaming(
    request: Request, body: bytes, content_type: str, target_url: str = ""
) -> bool:
    accept = (request.headers.get("accept") or "").lower()
    if "text/event-stream" in accept:
        return True
    # Gemini's streamGenerateContent (and ?alt=sse) stream the response without an
    # SSE Accept header or a body "stream":true flag; detect them from the target.
    lowered_target = (target_url or "").lower()
    if ":streamgeneratecontent" in lowered_target or "alt=sse" in lowered_target:
        return True
    if "json" not in content_type.lower():
        return False
    sample = body[:_STREAM_FLAG_DETECT_MAX_BYTES]
    return bool(re.search(rb'"stream"\s*:\s*true\b', sample, re.IGNORECASE))


def _sse_done_seen_from_chunk(chunk: bytes, *, tail: str) -> tuple[bool, str]:
    text = tail + chunk.decode("utf-8", errors="ignore")
    done_seen = "data: [DONE]" in text or "data:[DONE]" in text
    new_tail = text[-_SSE_DONE_DETECT_TAIL_CHARS:] if text else ""
    return done_seen, new_tail


_NON_DONE_SSE_MARKERS: tuple[bytes, ...] = (
    b"content_block",
    b"message_start",
    b"message_delta",
    b"message_stop",
    b'"candidates"',
    # OpenAI Responses (Codex) events terminate with response.completed and never
    # emit [DONE] (confirmed against CLIProxyAPI); match the typed event object in
    # compact and spaced JSON so the OpenAI-chat recovery sentinel is not appended.
    b'"type":"response.',
    b'"type": "response.',
)


def _sse_chunk_is_non_done_protocol(chunk: bytes) -> bool:
    """True when an SSE chunk reveals a protocol that terminates WITHOUT a
    ``data: [DONE]`` sentinel — Anthropic Messages (message_*/content_block_*),
    Gemini (candidates), or OpenAI Responses (response.* typed events).

    The recovery sentinel is injected on early EOF by default (OpenAI and
    OpenAI-compatible streams expect it), but never for these protocols, where a
    trailing ``data: [DONE]`` would corrupt the stream.
    """
    return any(marker in chunk for marker in _NON_DONE_SSE_MARKERS)


async def _proxy_v2_streaming(
    *,
    request: Request,
    client: httpx.AsyncClient,
    target: _V2ValidatedTarget,
    forward_headers: dict[str, str],
    outbound_body: bytes,
    redaction_count: int,
) -> Response:
    try:
        exit_stack, upstream_response = await _open_v2_stream(
            client=client,
            method=request.method,
            target=target,
            headers=forward_headers,
            content=outbound_body,
        )
    except httpx.HTTPError as exc:
        logger.warning(
            "v2 upstream unreachable target=%s error_type=%s",
            _redact_v2_target_url_for_log(target.original_url),
            type(exc).__name__,
        )
        return JSONResponse(
            status_code=502,
            content={
                "error": {
                    "message": "upstream_unreachable",
                    "type": "aegisgate_v2_error",
                    "code": "upstream_unreachable",
                }
            },
        )

    response_headers = _build_client_response_headers(upstream_response.headers)
    if redaction_count > 0:
        response_headers["x-aegis-v2-request-redacted"] = "true"
        response_headers["x-aegis-v2-redaction-count"] = str(redaction_count)

    response_content_type = upstream_response.headers.get("content-type", "")
    is_textual = _looks_textual_content_type(response_content_type)
    is_sse = "text/event-stream" in response_content_type.lower()
    response_filter_bypassed = _should_bypass_v2_response_filter(target.original_url)
    if response_filter_bypassed:
        logger.info(
            "v2 response filter bypass method=%s path=%s target=%s host=%s",
            request.method,
            request.url.path,
            _redact_v2_target_url_for_log(target.original_url),
            _target_host(target.original_url),
        )

    buffered_chunks: list[bytes] = []
    upstream_exhausted = False
    sanitized_stream_matches: list[str] = []
    upstream_iter = upstream_response.aiter_bytes()
    # The probe runs before StreamingResponse owns the exit stack. _iter_body()
    # is the only other aclose, and it never starts when detection raises here.
    probe_finished = False
    try:
        if (
            settings.v2_enable_response_command_filter
            and not response_filter_bypassed
            and is_textual
        ):
            max_chars = max(1_000, int(settings.v2_response_filter_max_chars))
            if is_sse:
                max_chars = max(
                    256,
                    max_chars,
                    int(settings.v2_sse_filter_probe_max_chars),
                )
            probe_window = ""
            max_window_chars = max(1_024, min(max_chars, _V2_STREAM_PROBE_WINDOW_CHARS))
            inspected_chars = 0
            matches: list[str] = []
            async for chunk in upstream_iter:
                if chunk:
                    buffered_chunks.append(chunk)
                    if inspected_chars < max_chars:
                        piece = chunk.decode("utf-8", errors="replace")
                        probe_window, inspected_chars, matches = (
                            _extend_stream_probe_window(
                                probe_window,
                                piece,
                                inspected_chars=inspected_chars,
                                max_chars=max_chars,
                                max_window_chars=max_window_chars,
                            )
                        )
                        if matches:
                            break
                if inspected_chars >= max_chars:
                    break
            else:
                upstream_exhausted = True

            if matches:
                buffered_body = b"".join(buffered_chunks)
                sanitized_body, replacements, sanitized_stream_matches = (
                    _sanitize_v2_response_body_bounded(
                        buffered_body,
                        response_content_type,
                        max_chars=max_chars,
                    )
                )
                if replacements > 0:
                    buffered_chunks = [sanitized_body]
                    _apply_v2_response_sanitize_headers(
                        response_headers,
                        replacements=replacements,
                        matched_rules=sanitized_stream_matches,
                    )
                    logger.warning(
                        "v2 response sanitized stream method=%s path=%s target=%s status=%s replacements=%s matches=%s",
                        request.method,
                        request.url.path,
                        _redact_v2_target_url_for_log(target.original_url),
                        upstream_response.status_code,
                        replacements,
                        sanitized_stream_matches,
                    )
                else:
                    sanitized_stream_matches = matches
                logger.warning(
                    "v2 response stream probe matched method=%s path=%s target=%s status=%s matches=%s passthrough_after_sanitize=%s",
                    request.method,
                    request.url.path,
                    _redact_v2_target_url_for_log(target.original_url),
                    upstream_response.status_code,
                    matches,
                    bool(replacements > 0),
                )
        probe_finished = True
    finally:
        if not probe_finished:
            await exit_stack.aclose()

    async def _iter_body() -> AsyncGenerator[bytes, None]:
        saw_done = False
        saw_non_done_protocol = False
        sse_tail = ""
        sse_protocol_tail = b""
        inject_done = False
        exact_pending_text = ""
        exact_tail_chars = 0
        exact_decoder = None
        if settings.enable_exact_value_redaction and is_textual:
            exact_tail_chars = _v2_exact_value_tail_chars()
            if exact_tail_chars > 0:
                exact_decoder = codecs.getincrementaldecoder("utf-8")("replace")
        try:
            for chunk in buffered_chunks:
                if not chunk:
                    continue
                if is_sse:
                    detected, sse_tail = _sse_done_seen_from_chunk(chunk, tail=sse_tail)
                    saw_done = saw_done or detected
                    protocol_probe = sse_protocol_tail + chunk
                    saw_non_done_protocol = (
                        saw_non_done_protocol
                        or _sse_chunk_is_non_done_protocol(protocol_probe)
                    )
                    sse_protocol_tail = protocol_probe[-_SSE_DONE_DETECT_TAIL_CHARS:]
                if exact_decoder is not None:
                    out_chunks, exact_pending_text = _redact_v2_exact_stream_text(
                        exact_decoder.decode(chunk, final=False),
                        exact_pending_text,
                        tail_chars=exact_tail_chars,
                    )
                    for out_chunk in out_chunks:
                        yield out_chunk
                else:
                    yield chunk
            if not upstream_exhausted:
                async for chunk in upstream_iter:
                    if not chunk:
                        continue
                    if is_sse:
                        detected, sse_tail = _sse_done_seen_from_chunk(
                            chunk, tail=sse_tail
                        )
                        saw_done = saw_done or detected
                        protocol_probe = sse_protocol_tail + chunk
                        saw_non_done_protocol = (
                            saw_non_done_protocol
                            or _sse_chunk_is_non_done_protocol(protocol_probe)
                        )
                        sse_protocol_tail = protocol_probe[-_SSE_DONE_DETECT_TAIL_CHARS:]
                    if exact_decoder is not None:
                        out_chunks, exact_pending_text = _redact_v2_exact_stream_text(
                            exact_decoder.decode(chunk, final=False),
                            exact_pending_text,
                            tail_chars=exact_tail_chars,
                        )
                        for out_chunk in out_chunks:
                            yield out_chunk
                    else:
                        yield chunk
        except httpx.HTTPError as exc:
            logger.warning(
                "v2 upstream stream interrupted target=%s error_type=%s",
                _redact_v2_target_url_for_log(target.original_url),
                type(exc).__name__,
            )
        finally:
            if is_sse and not saw_non_done_protocol and not saw_done:
                inject_done = True
            await exit_stack.aclose()
            _remember_v2_closed_disposition(
                status_code=upstream_response.status_code,
                sanitized=redaction_count > 0
                or bool(sanitized_stream_matches)
                or response_headers.get("x-aegis-v2-response-sanitized") == "true",
            )
        if exact_decoder is not None:
            decoded_tail = exact_decoder.decode(b"", final=True)
            if decoded_tail:
                out_chunks, exact_pending_text = _redact_v2_exact_stream_text(
                    decoded_tail,
                    exact_pending_text,
                    tail_chars=exact_tail_chars,
                )
                for out_chunk in out_chunks:
                    yield out_chunk
        if exact_decoder is not None and exact_pending_text:
            out_chunks, exact_pending_text = _redact_v2_exact_stream_text(
                "",
                exact_pending_text,
                tail_chars=0,
            )
            for out_chunk in out_chunks:
                yield out_chunk
        if inject_done:
            logger.warning(
                "v2 sse upstream closed without DONE method=%s path=%s target=%s inject_done=true",
                request.method,
                request.url.path,
                _redact_v2_target_url_for_log(target.original_url),
            )
            yield _SSE_DONE_RECOVERY_CHUNK

    return StreamingResponse(
        _iter_body(),
        status_code=upstream_response.status_code,
        headers=response_headers,
    )


def _log_v2_request_if_debug(request: Request, body: bytes) -> None:
    if not logger.isEnabledFor(logging.DEBUG):
        return

    headers_safe: dict[str, str] = {}
    for key, value in request.headers.items():
        key_lower = key.lower()
        if (
            key_lower in _DEBUG_HEADERS_REDACT
            or "key" in key_lower
            or "secret" in key_lower
            or "token" in key_lower
        ):
            headers_safe[key] = "***"
        else:
            headers_safe[key] = value

    content_type = request.headers.get("content-type", "")
    body_size = len(body)
    logger.debug(
        "incoming v2 request method=%s path=%s headers=%s body_size=%d content_type=%s",
        request.method,
        request.url.path,
        headers_safe,
        body_size,
        content_type,
    )
    if not settings.log_full_request_body:
        return

    body_text: str
    if "json" in content_type.lower():
        try:
            parsed = json.loads(body.decode("utf-8"))
            body_text = json.dumps(
                redact_payload_for_log(parsed), ensure_ascii=False, indent=2
            )
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError, ValueError):
            body_text = "<invalid-json body redacted>"
    else:
        # Plain text and binary bodies can contain credentials with no reliable
        # field grammar. Never emit their contents, even when debug body logging
        # is explicitly enabled.
        body_text = f"<body redacted len={body_size}>"

    total_len = len(body_text)
    if total_len <= _DEBUG_REQUEST_BODY_MAX_CHARS:
        logger.debug("incoming v2 request body (%d chars):\n%s", total_len, body_text)
        return

    offset = 0
    segment = 0
    while offset < total_len:
        chunk = body_text[offset : offset + _DEBUG_REQUEST_BODY_MAX_CHARS]
        segment += 1
        logger.debug(
            "incoming v2 request body segment %d (chars %d-%d of %d):\n%s",
            segment,
            offset + 1,
            min(offset + _DEBUG_REQUEST_BODY_MAX_CHARS, total_len),
            total_len,
            chunk,
        )
        offset += _DEBUG_REQUEST_BODY_MAX_CHARS


def _remember_v2_closed_disposition(*, status_code: int, sanitized: bool) -> None:
    from aegisgate.core.stats import remember_closed_disposition_value

    if status_code >= 400:
        remember_closed_disposition_value("block")
    elif sanitized:
        remember_closed_disposition_value("sanitize")
    else:
        remember_closed_disposition_value("allow")


@router.api_route("/v2", methods=list(_ALL_METHODS))
@router.api_route("/v2/{proxy_path:path}", methods=list(_ALL_METHODS))
async def proxy_v2(request: Request, proxy_path: str = "") -> Response:
    response = await _proxy_v2(request, proxy_path)
    if isinstance(response, StreamingResponse):
        return response
    sanitized = (
        response.headers.get("x-aegis-v2-request-redacted") == "true"
        or response.headers.get("x-aegis-v2-response-sanitized") == "true"
    )
    _remember_v2_closed_disposition(
        status_code=int(response.status_code),
        sanitized=sanitized,
    )
    return response


async def _proxy_v2(request: Request, proxy_path: str = "") -> Response:
    del proxy_path

    target, err = await _extract_target_url(request)
    if err:
        return JSONResponse(
            status_code=400,
            content={
                "error": {
                    "message": err,
                    "type": "aegisgate_v2_error",
                    "code": "missing_target_url_header",
                }
            },
        )
    assert target is not None

    max_request_bytes = max(1, int(settings.v2_max_request_body_bytes))
    try:
        request_body, _request_size = await read_request_body_limited(
            request,
            max_bytes=max_request_bytes,
        )
    except RequestBodyLimitError as exc:
        status_code = 413 if exc.code == "request_body_too_large" else 400
        return JSONResponse(
            status_code=status_code,
            content={
                "error": {
                    "message": exc.code,
                    "type": "aegisgate_v2_error",
                    "code": exc.code,
                }
            },
        )
    _log_v2_request_if_debug(request, request_body)
    original_content_type = request.headers.get("content-type", "")
    redaction_hits: list[str] = []
    redaction_count = 0
    outbound_body = request_body
    whitelist_keys = _extract_redaction_whitelist_keys(request)
    if settings.v2_enable_request_redaction:
        outbound_body, redaction_count, redaction_hits, redaction_markers = (
            _sanitize_request_body(
                request_body,
                original_content_type,
                whitelist_keys=whitelist_keys,
            )
        )
        if redaction_count > 0:
            client_ip = (request.client.host if request.client else None) or "-"
            user_agent = request.headers.get("user-agent", "-")
            # WARNING level: a request carrying sensitive fields is a security audit event
            logger.warning(
                "v2 redaction method=%s path=%s target=%s client_ip=%s user_agent=%s replacements=%d hit_ids=%s markers=%s",
                request.method,
                request.url.path,
                _redact_v2_target_url_for_log(target.original_url),
                client_ip,
                user_agent,
                redaction_count,
                redaction_hits,
                redaction_markers,
            )

    forward_headers = _build_forward_headers(request)
    client = await _get_v2_async_client()
    if _request_prefers_streaming(
        request, outbound_body, original_content_type, target.original_url
    ):
        return await _proxy_v2_streaming(
            request=request,
            client=client,
            target=target,
            forward_headers=forward_headers,
            outbound_body=outbound_body,
            redaction_count=redaction_count,
        )

    try:
        upstream_response = await _request_v2_upstream(
            client=client,
            method=request.method,
            target=target,
            headers=forward_headers,
            content=outbound_body,
        )
    except _V2UpstreamResponseTooLarge:
        logger.warning(
            "v2 upstream response too large target=%s max_bytes=%s",
            _redact_v2_target_url_for_log(target.original_url),
            settings.v2_max_response_body_bytes,
        )
        return JSONResponse(
            status_code=502,
            content={
                "error": {
                    "message": "upstream_response_too_large",
                    "type": "aegisgate_v2_error",
                    "code": "upstream_response_too_large",
                }
            },
        )
    except httpx.HTTPError as exc:
        logger.warning(
            "v2 upstream unreachable target=%s error_type=%s",
            _redact_v2_target_url_for_log(target.original_url),
            type(exc).__name__,
        )
        return JSONResponse(
            status_code=502,
            content={
                "error": {
                    "message": "upstream_unreachable",
                    "type": "aegisgate_v2_error",
                    "code": "upstream_unreachable",
                }
            },
        )

    response_headers = _build_client_response_headers(upstream_response.headers)
    response_body = upstream_response.content
    response_content_type = upstream_response.headers.get("content-type", "")

    # Exact-value redaction on non-streaming response body.
    if (
        settings.enable_exact_value_redaction
        and response_body
        and _looks_textual_content_type(response_content_type)
    ):
        text = response_body.decode("utf-8", errors="replace")
        replaced, ev_count = replace_exact_values(text)
        if ev_count > 0:
            response_body = replaced.encode("utf-8")

    response_filter_bypassed = _should_bypass_v2_response_filter(target.original_url)
    if response_filter_bypassed:
        logger.info(
            "v2 response filter bypass method=%s path=%s target=%s host=%s",
            request.method,
            request.url.path,
            _redact_v2_target_url_for_log(target.original_url),
            _target_host(target.original_url),
        )
    if (
        settings.v2_enable_response_command_filter
        and not response_filter_bypassed
        and response_body
        and _looks_textual_content_type(response_content_type)
    ):
        max_chars = max(1, int(settings.v2_response_filter_max_chars))
        sanitized_body, replacements, matches = _sanitize_v2_response_body_bounded(
            response_body,
            response_content_type,
            max_chars=max_chars,
        )
        if replacements > 0:
            response_body = sanitized_body
            _apply_v2_response_sanitize_headers(
                response_headers,
                replacements=replacements,
                matched_rules=matches,
            )
            logger.warning(
                "v2 response sanitized method=%s path=%s target=%s status=%s replacements=%s matches=%s",
                request.method,
                request.url.path,
                _redact_v2_target_url_for_log(target.original_url),
                upstream_response.status_code,
                replacements,
                matches,
            )

    if redaction_count > 0:
        response_headers["x-aegis-v2-request-redacted"] = "true"
        response_headers["x-aegis-v2-redaction-count"] = str(redaction_count)
    return Response(
        content=response_body,
        status_code=upstream_response.status_code,
        headers=response_headers,
    )
