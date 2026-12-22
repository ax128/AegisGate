"""UI, key management, security rules CRUD, and compose file endpoints.

All endpoints are registered via ``register_ui_routes(app)`` called from
the main ``gateway.py`` module.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import secrets
import signal
import tempfile
import time
import yaml
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response

from aegisgate.config.paths import config_dir
from aegisgate.config.settings import settings
from aegisgate.core.gateway_auth import (
    _create_ui_session_token,
    _gateway_token_base_url,
    _string_field,
    _ui_csrf_token,
    _ui_session_token,
    _UI_SESSION_COOKIE,
    revoke_ui_session,
)
from aegisgate.core.gateway_keys import (
    _ensure_gateway_key,
    _is_forbidden_upstream_base_example,
    _normalize_input_upstream_base,
    set_proxy_token_value,
    upstream_base_error,
)
from aegisgate.core.gateway_ui_config import (
    _coerce_config_value,
    _docs_catalog,
    _resolve_doc_path,
    _restart_required_fields,
    _serialize_env_value,
    _UI_CONFIG_SECTIONS,
    _ui_config_field_map,
    _ui_config_payload,
    _write_env_updates,
)
from aegisgate.core.rules_editor import (
    RuleEdit,
    render_leaf_ops,
    render_rule_with_leaf_ops,
    render_rules_yaml,
    render_scalar_updates,
)
from aegisgate.core.request_redaction_settings import guard_pii_rule_write
from aegisgate.core.rules_write import (
    RulesChange,
    RulesSnapshot,
    RulesWriteError,
    write_rules_file,
)
from aegisgate.core.ui_etag import (
    etag_conflict_response,
    etag_for_file,
    if_match_conflict,
    if_match_header,
    with_etag,
)
from aegisgate.core.gw_tokens import (
    list_tokens as gw_tokens_list,
    register as gw_tokens_register,
    unregister as gw_tokens_unregister,
    update_and_rename as gw_tokens_update_and_rename,
)
from aegisgate.util.logger import logger
from aegisgate.util.masking import mask_for_log
from aegisgate.util.redaction_whitelist import normalize_whitelist_keys
from aegisgate.core.audit import write_audit
from aegisgate.core.ui_safe_values import safe_ui_url
from aegisgate.util.safe_logging import safe_path_for_log
import hmac

_WWW_DIR = (Path(__file__).resolve().parents[2] / "www").resolve()
_PROJECT_ROOT = Path(__file__).resolve().parents[2]


# Every editable rule group in security_filters.yaml, addressed by its dotted
# path. Discovery below picks up anything not listed here, so a new group in
# the YAML shows up in the console without a code change; the seed exists so
# a group whose last rule was deleted keeps its label and stays editable.
# Groups whose items are keyed by something other than `id` (parameter_rules uses
# tool+param), so the id-based CRUD cannot address them. Listed and viewable, not
# editable.
READONLY_RULE_SECTIONS: frozenset[str] = frozenset({"tool_call_guard.parameter_rules"})

# Groups the request-redaction panel owns end to end. The CRUD endpoints stay
# open — that panel drives them — but the generic rules workbench stops listing
# them, so a PII rule has exactly one place to be edited from and the relaxed-set
# consequences of a delete are always shown.
#
# Module-level rather than a local inside register_ui_routes: WEBUI-QUICKSTART
# cites the group and rule totals the workbench *lists*, and the guard that pins
# those numbers has to subtract exactly this set. When it could not import it,
# the guard counted the YAML instead and stayed green while the doc went stale.
PANEL_OWNED_RULE_SECTIONS: frozenset[str] = frozenset({"redaction.pii_patterns"})


def _panel_owned_sections() -> frozenset[str]:
    """Accessor for the guard in test_doc_alignment."""
    return PANEL_OWNED_RULE_SECTIONS


# Per-rule metadata the editor may write besides id/regex. Anything else in an
# existing rule is preserved untouched on update.
#
# Module-level rather than locals inside register_ui_routes, for the same reason
# PANEL_OWNED_RULE_SECTIONS above is: a guard that cannot import the real set
# has to restate it, and a restated copy goes stale silently. The guard here is
# the one pinning that `validator` is not console-writable while only one of the
# three pii_patterns compile sites reads it.
RULE_EXTRA_STRING_FIELDS: frozenset[str] = frozenset({"kind", "category", "tool", "param"})
# `enabled` decides whether the rule is compiled at all, so it must stay a real
# bool: running it through the string path would write the YAML scalar "False",
# which is a non-empty string and therefore true.
RULE_EXTRA_BOOL_FIELDS: frozenset[str] = frozenset({"enabled"})


_RULE_SECTION_LABELS: dict[str, str] = {
    "redaction.pii_patterns": "PII 脱敏规则",
    "restoration.suspicious_context_patterns": "还原可疑上下文",
    "untrusted_content_guard.instructional_patterns": "不可信内容指令",
    "injection_detector.direct_patterns": "直接注入规则",
    "injection_detector.system_exfil_patterns": "提示词窃取规则",
    "injection_detector.html_markdown_patterns": "HTML/Markdown 注入",
    "injection_detector.remote_content_patterns": "远程内容注入",
    "injection_detector.indirect_injection_patterns": "间接注入规则",
    "injection_detector.remote_content_instruction_patterns": "远程内容指令",
    "injection_detector.tool_call_injection_patterns": "工具调用注入规则",
    "injection_detector.spam_noise_patterns": "垃圾噪声规则",
    "rag_poison_guard.ingestion_poison_patterns": "RAG 入库投毒",
    "rag_poison_guard.retrieval_poison_patterns": "RAG 检索投毒",
    "rag_poison_guard.propagation_patterns": "RAG 扩散传播",
    "privilege_guard.blocked_patterns": "越权阻断规则",
    "anomaly_detector.command_patterns": "异常命令规则",
    "request_sanitizer.strong_intent_patterns": "请求强意图规则",
    "request_sanitizer.leak_check_patterns": "请求泄露检查",
    "request_sanitizer.shape_anomaly_patterns": "请求形态异常",
    "request_sanitizer.command_patterns": "请求命令规则",
    "request_sanitizer.encoded_payload_patterns": "请求编码载荷",
    "sanitizer.command_patterns": "响应命令规则",
    "sanitizer.force_block_command_patterns": "强制阻断命令",
    "sanitizer.encoded_payload_patterns": "响应编码载荷",
    "sanitizer.system_leak_patterns": "系统信息泄露",
    "sanitizer.unsafe_markup_patterns": "不安全标记",
    "sanitizer.unsafe_uri_patterns": "不安全 URI",
    "tool_call_guard.parameter_rules": "工具参数规则",
    "tool_call_guard.dangerous_param_patterns": "危险参数规则",
    "tool_call_guard.semantic_approval_patterns": "语义放行规则",
    "post_restore_guard.lure_patterns": "还原后诱导规则",
    "post_restore_guard.secret_patterns": "还原后密钥规则",
}


# ---------------------------------------------------------------------------
# Upstream reachability probe
# ---------------------------------------------------------------------------
# Registering a token used to tell the operator nothing about whether the address
# works; the first real client request was the first feedback. This makes the
# gateway issue that one request instead, and is deliberately narrow about it:
# the same validation the forwarder applies, cloud metadata endpoints refused
# outright, one request carrying no credentials, no redirects, a hard 3s ceiling,
# and only the status line comes back — never a response body.
#
# Private targets stay allowed. A local Ollama / vLLM / LM Studio upstream is the
# most common thing this page exists to configure, and the operator can already
# register that address and drive a request through it. Every probe is audited
# like the other admin actions in this module.
#
# Module-level (not a closure inside register_ui_routes) because the host-forward
# panel probes upstreams too.
_PROBE_TIMEOUT_SECONDS = 3.0
_probe_limiter_slot: list[Any] = []


def _probe_limiter() -> Any:
    """Reuse the admin limiter, built lazily to avoid a startup import cycle."""
    if not _probe_limiter_slot:
        from aegisgate.core.gateway import _AdminRateLimiter

        _probe_limiter_slot.append(
            _AdminRateLimiter(max_per_minute=settings.admin_rate_limit_per_minute)
        )
    return _probe_limiter_slot[0]


def _probe_request_error(upstream_base: str) -> JSONResponse | None:
    """400 for an unusable or forbidden probe target, else ``None``."""
    from aegisgate.util.ip_safety import SSRF_METADATA_HOSTS

    format_error = upstream_base_error(upstream_base)
    if format_error is not None:
        return JSONResponse(
            status_code=400,
            content={"error": "invalid_upstream_base", "detail": format_error},
        )
    hostname = (urlparse(upstream_base).hostname or "").strip().lower().strip(".")
    # Only the metadata endpoints are refused by name. ip_safety's broader
    # ".internal" rule guards client-supplied targets on the forwarding path;
    # applying it here would reject host.docker.internal, which is the upstream
    # host the Docker deployment documents.
    if hostname in SSRF_METADATA_HOSTS:
        return JSONResponse(
            status_code=400,
            content={
                "error": "probe_target_forbidden",
                "detail": "该地址指向云元数据服务，不能作为上游",
            },
        )
    return None


async def _probe_upstream(upstream_base: str) -> dict[str, object]:
    import httpx

    started = time.monotonic()

    def elapsed_ms() -> int:
        return int((time.monotonic() - started) * 1000)

    try:
        async with httpx.AsyncClient(
            timeout=_PROBE_TIMEOUT_SECONDS, follow_redirects=False
        ) as client:
            response = await client.request("HEAD", upstream_base)
            # Plenty of API roots answer HEAD with 405/501 while GET works.
            if response.status_code in {405, 501}:
                response = await client.request("GET", upstream_base)
    except httpx.TimeoutException:
        return {
            "reachable": False,
            "reason": "timeout",
            "detail": f"{_PROBE_TIMEOUT_SECONDS:g} 秒内没有响应，请检查地址、端口与网络可达性",
            "elapsed_ms": elapsed_ms(),
        }
    except httpx.HTTPError as exc:
        # Do not echo exception text: HTTPX may include the full target URL,
        # including credentials supplied by an older configuration.
        logger.warning(
            "ui upstream probe failed error_type=%s", type(exc).__name__
        )
        return {
            "reachable": False,
            "reason": "connect_error",
            "detail": "connection refused or unreachable",
            "elapsed_ms": elapsed_ms(),
        }
    except Exception as exc:
        # A host that urlparse accepts can still be rejected deeper down —
        # "https://xn--/" raises idna.IDNAError, which is not an HTTPError.
        # A probe is a diagnostic; reporting the failure beats a 500.
        logger.warning(
            "ui upstream probe failed unexpectedly error_type=%s", type(exc).__name__
        )
        return {
            "reachable": False,
            "reason": "invalid_host",
            "detail": "无法解析该地址",
            "elapsed_ms": elapsed_ms(),
        }
    return {
        "reachable": True,
        "status_code": response.status_code,
        "elapsed_ms": elapsed_ms(),
    }


# ---------------------------------------------------------------------------
# Host forwarding (config/gw_forwards.json)
# ---------------------------------------------------------------------------


def _forwards_file_path() -> Path:
    path = Path(settings.gw_forwards_path)
    return path if path.is_absolute() else Path.cwd() / path


def _forwards_etag() -> str:
    return etag_for_file(_forwards_file_path())


def _global_filter_state() -> dict[str, bool]:
    from aegisgate.config.feature_flags import feature_flags
    from aegisgate.core.gw_forwards import _allowed_filter_names

    return {
        name: bool(getattr(feature_flags, name))
        for name in sorted(_allowed_filter_names())
    }


def _forwards_payload() -> dict[str, object]:
    """List payload: every rule, the deny table, and the global flag baseline."""
    from aegisgate.core import gw_forwards

    global_filters = _global_filter_state()
    bypass = gw_forwards.whitelist_bypass_hosts()
    items = []
    for rule in sorted(gw_forwards.list_rules(), key=lambda item: item.host):
        items.append(
            {
                "host": rule.host,
                **rule.to_payload(),
                "status": "enabled" if rule.enabled else "disabled",
                "baseline_off": rule.baseline_off,
                "whitelist_bypass": rule.host in bypass,
                "custom_on_count": sum(
                    1 for value in rule.custom_filters.values() if value
                ),
                "filter_total": len(global_filters),
            }
        )
    denied = [
        {
            "host": host,
            "reason": entry.get("reason", ""),
            "detail": entry.get("detail", ""),
        }
        for host, entry in sorted(gw_forwards.list_denied().items())
    ]
    return {
        "items": items,
        "denied": denied,
        "global_filters": global_filters,
        "enable_gateway_forward": bool(settings.enable_gateway_forward),
        "public_baseline_off_allowed": bool(settings.forward_allow_public_baseline_off),
    }


def _forward_rule_from_body(host: str, body: dict) -> tuple[Any, str | None]:
    from aegisgate.core.gw_forwards import validate_rule

    entry = {
        "enabled": body.get("enabled", True),
        "upstream_base": body.get("upstream_base"),
        "note": body.get("note", ""),
        "expose": body.get("expose", "internal"),
        "filters": body.get("filters", {"mode": "policy"}),
    }
    return validate_rule(host, entry)


def _forward_rule_audit(rule: Any) -> dict[str, object]:
    """What a forward rule decides, for the audit record of a change to it.

    The destination matters most: every request on the host, and its
    credentials, go there. ``upstream_base_error`` refuses credentials in the
    URL, so the address is safe to record. ``note`` is free text and left out.
    """
    return {
        "upstream_base": rule.upstream_base,
        "enabled": rule.enabled,
        "expose": rule.expose,
        "filters_mode": rule.filters_mode,
        "custom_filters": dict(rule.custom_filters),
        "baseline_off": rule.baseline_off,
    }


def _invalid_forward_response(reason: str | None) -> JSONResponse:
    return JSONResponse(
        status_code=400,
        content={"error": "invalid_forward_rule", "detail": reason or "转发规则非法"},
    )


async def _forward_request_body(request: Request) -> dict | JSONResponse:
    try:
        body = await request.json()
    except Exception:
        return JSONResponse(status_code=400, content={"error": "invalid_json"})
    if not isinstance(body, dict):
        return JSONResponse(
            status_code=400, content={"error": "invalid_json", "detail": "请求体必须是 JSON 对象"}
        )
    return body


def _forward_write_error(exc: Exception) -> JSONResponse | None:
    """Map a refused gw_forwards write to a response; ``None`` for anything else.

    The If-Match check runs inside the write, under the table lock and against
    the bytes being replaced, so a 409 here is authoritative.
    """
    from aegisgate.core import gw_forwards

    if isinstance(exc, gw_forwards.ForwardEtagMismatch):
        return etag_conflict_response(exc.current_etag)
    if isinstance(exc, gw_forwards.ForwardWriteRefused):
        return JSONResponse(
            status_code=409,
            content={"error": "forward_table_locked", "reason": exc.reason, "detail": exc.detail},
        )
    if isinstance(exc, gw_forwards.ForwardHostExists):
        return JSONResponse(
            status_code=409,
            content={"error": "forward_host_exists", "detail": "网关域名已存在"},
        )
    if isinstance(exc, gw_forwards.ForwardNotFound):
        return JSONResponse(status_code=404, content={"error": "forward_not_found"})
    if isinstance(exc, OSError):
        return JSONResponse(status_code=500, content={"error": "forward_persistence_failed"})
    return None


# Browser default for a cookie with no Path is `/`, so the console session used
# to be attached to /v1 and /v2 as well. Keep new sessions on the console prefix
# and expire that legacy Path=/ cookie whenever one is issued or cleared.
_UI_SESSION_COOKIE_PATH = "/__ui__"
_LEGACY_UI_SESSION_COOKIE_PATH = "/"


def _expire_ui_session_cookie(response: Response, path: str) -> None:
    response.delete_cookie(
        _UI_SESSION_COOKIE,
        path=path,
        httponly=True,
        samesite="lax",
        secure=settings.local_ui_secure_cookie,
    )


def _set_ui_session_cookie(response: Response, value: str) -> None:
    response.set_cookie(
        key=_UI_SESSION_COOKIE,
        value=value,
        max_age=settings.local_ui_session_ttl_seconds,
        httponly=True,
        samesite="lax",
        secure=settings.local_ui_secure_cookie,
        path=_UI_SESSION_COOKIE_PATH,
    )
    # The old Path=/ cookie is sent after Path=/__ui__. Leaving it in the jar
    # makes the next request authenticate as the pre-upgrade session, and
    # logout then 401s for the rest of the TTL.
    _expire_ui_session_cookie(response, _LEGACY_UI_SESSION_COOKIE_PATH)


def _clear_ui_session_cookie(response: Response) -> None:
    for path in (_UI_SESSION_COOKIE_PATH, _LEGACY_UI_SESSION_COOKIE_PATH):
        _expire_ui_session_cookie(response, path)


def register_ui_routes(app: FastAPI) -> None:
    """Register all UI, key management, rules CRUD, and compose endpoints on *app*."""

    # ------------------------------------------------------------------
    # UI pages
    # ------------------------------------------------------------------

    @app.get("/__ui__/login")
    async def local_ui_login_page() -> Response:
        login_path = (_WWW_DIR / "login.html").resolve()
        if not login_path.is_file():
            return PlainTextResponse("local ui login assets not found", status_code=404)
        return FileResponse(login_path, media_type="text/html; charset=utf-8")

    @app.get("/__ui__")
    async def local_ui_index() -> Response:
        index_path = (_WWW_DIR / "index.html").resolve()
        if not index_path.is_file():
            return PlainTextResponse("local ui assets not found", status_code=404)
        return FileResponse(index_path, media_type="text/html; charset=utf-8")

    @app.get("/__ui__/health")
    async def local_ui_health() -> dict[str, object]:
        from aegisgate.core.gateway import _BOOT_TIME
        return {"status": "ok", "ui": True, "uptime_seconds": int(time.time() - _BOOT_TIME)}

    # ------------------------------------------------------------------
    # Bootstrap / config / docs
    # ------------------------------------------------------------------

    @app.get("/__ui__/api/bootstrap")
    async def local_ui_bootstrap(request: Request) -> dict[str, object]:
        return _ui_bootstrap_payload(request)

    @app.get("/__ui__/api/overview")
    async def local_ui_overview() -> JSONResponse:
        from aegisgate.core.gateway import _hot_reloader, app as gateway_app
        from aegisgate.core.runtime_status import (
            collect_readiness_snapshot,
            overview_from_snapshot,
        )

        snapshot = collect_readiness_snapshot(
            ready=bool(getattr(gateway_app.state, "ready", False)),
            hot_reloader=_hot_reloader,
        )
        return JSONResponse(content=overview_from_snapshot(snapshot))

    @app.get("/__ui__/api/docs")
    async def local_ui_docs_list() -> dict[str, object]:
        return {"items": _docs_catalog()}

    @app.get("/__ui__/api/stats")
    async def local_ui_stats() -> JSONResponse:
        from aegisgate.core.stats import snapshot
        return JSONResponse(content=snapshot())

    def _observability_window(request: Request) -> str | JSONResponse:
        window = (request.query_params.get("window") or "15m").strip()
        if window not in {"15m", "1h", "24h", "7d"}:
            return JSONResponse(status_code=400, content={"error": "invalid_window"})
        return window

    @app.get("/__ui__/api/observability/summary")
    async def local_ui_observability_summary(request: Request) -> JSONResponse:
        from aegisgate.core.stats import summary

        window = _observability_window(request)
        if isinstance(window, JSONResponse):
            return window
        return JSONResponse(content=summary(window))

    @app.get("/__ui__/api/observability/timeseries")
    async def local_ui_observability_timeseries(request: Request) -> JSONResponse:
        from aegisgate.core.stats import series as stats_series

        window = _observability_window(request)
        if isinstance(window, JSONResponse):
            return window
        bucket = (request.query_params.get("bucket") or "1h").strip()
        if bucket not in {"1h", "1d"}:
            return JSONResponse(status_code=400, content={"error": "invalid_bucket"})
        return JSONResponse(content=stats_series(window, bucket))

    @app.get("/__ui__/api/observability/facets")
    async def local_ui_observability_facets(request: Request) -> JSONResponse:
        from aegisgate.core.stats import summary

        window = _observability_window(request)
        if isinstance(window, JSONResponse):
            return window
        data = summary(window)
        return JSONResponse(
            content={
                "window": window,
                "route_group": data["route_group"],
                "status_class": data["status_class"],
                "disposition": data["disposition"],
                "error_code": data["error_code"],
            }
        )

    @app.delete("/__ui__/api/stats")
    async def local_ui_stats_clear(request: Request) -> JSONResponse:
        from aegisgate.core.stats import clear
        from aegisgate.core.ui_control_audit import write_control_audit

        clear()
        write_control_audit(
            request,
            event="ui.stats.clear",
            resource="stats",
            operation="clear",
            result="ok",
        )
        return JSONResponse(content={"ok": True})

    def _env_etag() -> str:
        from aegisgate.core.gateway_ui_config import current_env_path

        return etag_for_file(current_env_path())

    def _config_audit(request: Request, event: str, result: object) -> None:
        payload = result.payload() if hasattr(result, "payload") else {}
        session_token = _ui_session_token(request) or ""
        session_fingerprint = (
            hashlib.sha256(session_token.encode("utf-8")).hexdigest()[:16]
            if session_token
            else ""
        )
        write_audit({
            "event": event,
            "legacy_event": "config_updated" if event == "ui.config.update" else None,
            "event_schema_version": 1,
            "control_request_id": f"ui-ctrl-{secrets.token_hex(8)}",
            "session_fingerprint": session_fingerprint,
            "route": safe_path_for_log(request.url.path),
            "actor_ip": request.client.host if request.client else "unknown",
            "resource": "config",
            "operation": "validate" if event.endswith("validate") else "update",
            "result": payload.get("status") or payload.get("error") or "unknown",
            "transaction_id": payload.get("transaction_id"),
            "updated_fields": sorted((payload.get("updated") or {}).keys()),
            "restart_required": payload.get("restart_required") or [],
            "old_etag": payload.get("old_etag"),
            "new_etag": payload.get("new_etag"),
        })

    async def _read_config_body(request: Request) -> dict[str, object] | JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(status_code=400, content={"error": "invalid_json"})
        if not isinstance(body, dict):
            return JSONResponse(status_code=400, content={"error": "invalid_json"})
        return body

    def _transaction_response(result: object) -> JSONResponse:
        response = JSONResponse(status_code=result.http_status, content=result.payload())
        etag = result.new_etag or result.old_etag
        if etag:
            response.headers["ETag"] = etag
        if result.error == "etag_mismatch":
            response.headers["ETag"] = result.old_etag
            body = result.payload()
            body["current_etag"] = result.old_etag
            response = JSONResponse(status_code=result.http_status, content=body)
            response.headers["ETag"] = result.old_etag
        return response

    @app.get("/__ui__/api/config")
    async def local_ui_config() -> JSONResponse:
        return with_etag(JSONResponse(content=_ui_config_payload()), _env_etag())

    @app.post("/__ui__/api/config/validate")
    async def local_ui_validate_config(request: Request) -> JSONResponse:
        from aegisgate.core.config_transaction import run_config_transaction
        from aegisgate.core.ui_etag import if_match_header

        body = await _read_config_body(request)
        if isinstance(body, JSONResponse):
            return body
        result = run_config_transaction(
            body.get("values"),
            apply=False,
            if_match=if_match_header(request),
            require_if_match=True,
        )
        _config_audit(request, "ui.config.validate", result)
        return _transaction_response(result)

    @app.post("/__ui__/api/config/apply")
    async def local_ui_apply_config(request: Request) -> JSONResponse:
        from aegisgate.core.config_transaction import run_config_transaction
        from aegisgate.core.ui_etag import if_match_header

        body = await _read_config_body(request)
        if isinstance(body, JSONResponse):
            return body
        result = run_config_transaction(
            body.get("values"),
            apply=True,
            if_match=if_match_header(request),
            require_if_match=True,
        )
        _config_audit(request, "ui.config.update", result)
        return _transaction_response(result)

    @app.get("/__ui__/api/config/history")
    async def local_ui_config_history() -> JSONResponse:
        from aegisgate.core.config_history import list_history

        return JSONResponse(content={"items": list_history()})

    @app.post("/__ui__/api/config/rollback")
    async def local_ui_config_rollback(request: Request) -> JSONResponse:
        from aegisgate.core.config_history import rollback_to_version
        from aegisgate.core.ui_control_audit import write_control_audit
        from aegisgate.core.ui_etag import if_match_header

        body = await _read_config_body(request)
        if isinstance(body, JSONResponse):
            return body
        version = str(body.get("version") or "").strip()
        if not version:
            return JSONResponse(status_code=400, content={"error": "missing_version"})
        result = rollback_to_version(version, if_match=if_match_header(request))
        write_control_audit(
            request,
            event="ui.config.rollback",
            resource="config",
            operation="rollback",
            result=str(result.get("status") or "unknown"),
            extra={"version": version, "changed_fields": result.get("changed_fields") or []},
        )
        status = int(result.pop("http_status", 500))
        return JSONResponse(status_code=status, content=result)

    @app.post("/__ui__/api/config")
    async def local_ui_update_config(request: Request) -> JSONResponse:
        from aegisgate.core.config_transaction import run_config_transaction
        from aegisgate.core.ui_etag import if_match_header

        body = await _read_config_body(request)
        if isinstance(body, JSONResponse):
            return body
        result = run_config_transaction(
            body.get("values"),
            apply=True,
            if_match=if_match_header(request),
            require_if_match=False,
        )
        _config_audit(request, "ui.config.update", result)
        return _transaction_response(result)

    @app.get("/__ui__/api/docs/{doc_id}")
    async def local_ui_doc_content(doc_id: str) -> JSONResponse:
        doc_path = _resolve_doc_path(doc_id)
        if doc_path is None:
            return JSONResponse(status_code=404, content={"error": "doc_not_found"})
        return JSONResponse(content={
            "id": doc_id,
            "title": doc_path.stem.replace("-", " "),
            "content": doc_path.read_text(encoding="utf-8"),
            "path": doc_path.name,
        })

    # ------------------------------------------------------------------
    # Login / logout
    # ------------------------------------------------------------------

    @app.post("/__ui__/api/login")
    async def local_ui_login(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(status_code=400, content={"error": "invalid_json"})
        password = _string_field(body.get("password"))
        gateway_key = _ensure_gateway_key()
        key_ok = bool(password) and hmac.compare_digest(password.encode("utf-8"), gateway_key.encode("utf-8"))
        if not key_ok:
            return JSONResponse(status_code=403, content={"error": "ui_login_failed", "detail": "invalid password"})
        response = JSONResponse(content={"ok": True})
        _set_ui_session_cookie(response, _create_ui_session_token(request))
        return response

    @app.post("/__ui__/api/logout")
    async def local_ui_logout(request: Request) -> JSONResponse:
        # Revoke the session that authenticated this request. Starlette keeps
        # the last duplicate cookie name, which is the legacy Path=/ value when
        # both are present. Auth uses the first valid value in the header.
        revoke_ui_session(_ui_session_token(request))
        response = JSONResponse(content={"ok": True})
        _clear_ui_session_cookie(response)
        return response

    # ------------------------------------------------------------------
    # Token management
    # ------------------------------------------------------------------

    def _tokens_etag() -> str:
        path = Path(settings.gw_tokens_path)
        if not path.is_absolute():
            path = Path.cwd() / path
        return etag_for_file(path)

    async def _update_token_from_body(token: str, body: dict, request: Request) -> JSONResponse:
        from aegisgate.core.ui_control_audit import token_audit_extra, write_control_audit

        token = token.strip()
        if not token:
            return JSONResponse(status_code=400, content={"error": "missing_token"})
        kwargs: dict = {}
        new_token_val: str | None = None
        if "upstream_base" in body:
            upstream_base = _normalize_input_upstream_base(body["upstream_base"])
            if not upstream_base:
                return JSONResponse(status_code=400, content={"error": "invalid_params", "detail": "upstream_base 不能为空"})
            if _is_forbidden_upstream_base_example(upstream_base):
                return JSONResponse(status_code=400, content={"error": "example_upstream_forbidden", "detail": "请替换为真实上游地址"})
            format_error = upstream_base_error(upstream_base)
            if format_error is not None:
                return JSONResponse(status_code=400, content={"error": "invalid_upstream_base", "detail": format_error})
            kwargs["upstream_base"] = upstream_base
        if "whitelist_key" in body:
            kwargs["whitelist_key"] = body["whitelist_key"]
        if "new_token" in body:
            new_token_val = _string_field(body["new_token"])
            if not new_token_val:
                return JSONResponse(status_code=400, content={"error": "invalid_params", "detail": "new_token 不能为空"})
        if not kwargs and new_token_val is None:
            return JSONResponse(status_code=400, content={"error": "no_fields", "detail": "未提供任何可更新字段"})
        active_token = new_token_val if (new_token_val and new_token_val != token) else token
        try:
            updated = gw_tokens_update_and_rename(
                token,
                new_token=new_token_val if new_token_val != token else None,
                **kwargs,
            )
        except ValueError:
            return JSONResponse(
                status_code=400,
                content={"error": "invalid_params", "detail": "参数无效"},
            )
        except OSError as exc:
            logger.warning(
                "ui token update persistence failed token=%s error_type=%s",
                mask_for_log(token),
                type(exc).__name__,
            )
            return JSONResponse(status_code=500, content={"error": "token_persistence_failed"})
        if not updated:
            return JSONResponse(status_code=404, content={"error": "token_not_found"})
        write_control_audit(
            request,
            event="ui.token.update",
            resource="token",
            operation="update",
            result="ok",
            old_etag=_tokens_etag(),
            new_etag=_tokens_etag(),
            extra=token_audit_extra(active_token),
        )
        base_url = _gateway_token_base_url(request, active_token)
        return with_etag(
            JSONResponse(content={"ok": True, "token": active_token, "base_url": base_url}),
            _tokens_etag(),
        )

    async def _delete_token_value(token: str, request: Request) -> JSONResponse:
        from aegisgate.core.ui_control_audit import token_audit_extra, write_control_audit

        token = token.strip()
        if not token:
            return JSONResponse(status_code=400, content={"error": "missing_token"})
        try:
            removed = gw_tokens_unregister(token)
        except OSError as exc:
            logger.warning(
                "ui token delete persistence failed token=%s error_type=%s",
                mask_for_log(token),
                type(exc).__name__,
            )
            return JSONResponse(status_code=500, content={"error": "token_persistence_failed"})
        if removed:
            write_control_audit(
                request,
                event="ui.token.delete",
                resource="token",
                operation="delete",
                result="ok",
                extra=token_audit_extra(token),
            )
            return with_etag(JSONResponse(content={"ok": True}), _tokens_etag())
        return JSONResponse(status_code=404, content={"error": "token_not_found"})

    @app.get("/__ui__/api/tokens")
    async def local_ui_tokens_list() -> JSONResponse:
        raw = gw_tokens_list()
        items = []
        for token, m in raw.items():
            items.append({
                "token": token,
                "upstream_base": m.get("upstream_base", ""),
                "whitelist_keys": m.get("whitelist_key") or [],
            })
        return with_etag(JSONResponse(content={"items": items}), _tokens_etag())

    @app.post("/__ui__/api/tokens")
    async def local_ui_tokens_register(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(status_code=400, content={"error": "invalid_json"})
        upstream_base = _normalize_input_upstream_base(body.get("upstream_base"))
        if not upstream_base:
            return JSONResponse(status_code=400, content={"error": "missing_params", "detail": "upstream_base 为必填"})
        if _is_forbidden_upstream_base_example(upstream_base):
            return JSONResponse(status_code=400, content={"error": "example_upstream_forbidden", "detail": "请替换为真实上游地址"})
        format_error = upstream_base_error(upstream_base)
        if format_error is not None:
            return JSONResponse(status_code=400, content={"error": "invalid_upstream_base", "detail": format_error})
        raw_whitelist = body.get("whitelist_key")
        whitelist = normalize_whitelist_keys(raw_whitelist) if raw_whitelist is not None else []
        try:
            token, already = gw_tokens_register(upstream_base, whitelist_key=whitelist)
        except ValueError:
            return JSONResponse(
                status_code=400,
                content={"error": "invalid_params", "detail": "参数无效"},
            )
        except OSError as exc:
            logger.warning(
                "ui token register persistence failed error_type=%s", type(exc).__name__
            )
            return JSONResponse(status_code=500, content={"error": "token_persistence_failed"})
        from aegisgate.core.ui_control_audit import token_audit_extra, write_control_audit

        write_control_audit(
            request,
            event="ui.token.create",
            resource="token",
            operation="create",
            result="ok",
            extra={**token_audit_extra(token), "already_registered": already},
        )
        base_url = _gateway_token_base_url(request, token)
        return with_etag(
            JSONResponse(
                status_code=200 if already else 201,
                content={"ok": True, "token": token, "already_registered": already, "base_url": base_url},
            ),
            _tokens_etag(),
        )

    @app.patch("/__ui__/api/tokens")
    async def local_ui_tokens_update_body(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(status_code=400, content={"error": "invalid_json"})
        if not isinstance(body, dict):
            return JSONResponse(status_code=400, content={"error": "invalid_json"})
        return await _update_token_from_body(str(body.get("token") or ""), body, request)

    @app.delete("/__ui__/api/tokens")
    async def local_ui_tokens_delete_body(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(status_code=400, content={"error": "invalid_json"})
        if not isinstance(body, dict):
            return JSONResponse(status_code=400, content={"error": "invalid_json"})
        return await _delete_token_value(str(body.get("token") or ""), request)

    @app.patch("/__ui__/api/tokens/{token}")
    async def local_ui_tokens_update(token: str, request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(status_code=400, content={"error": "invalid_json"})
        if not isinstance(body, dict):
            return JSONResponse(status_code=400, content={"error": "invalid_json"})
        return await _update_token_from_body(token, body, request)

    @app.delete("/__ui__/api/tokens/{token}")
    async def local_ui_tokens_delete(token: str, request: Request) -> JSONResponse:
        return await _delete_token_value(token, request)

    # ------------------------------------------------------------------
    # Upstream reachability probe
    # ------------------------------------------------------------------

    @app.post("/__ui__/api/tokens/probe")
    async def local_ui_tokens_probe(request: Request) -> JSONResponse:
        actor_ip = request.client.host if request.client else "unknown"
        if not _probe_limiter().is_allowed(actor_ip):
            return JSONResponse(
                status_code=429,
                content={"error": "probe_rate_limited", "detail": "连通性测试过于频繁，请稍后再试"},
            )
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(status_code=400, content={"error": "invalid_json"})
        upstream_base = _normalize_input_upstream_base(body.get("upstream_base"))
        probe_error = _probe_request_error(upstream_base)
        if probe_error is not None:
            return probe_error
        hostname = (urlparse(upstream_base).hostname or "").strip().lower().strip(".")
        from aegisgate.core.ui_control_audit import write_control_audit

        write_control_audit(
            request,
            event="ui.upstream.probe",
            resource="upstream",
            operation="probe",
            result="ok",
            legacy_event="ui_upstream_probe",
            extra={"upstream_host": hostname},
        )
        return JSONResponse(content={"ok": True, **await _probe_upstream(upstream_base)})

    # ------------------------------------------------------------------
    # Key management
    # ------------------------------------------------------------------

    _KEY_FILES: dict[str, str] = {
        "gateway": "aegis_gateway.key",
        "proxy_token": "aegis_proxy_token.key",
        "fernet": "aegis_fernet.key",
    }

    def _key_path(key_type: str) -> Path:
        """Where the console reads and writes a key file.

        Must be the same directory ``storage/crypto`` loads the Fernet key from,
        or a rotation writes the new key somewhere nothing reads: the console
        reports success and the old key stays in force. This resolved
        ``<cwd>/config`` unconditionally while ``crypto`` honoured
        ``AEGIS_CONFIG_DIR`` — both now go through one resolver.
        """
        return config_dir() / _KEY_FILES[key_type]

    def _is_regular_key_file(path: Path) -> bool:
        try:
            return path.is_file() and not path.is_symlink()
        except OSError:
            return False

    def _read_key_file(key_type: str) -> str | None:
        candidate = _key_path(key_type)
        if candidate.is_symlink():
            logger.warning("ignoring symlinked key file path=%s", candidate)
            return None
        if _is_regular_key_file(candidate):
            v = candidate.read_text(encoding="utf-8").strip()
            if v:
                return v
        return None

    def _key_fingerprint(value: str) -> str:
        return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]

    def _mask_key(value: str) -> str:
        secret = str(value or "")
        if len(secret) <= 8:
            return "*" * len(secret)
        return f"{secret[:4]}***{secret[-3:]}"

    def _write_key_file_safe(path: Path, value: str) -> None:
        """Atomically write a key file without following an existing symlink."""
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                "w",
                encoding="utf-8",
                delete=False,
                dir=str(path.parent),
                suffix=".tmp",
            ) as tmp:
                tmp.write(value)
                tmp.flush()
                os.fsync(tmp.fileno())
                tmp_path = Path(tmp.name)
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, path)
            try:
                directory_fd = os.open(str(path.parent), os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            except OSError:
                pass
        except Exception:
            if tmp_path is not None:
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
            raise

    def _write_key_file(key_type: str, value: str) -> None:
        # A /tmp/aegisgate copy used to stand in for a failed primary write.
        # Nothing that enforces the key reads that directory, so the console
        # reported success and the next restart silently kept the old key.
        _write_key_file_safe(_key_path(key_type), value)

    @app.get("/__ui__/api/keys")
    async def local_ui_keys_list() -> JSONResponse:
        result = []
        for key_type, filename in _KEY_FILES.items():
            exists = _is_regular_key_file(_key_path(key_type))
            result.append({"type": key_type, "filename": filename, "exists": exists})
        return JSONResponse(content={"items": result})

    @app.get("/__ui__/api/keys/{key_type}")
    async def local_ui_key_get(key_type: str, request: Request) -> JSONResponse:
        if key_type not in _KEY_FILES:
            return JSONResponse(status_code=404, content={"error": "unknown_key_type"})
        value = _read_key_file(key_type)
        if value is None:
            return JSONResponse(status_code=404, content={"error": "key_not_found"})
        from aegisgate.core.ui_control_audit import write_control_audit

        write_control_audit(
            request,
            event="ui.key.read",
            resource="key",
            operation="read",
            result="ok",
            legacy_event="ui_key_read",
            extra={
                "key_type": key_type,
                "key_fingerprint": _key_fingerprint(value),
            },
        )
        return JSONResponse(
            content={
                "ok": True,
                "type": key_type,
                "masked_value": _mask_key(value),
                "key_fingerprint": _key_fingerprint(value),
            }
        )

    def _audit_key_rotation(key_type: str, request: Request, new_key: str) -> None:
        from aegisgate.core.ui_control_audit import write_control_audit

        write_control_audit(
            request,
            event="ui.key.rotate",
            resource="key",
            operation="rotate",
            result="ok",
            legacy_event="ui_key_rotated",
            extra={
                "key_type": key_type,
                "key_fingerprint": _key_fingerprint(new_key),
            },
        )

    def _fernet_rotation_key() -> str | JSONResponse:
        """New Fernet key, or a response that refuses to rotate.

        ``AEGIS_ENCRYPTION_KEY`` wins over the file inside ``crypto``, so
        rewriting the file would report success and change nothing. Saving the
        previous key has to succeed first: otherwise the new key replaces the
        only copy that can still open existing ciphertext.
        """
        from aegisgate.storage import crypto as crypto_module

        if crypto_module.encryption_key_from_env():
            logger.warning("fernet rotation refused: AEGIS_ENCRYPTION_KEY is set")
            return JSONResponse(
                status_code=409,
                content={
                    "error": "fernet_key_from_env",
                    "detail": "已设置 AEGIS_ENCRYPTION_KEY，文件轮换会被环境变量覆盖，已拒绝",
                },
            )
        from cryptography.fernet import Fernet

        # H-17: keep the current key so MultiFernet can still open old ciphertext.
        current_raw = _read_key_file("fernet")
        if current_raw:
            try:
                crypto_module.save_prev_key(current_raw.encode("utf-8"))
            except Exception:
                logger.warning("fernet rotation aborted: previous key was not saved")
                return JSONResponse(
                    status_code=500,
                    content={
                        "error": "prev_key_save_failed",
                        "detail": "旧 Fernet 密钥未能保存，轮换已中止，当前密钥未改",
                    },
                )
        return Fernet.generate_key().decode("utf-8")

    def _drop_fernet_cache() -> None:
        from aegisgate.storage import crypto as crypto_module

        crypto_module._fernet_instance = None

    @app.post("/__ui__/api/keys/{key_type}/rotate")
    async def local_ui_key_rotate(key_type: str, request: Request) -> JSONResponse:
        if key_type not in _KEY_FILES:
            return JSONResponse(status_code=404, content={"error": "unknown_key_type"})
        if key_type == "fernet":
            prepared = _fernet_rotation_key()
            if isinstance(prepared, JSONResponse):
                return prepared
            new_key = prepared
        else:
            new_key = secrets.token_urlsafe(32)
        try:
            _write_key_file(key_type, new_key)
        except OSError:
            logger.warning("key file write failed type=%s", key_type)
            return JSONResponse(
                status_code=500,
                content={
                    "error": "key_write_failed",
                    "detail": "密钥文件写入失败，未回退到临时目录",
                },
            )
        if key_type == "fernet":
            _drop_fernet_cache()
        elif key_type == "gateway":
            import aegisgate.core.gateway_keys as _keys_mod
            _keys_mod._gateway_key_cached = new_key
            settings.gateway_key = new_key
            # Re-issue session so the user stays authenticated after key rotation.
            # The old session was signed with the old key and would immediately 401.
            new_session = _create_ui_session_token(request)
            new_csrf = _ui_csrf_token(new_session)
            response = JSONResponse(content={
                "ok": True, "type": key_type, "rotated": True,
                "csrf_token": new_csrf,
            })
            _set_ui_session_cookie(response, new_session)
            _audit_key_rotation(key_type, request, new_key)
            return response
        elif key_type == "proxy_token":
            # The file is the source of truth only after this publish. A 200
            # before it used to leave the process enforcing the previous token.
            set_proxy_token_value(new_key)
        _audit_key_rotation(key_type, request, new_key)
        return JSONResponse(content={"ok": True, "type": key_type, "rotated": True})

    # ------------------------------------------------------------------
    # Security rules YAML CRUD
    # ------------------------------------------------------------------

    _RULE_FILTER_LABELS: dict[str, str] = {
        "redaction": "脱敏",
        "restoration": "还原",
        "untrusted_content_guard": "不可信内容防护",
        "injection_detector": "注入检测",
        "rag_poison_guard": "RAG 投毒防护",
        "privilege_guard": "越权防护",
        "anomaly_detector": "异常检测",
        "request_sanitizer": "请求净化",
        "sanitizer": "响应净化",
        "tool_call_guard": "工具调用防护",
        "post_restore_guard": "还原后检查",
    }

    # Section ids the console used before dotted paths existed. Kept so bookmarked
    # URLs and existing API clients keep working.
    _LEGACY_SECTION_ALIASES: dict[str, str] = {
        "pii_patterns": "redaction.pii_patterns",
        "tool_injection": "injection_detector.tool_call_injection_patterns",
        "command_patterns": "anomaly_detector.command_patterns",
        "direct_patterns": "injection_detector.direct_patterns",
        "system_exfil_patterns": "injection_detector.system_exfil_patterns",
    }

    _READONLY_SECTIONS = READONLY_RULE_SECTIONS
    _PANEL_OWNED_SECTIONS = PANEL_OWNED_RULE_SECTIONS

    _RULE_EXTRA_STRING_FIELDS = RULE_EXTRA_STRING_FIELDS
    _RULE_EXTRA_BOOL_FIELDS = RULE_EXTRA_BOOL_FIELDS
    # ...and only these groups have a compile loop that reads it. Accepting it
    # elsewhere would write a field that either does nothing at all or — for
    # sanitizer.command_patterns, which shares V2's compile loop — switches a
    # rule off on V2 while the three V1 filters keep running it.
    _ENABLED_AWARE_SECTIONS: frozenset[str] = frozenset(
        {"redaction.pii_patterns", "redaction.field_value_patterns"}
    )
    # Groups whose ids the relaxed set resolves case-insensitively, so two
    # spellings of one id are ambiguous rather than merely untidy.
    _NORMALIZED_ID_SECTIONS: frozenset[str] = frozenset({"redaction.pii_patterns"})
    # Groups whose ids end up inside the reversible ``{{AG_<prefix>_<id>_<n>}}``
    # placeholder the V1 pipeline writes. The restoration side finds those with a
    # fixed ``[A-Z0-9_]`` grammar, so an id outside it produces a placeholder the
    # volume cap, the partial-restore check and the exfiltration guard cannot see.
    # The request path folds such ids defensively (a hand-edited file reaches it
    # too), but a rule authored here should say so up front rather than quietly
    # becoming something else.
    _PLACEHOLDER_ID_SECTIONS: frozenset[str] = frozenset(
        {"redaction.pii_patterns", "redaction.field_value_patterns"}
    )
    _RULE_ID_ALLOWED = re.compile(r"^[A-Za-z0-9_]{1,64}$")
    # Rule fields whose value is the sensitive part of the rule and never enters
    # an audit record.
    _AUDIT_OPAQUE_RULE_FIELDS: frozenset[str] = frozenset({"regex", "patterns"})

    def _looks_like_rule_list(value: object) -> bool:
        if not isinstance(value, list) or not value:
            return False
        return all(isinstance(entry, dict) for entry in value) and any(
            "regex" in entry or "id" in entry for entry in value
        )

    def _discover_rule_sections(data: dict) -> dict[str, dict[str, Any]]:
        """Map every editable rule group in *data* to its dotted section id.

        Walks the YAML instead of hard-coding a list, so adding a rule group to
        security_filters.yaml surfaces it in the console with no code change. The
        returned ids are the only values the CRUD routes accept, so a dotted path
        from a request can never reach an arbitrary node.
        """
        found: dict[str, dict[str, Any]] = {}

        def walk(node: object, path: list[str]) -> None:
            if not isinstance(node, dict):
                return
            for key, value in node.items():
                key = str(key)
                current = path + [key]
                if _looks_like_rule_list(value):
                    found[".".join(current)] = {"path": current, "count": len(value)}
                elif isinstance(value, dict):
                    walk(value, current)

        walk(data, [])
        # Seed known groups so one whose rules were all deleted does not vanish.
        for section_id in _RULE_SECTION_LABELS:
            found.setdefault(section_id, {"path": section_id.split("."), "count": 0})

        for section_id, info in found.items():
            filter_key = info["path"][0]
            info["id"] = section_id
            info["label"] = _RULE_SECTION_LABELS.get(
                section_id, section_id.rsplit(".", 1)[-1].replace("_", " ")
            )
            info["filter"] = filter_key
            info["filter_label"] = _RULE_FILTER_LABELS.get(filter_key, filter_key)
            info["readonly"] = section_id in _READONLY_SECTIONS
            info["hidden"] = section_id in _PANEL_OWNED_SECTIONS
        return found

    def _resolve_rules_file() -> Path:
        """The one resolver, shared with the rules loader and the hot-reload watcher.

        The console used to resolve a relative ``security_rules_path`` against
        ``cwd`` only. Wherever ``cwd`` is not the app root — the Docker image and
        the ``AEGIS_CONFIG_DIR`` layout both — that wrote a second, shadow rules
        file that the runtime never read.
        """
        from aegisgate.config.security_rules import resolve_rules_file

        return resolve_rules_file(settings.security_rules_path)

    def _load_rules_yaml() -> dict:
        path = _resolve_rules_file()
        if not path.is_file():
            return {}
        with path.open(encoding="utf-8") as f:
            return yaml.safe_load(f) or {}

    def _rules_write_error_response(exc: RulesWriteError) -> JSONResponse:
        headers = {}
        current_etag = exc.extra.get("current_etag")
        if isinstance(current_etag, str):
            headers["ETag"] = current_etag
        return JSONResponse(
            status_code=exc.status, content=exc.as_payload(), headers=headers or None
        )

    async def _run_rules_write(
        build, *, request: Request, event: str, require_if_match: bool = False
    ):
        """Run one rules-file transaction off the event loop.

        The transaction holds a blocking, process-wide lock and does file IO plus
        a regex probe, so it belongs on a worker thread; the lock is what makes
        two concurrent console writes — to the same section or to different ones
        — mutually exclusive.
        """
        try:
            return await asyncio.to_thread(
                write_rules_file,
                build,
                if_match=if_match_header(request),
                event=event,
                actor=request.client.host if request.client else "unknown",
                require_if_match=require_if_match,
            )
        except RulesWriteError as exc:
            return _rules_write_error_response(exc)

    def _rule_section_or_error(data: dict, section: str) -> dict[str, Any]:
        info = _section_info(data, section)
        if info is None:
            raise RulesWriteError("unknown_section", section, status=404)
        if info["readonly"]:
            raise RulesWriteError(
                "section_readonly",
                f"规则组 '{info['id']}' 以 tool+param 为标识，暂不支持通过控制台编辑",
                status=403,
            )
        return info

    def _rules_change(
        snapshot: RulesSnapshot, data: dict, info: dict[str, Any], edit: RuleEdit, **kwargs
    ) -> RulesChange:
        """Bundle the patched text for *edit* with the document it must produce."""
        text = render_rules_yaml(snapshot.text, data, edit) if snapshot.exists else None
        return RulesChange(
            expected=data,
            text=text,
            changed_top_keys=(str(info["path"][0]),),
            **kwargs,
        )

    def _section_info(data: dict, section: str) -> dict[str, Any] | None:
        """Resolve a section id (dotted or legacy alias) against *data*."""
        sections = _discover_rule_sections(data)
        resolved = _LEGACY_SECTION_ALIASES.get(section, section)
        return sections.get(resolved)

    def _get_section_list(data: dict, path: list[str]) -> list:
        node: Any = data
        for key in path:
            if not isinstance(node, dict):
                return []
            node = node.get(key) or []
        return node if isinstance(node, list) else []

    def _set_section_list(data: dict, path: list[str], items: list) -> None:
        node = data
        for key in path[:-1]:
            if key not in node or not isinstance(node[key], dict):
                node[key] = {}
            node = node[key]
        node[path[-1]] = items

    def _required_rule_regex(body: dict[str, Any]) -> str | None:
        regex = _string_field(body.get("regex"))
        return regex or None

    def _invalid_regex_response(regex: str) -> JSONResponse | None:
        try:
            re.compile(regex)
        except re.error:
            return JSONResponse(
                status_code=400,
                content={"error": "invalid_regex", "detail": "正则表达式无效"},
            )
        return None

    def _invalid_rule_id_response(section: str, rule_id: str) -> JSONResponse | None:
        """Reject an id this group cannot carry through a placeholder.

        Only on create: the id is not editable afterwards, and refusing a PATCH
        because of an id that is already in the file would lock the console out
        of fixing that rule's regex.
        """
        canonical = _LEGACY_SECTION_ALIASES.get(section, section)
        if canonical not in _PLACEHOLDER_ID_SECTIONS:
            return None
        if _RULE_ID_ALLOWED.match(rule_id):
            return None
        return JSONResponse(
            status_code=400,
            content={
                "error": "invalid_rule_id",
                "detail": (
                    f"规则 ID '{rule_id}' 含有占位符无法承载的字符。该规则组的 ID 会写进 "
                    "{{AG_…}} 占位符，而还原侧按 [A-Za-z0-9_] 识别它——超出这个字符集会让"
                    "数量上限、部分还原与诱导外泄三道检查都看不到这些占位符。"
                    "请只使用字母、数字与下划线（1–64 个字符）。"
                ),
            },
        )

    def _unknown_section_response(section: str) -> JSONResponse:
        return JSONResponse(
            status_code=404, content={"error": "unknown_section", "detail": section}
        )

    def _apply_rule_extras(
        target: dict, body: dict[str, Any], section_id: str
    ) -> dict[str, Any]:
        """Copy the editable metadata fields present in *body* onto *target*.

        Returns just the fields it wrote, so an update can hand the comment-
        preserving writer the exact change set instead of the whole rule.
        """
        applied: dict[str, Any] = {}
        for key in _RULE_EXTRA_STRING_FIELDS:
            if key in body:
                target[key] = str(body[key])
                applied[key] = target[key]
        for key in _RULE_EXTRA_BOOL_FIELDS:
            if key in body:
                if section_id not in _ENABLED_AWARE_SECTIONS:
                    raise RulesWriteError(
                        "field_not_supported",
                        f"规则组 '{section_id}' 的编译不读取 {key}；写入它只会留下一个"
                        "在部分执行层无效果的字段",
                        status=400,
                    )
                if not isinstance(body[key], bool):
                    raise RulesWriteError(
                        "invalid_type", f"{key} 必须是 JSON 布尔值", status=400
                    )
                target[key] = body[key]
                applied[key] = target[key]
        if isinstance(body.get("patterns"), list):
            target["patterns"] = body["patterns"]
            applied["patterns"] = target["patterns"]
        return applied

    @app.get("/__ui__/api/rules")
    async def local_ui_rules_sections() -> JSONResponse:
        data = _load_rules_yaml()
        discovered = _discover_rule_sections(data)
        sections = [
            {
                "id": info["id"],
                "label": info["label"],
                "filter": info["filter"],
                "filter_label": info["filter_label"],
                "count": len(_get_section_list(data, info["path"])),
                "readonly": info["readonly"],
                "hidden": info["hidden"],
            }
            for info in discovered.values()
        ]
        sections.sort(key=lambda s: (s["filter"], s["id"]))
        return JSONResponse(content={
            "sections": sections,
            "total_rules": sum(s["count"] for s in sections),
            "aliases": dict(_LEGACY_SECTION_ALIASES),
        })

    def _rules_etag() -> str:
        return etag_for_file(_resolve_rules_file())

    @app.get("/__ui__/api/rules/{section}")
    async def local_ui_rules_get(section: str) -> JSONResponse:
        data = _load_rules_yaml()
        info = _section_info(data, section)
        if info is None:
            return _unknown_section_response(section)
        items = _get_section_list(data, info["path"])
        return with_etag(JSONResponse(content={
            "section": info["id"],
            "label": info["label"],
            "readonly": info["readonly"],
            "items": items,
        }), _rules_etag())

    @app.post("/__ui__/api/rules/{section}")
    async def local_ui_rules_add(section: str, request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(status_code=400, content={"error": "invalid_json"})
        rule_id = _string_field(body.get("id"))
        if not rule_id:
            return JSONResponse(status_code=400, content={"error": "missing_id"})
        regex = _required_rule_regex(body)
        if regex is None:
            return JSONResponse(status_code=400, content={"error": "missing_regex"})
        invalid_regex = _invalid_regex_response(regex)
        if invalid_regex is not None:
            return invalid_regex
        invalid_id = _invalid_rule_id_response(section, rule_id)
        if invalid_id is not None:
            return invalid_id

        def build(snapshot: RulesSnapshot) -> RulesChange:
            data = snapshot.data
            info = _rule_section_or_error(data, section)
            items = _get_section_list(data, info["path"])
            if any(
                isinstance(item, dict) and str(item.get("id", "")) == rule_id for item in items
            ):
                raise RulesWriteError(
                    "id_exists", f"规则 id '{rule_id}' 已存在", status=409
                )
            if info["id"] in _NORMALIZED_ID_SECTIONS:
                guard_pii_rule_write(data.get("redaction"), rule_id, is_new=True)
            new_item: dict = {"id": rule_id, "regex": regex}
            _apply_rule_extras(new_item, body, info["id"])
            items.append(new_item)
            _set_section_list(data, info["path"], items)
            return _rules_change(
                snapshot,
                data,
                info,
                RuleEdit(
                    path=list(info["path"]),
                    op="add",
                    rule_id=rule_id,
                    fields={k: v for k, v in new_item.items() if k != "id"},
                ),
                audit={"section": info["id"], "rule_id": rule_id, "operation": "add"},
                payload={"section": info["id"], "item": new_item},
            )

        result = await _run_rules_write(build, request=request, event="ui.rule.update")
        if isinstance(result, JSONResponse):
            return result
        return with_etag(
            JSONResponse(
                status_code=201,
                content={"ok": True, "section": result["section"], "item": result["item"]},
            ),
            result["etag"],
        )

    @app.patch("/__ui__/api/rules/{section}/{rule_id}")
    async def local_ui_rules_update(section: str, rule_id: str, request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(status_code=400, content={"error": "invalid_json"})
        regex: str | None = None
        if "regex" in body:
            regex = _required_rule_regex(body)
            if regex is None:
                return JSONResponse(status_code=400, content={"error": "missing_regex"})
            invalid_regex = _invalid_regex_response(regex)
            if invalid_regex is not None:
                return invalid_regex

        def build(snapshot: RulesSnapshot) -> RulesChange:
            data = snapshot.data
            info = _rule_section_or_error(data, section)
            items = _get_section_list(data, info["path"])
            target = next(
                (
                    item
                    for item in items
                    if isinstance(item, dict) and str(item.get("id", "")) == rule_id
                ),
                None,
            )
            if target is None:
                raise RulesWriteError("rule_not_found", f"规则 '{rule_id}' 不存在", status=404)
            if info["id"] in _NORMALIZED_ID_SECTIONS:
                guard_pii_rule_write(data.get("redaction"), rule_id, is_new=False)
            changed: dict[str, object] = {}
            if regex is not None:
                target["regex"] = regex
                changed["regex"] = regex
            changed.update(_apply_rule_extras(target, body, info["id"]))
            _set_section_list(data, info["path"], items)
            return _rules_change(
                snapshot,
                data,
                info,
                RuleEdit(
                    path=list(info["path"]), op="update", rule_id=rule_id, fields=changed
                ),
                audit={
                    "section": info["id"],
                    "rule_id": rule_id,
                    "operation": "update",
                    "fields": sorted(changed),
                    # Which fields changed does not say whether a rule was
                    # switched off. Pattern text stays out; a bool does not.
                    "values": {
                        key: value
                        for key, value in changed.items()
                        if key not in _AUDIT_OPAQUE_RULE_FIELDS
                    },
                },
                payload={"section": info["id"], "item": target},
            )

        result = await _run_rules_write(build, request=request, event="ui.rule.update")
        if isinstance(result, JSONResponse):
            return result
        return with_etag(
            JSONResponse(
                content={"ok": True, "section": result["section"], "item": result["item"]}
            ),
            result["etag"],
        )

    @app.delete("/__ui__/api/rules/{section}/{rule_id}")
    async def local_ui_rules_delete(
        section: str,
        rule_id: str,
        request: Request,
        confirm_referenced: bool = False,
        confirm_empty: bool = False,
    ) -> JSONResponse:
        """Delete a rule, settling its ``relaxed_pii_ids`` membership in the same write.

        There is deliberately no "409, this rule is referenced": a dangling
        relaxed member changes no behaviour — the filter is a set intersection
        and simply skips it — so refusing would force an admin through a
        relaxed-mode migration to fix something harmless.
        """
        from aegisgate.core.request_redaction_settings import relaxed_cleanup_for_deleted_rule

        def build(snapshot: RulesSnapshot) -> RulesChange:
            data = snapshot.data
            info = _rule_section_or_error(data, section)
            items = _get_section_list(data, info["path"])
            new_items = [
                item
                for item in items
                if not (isinstance(item, dict) and str(item.get("id", "")) == rule_id)
            ]
            if len(new_items) == len(items):
                raise RulesWriteError("rule_not_found", f"规则 '{rule_id}' 不存在", status=404)
            _set_section_list(data, info["path"], new_items)

            ops: list[Any] = []
            relaxed_note: dict[str, Any] = {}
            if info["id"] == "redaction.pii_patterns":
                ops, relaxed_note = relaxed_cleanup_for_deleted_rule(
                    data.get("redaction") or {},
                    rule_id,
                    confirm_referenced=confirm_referenced,
                    confirm_empty=confirm_empty,
                )
            edit = RuleEdit(path=list(info["path"]), op="delete", rule_id=rule_id)
            text = (
                render_rule_with_leaf_ops(snapshot.text, data, edit, ops)
                if snapshot.exists
                else None
            )
            return RulesChange(
                expected=data,
                text=text,
                changed_top_keys=(str(info["path"][0]),),
                audit={
                    "section": info["id"],
                    "rule_id": rule_id,
                    "operation": "delete",
                    **relaxed_note,
                },
                payload={"section": info["id"], "relaxed": relaxed_note},
            )

        result = await _run_rules_write(build, request=request, event="ui.rule.update")
        if isinstance(result, JSONResponse):
            return result
        return with_etag(
            JSONResponse(
                content={"ok": True, "section": result["section"], **result["relaxed"]}
            ),
            result["etag"],
        )

    @app.post("/__ui__/api/rules_test")
    async def local_ui_rules_test(request: Request) -> JSONResponse:
        """Run a candidate regex against sample text and report the hit spans.

        Matching happens in a killable child process: a pattern typed here is a
        very plausible source of catastrophic backtracking, and reporting the
        timeout is more useful to the author than hanging a worker.
        """
        from aegisgate.core.regex_probe import (
            ProbeInputError,
            keyword_dense_samples,
            normalize_probe_input,
            probe,
        )

        try:
            body = await request.json()
        except Exception:
            return JSONResponse(status_code=400, content={"error": "invalid_json"})
        try:
            regex, samples = normalize_probe_input(body.get("regex"), body.get("samples"))
        except ProbeInputError:
            return JSONResponse(
                status_code=400,
                content={"error": "invalid_probe_input", "detail": "正则测试输入无效"},
            )

        samples = [*samples, *keyword_dense_samples(regex)]
        outcome = await asyncio.to_thread(probe, regex, samples)
        if outcome.get("error"):
            return JSONResponse(status_code=400, content={"error": "probe_failed", "detail": outcome["error"]})
        if outcome.get("timed_out"):
            return JSONResponse(content={
                "ok": True,
                "timed_out": True,
                "timeout_seconds": outcome["timeout_seconds"],
                "detail": (
                    f"正则在 {outcome['timeout_seconds']} 秒内未跑完，极可能存在灾难性回溯，"
                    "不建议保存"
                ),
                "results": [],
            })
        return JSONResponse(content={"ok": True, "timed_out": False, "results": outcome["results"]})

    @app.get("/__ui__/api/rules_action_map")
    async def local_ui_action_map_get() -> JSONResponse:
        data = _load_rules_yaml()
        return with_etag(
            JSONResponse(content={"action_map": data.get("action_map") or {}}), _rules_etag()
        )

    @app.patch("/__ui__/api/rules_action_map")
    async def local_ui_action_map_update(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(status_code=400, content={"error": "invalid_json"})
        allowed_actions = {"block", "review", "sanitize", "pass"}

        def build(snapshot: RulesSnapshot) -> RulesChange:
            data = snapshot.data
            action_map = data.get("action_map") or {}
            updates: list[tuple[list[str], object]] = []
            for category, threats in body.items():
                # An empty threat map asks for nothing; materialising the
                # category anyway would leave a key no patch can account for.
                if not isinstance(threats, dict) or not threats:
                    continue
                bucket = action_map.setdefault(str(category), {})
                for threat, action in threats.items():
                    if str(action) not in allowed_actions:
                        raise RulesWriteError(
                            "invalid_action", f"'{action}' 不是有效动作", status=400
                        )
                    if bucket.get(threat) != str(action):
                        updates.append(
                            (["action_map", str(category), str(threat)], str(action))
                        )
                    bucket[threat] = str(action)
            data["action_map"] = action_map
            text = (
                render_scalar_updates(snapshot.text, data, updates)
                if snapshot.exists
                else None
            )
            return RulesChange(
                expected=data,
                text=text,
                changed_top_keys=("action_map",),
                audit={
                    "section": "action_map",
                    "operation": "update",
                    "entries": [".".join(path[1:]) for path, _ in updates],
                },
                payload={"action_map": action_map},
            )

        result = await _run_rules_write(build, request=request, event="ui.rule.update")
        if isinstance(result, JSONResponse):
            return result
        return with_etag(
            JSONResponse(content={"ok": True, "action_map": result["action_map"]}),
            result["etag"],
        )

    # ------------------------------------------------------------------
    # Request-side redaction panel (read-only)
    # ------------------------------------------------------------------

    @app.get("/__ui__/api/request_redaction/settings")
    async def local_ui_request_redaction_settings() -> JSONResponse:
        """Everything the request-redaction panel renders, already computed.

        The panel derives nothing: which surfaces a rule is live on depends on
        the relaxed set, the route split, a role check and a separate hard-coded
        V2 set, and a second implementation of that in the browser would be free
        to drift from the one the request path uses.

        The ``ETag`` is the *rules file's*. The four master switches live in
        ``.env`` and carry their own ``env_etag`` in the body, so the console can
        notice they went stale without that entering this resource's concurrency
        control.
        """
        from aegisgate.core.request_redaction_settings import build_settings_payload

        payload = await asyncio.to_thread(build_settings_payload)
        # The payload carries the ETag read at the start of its own construction,
        # so the validator can never be newer than the state it describes.
        return with_etag(JSONResponse(content=payload), payload["rules_etag"])

    @app.patch("/__ui__/api/request_redaction/settings")
    async def local_ui_request_redaction_patch(request: Request) -> JSONResponse:
        """Apply one strongly typed domain change to the redaction config.

        No arbitrary key paths: the accepted shapes are named operations
        (``set_mode``, ``set_membership``, ``materialize_custom``,
        ``remove_unresolved``) plus three scalar values. Everything is validated
        inside the write transaction against the document read under the lock, so
        "is this a known id?" is answered about the bytes being edited.

        Unlike ``/rules/{section}``, this endpoint **requires** a concrete
        ``If-Match``. It is new, so there is no client that predates the header,
        and the whole point of these operations is that they rewrite a list the
        caller was looking at.
        """
        from aegisgate.core.request_redaction_settings import (
            apply_settings_patch,
            build_settings_payload,
        )

        try:
            body = await request.json()
        except Exception:
            return JSONResponse(status_code=400, content={"error": "invalid_json"})

        def build(snapshot: RulesSnapshot) -> RulesChange:
            data = snapshot.data
            ops, audit = apply_settings_patch(body, data)
            text = (
                render_leaf_ops(snapshot.text, data, ops) if snapshot.exists else None
            )
            return RulesChange(
                expected=data,
                text=text,
                changed_top_keys=("redaction",),
                audit={"section": "redaction", **audit},
                payload={},
            )

        result = await _run_rules_write(
            build,
            request=request,
            event="ui.rule.update",
            require_if_match=True,
        )
        if isinstance(result, JSONResponse):
            return result
        payload = await asyncio.to_thread(build_settings_payload)
        return with_etag(JSONResponse(content={"ok": True, **payload}), result["etag"])

    # ------------------------------------------------------------------
    # Exact-value redaction management
    # ------------------------------------------------------------------

    # v4 §2.6: "V1/V2 均适用" was wrong in both directions — on V1 it only
    # reaches the flat message text of the chat routes, and on V2 it needs a
    # second switch.
    _REDACT_VALUES_DESCRIPTION = (
        "精确值脱敏：配置的字符串命中后替换为 [REDACTED:EXACT_VALUE]，最少 10 个字符，"
        "适合保护 API Key、密钥等敏感数据。"
        "覆盖面：V1 对话路由的扁平消息文本、结构化内容、instructions、工具定义、"
        "通用 /v1/<subpath> JSON 与 multipart 表单字段均生效；multipart 文件内容不扫描。"
        "V2 需 enable_exact_value_redaction 与 v2_enable_request_redaction 同时为 true。"
        "替换不可还原。"
    )

    def _mask_value(val: str) -> str:
        if len(val) <= 10:
            return val[:2] + "*" * (len(val) - 2)
        return val[:4] + "****" + val[-3:]

    def _redact_values_etag() -> str:
        from aegisgate.config.redact_values import _config_path

        return etag_for_file(_config_path())

    _REDACT_VALUES_DEGRADED_DETAIL = (
        "精确值文件当前无法读取（密钥不匹配、或文件损坏），精确值脱敏已停止生效。"
        "文件里原有的值仍在磁盘上但本进程读不出来，此时写入会用新内容整体覆盖它、"
        "永久丢弃那些值，因此拒绝写入。请先恢复正确的 Fernet 密钥或从备份还原该文件。"
    )

    def _redact_values_unreadable() -> JSONResponse | None:
        """Refuse a write while the file's contents cannot be read.

        The console edits this list read-modify-write, so a save made against a
        file that failed to decrypt would replace real values with just the one
        being added. Callers must run :func:`load_redact_values` first — the flag
        describes the most recent load, and the loader is mtime-cached.
        """
        from aegisgate.config.redact_values import redact_values_degraded

        if not redact_values_degraded():
            return None
        return JSONResponse(
            status_code=409,
            content={
                "error": "values_file_unreadable",
                "detail": _REDACT_VALUES_DEGRADED_DETAIL,
            },
        )

    @app.get("/__ui__/api/redact_values")
    async def local_ui_redact_values_list() -> JSONResponse:
        from aegisgate.config.redact_values import (
            load_redact_values,
            redact_values_degraded,
        )

        values = load_redact_values()
        # An unreadable file also yields an empty list, and rendering that as
        # "nothing configured yet" is what invited the overwrite: the console
        # offered an add button whose save would have discarded the real values.
        degraded = redact_values_degraded()
        items = [{"masked": _mask_value(v), "length": len(v)} for v in values]
        return with_etag(
            JSONResponse(content={
                "items": items,
                "count": len(items),
                "degraded": degraded,
                "degraded_detail": _REDACT_VALUES_DEGRADED_DETAIL if degraded else None,
                "description": _REDACT_VALUES_DESCRIPTION,
            }),
            _redact_values_etag(),
        )

    @app.post("/__ui__/api/redact_values")
    async def local_ui_redact_values_add(request: Request) -> JSONResponse:
        from aegisgate.config.redact_values import load_redact_values, save_redact_values

        conflict = if_match_conflict(request, _redact_values_etag())
        if conflict is not None:
            return conflict
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(status_code=400, content={"error": "invalid_json"})
        value = body.get("value", "")
        if not isinstance(value, str) or not value.strip():
            return JSONResponse(status_code=400, content={"error": "value_required"})
        value = value.strip()
        if len(value) < 10:
            return JSONResponse(status_code=400, content={"error": "value_too_short", "detail": "至少 10 个字符"})
        values = load_redact_values()
        unreadable = _redact_values_unreadable()
        if unreadable is not None:
            return unreadable
        if value in values:
            return JSONResponse(status_code=409, content={"error": "duplicate", "detail": "该值已存在"})
        values.append(value)
        try:
            save_redact_values(values)
        except ValueError:
            return JSONResponse(
                status_code=400,
                content={"error": "validation_error", "detail": "值未通过校验"},
            )
        return with_etag(
            JSONResponse(content={"ok": True, "count": len(values)}), _redact_values_etag()
        )

    @app.delete("/__ui__/api/redact_values/{index}")
    async def local_ui_redact_values_delete(index: int, request: Request) -> JSONResponse:
        from aegisgate.config.redact_values import load_redact_values, save_redact_values

        # Positional index over a shared list: without the ETag check a stale tab
        # deleting "row 3" would remove whatever now sits at row 3.
        conflict = if_match_conflict(request, _redact_values_etag())
        if conflict is not None:
            return conflict
        values = load_redact_values()
        unreadable = _redact_values_unreadable()
        if unreadable is not None:
            # This one cannot lose data — an unreadable file loads as empty, so
            # every index 404s — but "index out of range" describes the wrong
            # problem to whoever is looking at a list that should not be empty.
            return unreadable
        if index < 0 or index >= len(values):
            return JSONResponse(status_code=404, content={"error": "index_out_of_range"})
        values.pop(index)
        save_redact_values(values)
        return with_etag(
            JSONResponse(content={"ok": True, "count": len(values)}), _redact_values_etag()
        )

    # ------------------------------------------------------------------
    # Docker compose file editor
    # ------------------------------------------------------------------

    _COMPOSE_FILES_ALLOWED = frozenset({
        "docker-compose.yml",
    })

    def _compose_file_path(filename: str) -> Path:
        # AEGIS_COMPOSE_DIR: explicit mount path (e.g. /app/project pointing to host project root).
        # Empty → default to config/compose/ (volume-mounted, host-accessible).
        if settings.compose_dir:
            base = Path(settings.compose_dir)
        else:
            base = Path.cwd() / "config" / "compose"
        return (base / filename).resolve()

    @app.get("/__ui__/api/compose")
    async def local_ui_compose_list() -> JSONResponse:
        items = []
        for name in sorted(_COMPOSE_FILES_ALLOWED):
            path = _compose_file_path(name)
            items.append({"filename": name, "exists": path.is_file()})
        return JSONResponse(content={"items": items})

    @app.get("/__ui__/api/compose/{filename:path}")
    async def local_ui_compose_get(filename: str) -> JSONResponse:
        if filename not in _COMPOSE_FILES_ALLOWED:
            return JSONResponse(status_code=404, content={"error": "not_allowed"})
        path = _compose_file_path(filename)
        if not path.is_file():
            return JSONResponse(status_code=404, content={"error": "file_not_found"})
        return with_etag(
            JSONResponse(content={"filename": filename, "content": path.read_text(encoding="utf-8")}),
            etag_for_file(path),
        )

    @app.put("/__ui__/api/compose/{filename:path}")
    async def local_ui_compose_put(filename: str, request: Request) -> JSONResponse:
        if filename not in _COMPOSE_FILES_ALLOWED:
            return JSONResponse(status_code=404, content={"error": "not_allowed"})
        conflict = if_match_conflict(request, etag_for_file(_compose_file_path(filename)))
        if conflict is not None:
            return conflict
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(status_code=400, content={"error": "invalid_json"})
        content = body.get("content", "")
        if not isinstance(content, str):
            return JSONResponse(status_code=400, content={"error": "content_must_be_string"})
        try:
            yaml.safe_load(content)
        except yaml.YAMLError:
            return JSONResponse(
                status_code=400,
                content={"error": "invalid_yaml", "detail": "YAML 格式无效"},
            )
        path = _compose_file_path(filename)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False, dir=str(path.parent), suffix=".tmp") as tmp:
                tmp.write(content)
                tmp_path = Path(tmp.name)
            tmp_path.replace(path)
        except OSError:
            return JSONResponse(status_code=500, content={"error": "write_failed", "detail": "无法写入文件"})
        from aegisgate.core.ui_control_audit import write_control_audit

        new_etag = etag_for_file(path)
        write_control_audit(
            request,
            event="ui.compose.update",
            resource="compose",
            operation="update",
            result="ok",
            new_etag=new_etag,
            extra={"filename": filename},
        )
        return with_etag(
            JSONResponse(content={"ok": True, "filename": filename, "save_path": str(path)}),
            new_etag,
        )

    # ------------------------------------------------------------------
    # Audit log explorer
    # ------------------------------------------------------------------

    _AUDIT_CSV_COLUMNS: tuple[str, ...] = (
        "ts", "request_id", "session_id", "tenant_id", "route", "event",
        "risk_score", "risk_threshold", "requires_human_review",
        "request_disposition", "response_disposition",
        "disposition_reasons", "security_tags", "enforcement_actions",
    )
    # Excel and friends execute a cell whose text starts with one of these.
    _CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

    def _audit_filter_from_query(request: Request):
        from aegisgate.core.audit_query import AuditFilter, parse_timestamp

        params = request.query_params
        raw_min_risk = params.get("min_risk", "").strip()
        try:
            min_risk = float(raw_min_risk) if raw_min_risk else None
        except ValueError:
            min_risk = None
        return AuditFilter(
            since=parse_timestamp(params.get("since")),
            until=parse_timestamp(params.get("until")),
            route=params.get("route", "").strip(),
            disposition=params.get("disposition", "").strip(),
            min_risk=min_risk,
            tag=params.get("tag", "").strip(),
            event=params.get("event", "").strip()[:64],
            request_id=params.get("request_id", "").strip()[:128],
            text=params.get("q", "").strip(),
        )

    def _audit_paging(request: Request, default_limit: int, max_limit: int) -> tuple[int | None, int]:
        params = request.query_params
        raw_cursor = params.get("cursor", "").strip()
        try:
            cursor = int(raw_cursor) if raw_cursor else None
        except ValueError:
            cursor = None
        try:
            limit = int(params.get("limit", default_limit))
        except ValueError:
            limit = default_limit
        return cursor, max(1, min(limit, max_limit))

    def _audit_unavailable() -> JSONResponse:
        return JSONResponse(
            status_code=404,
            content={
                "error": "audit_log_disabled",
                "detail": "AEGIS_AUDIT_LOG_PATH 为空，审计文件未启用",
            },
        )

    def _csv_cell(value: object) -> str:
        if isinstance(value, (list, tuple)):
            text = " | ".join(str(item) for item in value)
        elif value is None:
            text = ""
        else:
            text = str(value)
        if text.startswith(_CSV_FORMULA_PREFIXES):
            text = "'" + text
        return text

    @app.get("/__ui__/api/audit")
    async def local_ui_audit_query(request: Request) -> JSONResponse:
        """Page backwards through the audit log, newest record first."""
        from aegisgate.core.audit_query import (
            DEFAULT_LIMIT,
            MAX_LIMIT,
            query_log,
            resolve_audit_path,
        )

        path = resolve_audit_path()
        if path is None:
            return _audit_unavailable()
        cursor, limit = _audit_paging(request, DEFAULT_LIMIT, MAX_LIMIT)
        criteria = _audit_filter_from_query(request)
        result = await asyncio.to_thread(
            query_log, path, criteria, cursor=cursor, limit=limit
        )
        return JSONResponse(content={
            "items": result.items,
            "next_cursor": result.next_cursor,
            "reached_start": result.reached_start,
            "budget_exhausted": result.budget_exhausted,
            "scanned_bytes": result.scanned_bytes,
            "file_size": result.file_size,
            "malformed_lines": result.malformed_lines,
            "path": str(path),
            "exists": path.is_file(),
        })

    @app.get("/__ui__/api/audit/summary")
    async def local_ui_audit_summary(request: Request) -> JSONResponse:
        from aegisgate.core.audit_query import resolve_audit_path, summarize_log

        path = resolve_audit_path()
        if path is None:
            return _audit_unavailable()
        criteria = _audit_filter_from_query(request)
        summary = await asyncio.to_thread(summarize_log, path, criteria)
        return JSONResponse(content=summary)

    @app.get("/__ui__/api/audit/record/{request_id}")
    async def local_ui_audit_record(request_id: str) -> JSONResponse:
        from aegisgate.core.audit_query import AuditFilter, query_log, resolve_audit_path

        path = resolve_audit_path()
        if path is None:
            return _audit_unavailable()
        result = await asyncio.to_thread(
            query_log, path, AuditFilter(request_id=request_id.strip()), limit=20
        )
        if not result.items:
            return JSONResponse(status_code=404, content={"error": "record_not_found"})
        return JSONResponse(content={"request_id": request_id, "items": result.items})

    @app.get("/__ui__/api/audit/export")
    async def local_ui_audit_export(request: Request) -> Response:
        """Export the current filter as JSONL or CSV, capped at MAX_EXPORT_LIMIT rows."""
        import csv
        import io

        from aegisgate.core.audit_query import (
            MAX_EXPORT_LIMIT,
            query_log,
            resolve_audit_path,
        )

        path = resolve_audit_path()
        if path is None:
            return _audit_unavailable()
        fmt = request.query_params.get("format", "jsonl").strip().lower()
        if fmt not in {"jsonl", "csv"}:
            return JSONResponse(status_code=400, content={"error": "invalid_format"})
        cursor, limit = _audit_paging(request, MAX_EXPORT_LIMIT, MAX_EXPORT_LIMIT)
        criteria = _audit_filter_from_query(request)
        result = await asyncio.to_thread(
            query_log, path, criteria, cursor=cursor, limit=limit
        )

        if fmt == "jsonl":
            body = "".join(
                json.dumps({k: v for k, v in item.items() if k != "_offset"}, ensure_ascii=False) + "\n"
                for item in result.items
            )
            media_type = "application/x-ndjson"
            filename = "aegisgate-audit.jsonl"
        else:
            buffer = io.StringIO()
            writer = csv.writer(buffer)
            writer.writerow(_AUDIT_CSV_COLUMNS)
            for item in result.items:
                writer.writerow([_csv_cell(item.get(column)) for column in _AUDIT_CSV_COLUMNS])
            body = buffer.getvalue()
            media_type = "text/csv; charset=utf-8"
            filename = "aegisgate-audit.csv"

        return Response(
            content=body,
            media_type=media_type,
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "X-Aegis-Export-Rows": str(len(result.items)),
                "X-Aegis-Export-Truncated": "1" if result.next_cursor is not None else "0",
                "X-Aegis-Export-Filters": "applied",
            },
        )

    @app.get("/__ui__/api/audit/facets")
    async def local_ui_audit_facets(request: Request) -> JSONResponse:
        from aegisgate.core.audit_query import query_log, resolve_audit_path

        path = resolve_audit_path()
        if path is None:
            return _audit_unavailable()
        criteria = _audit_filter_from_query(request)
        result = await asyncio.to_thread(query_log, path, criteria, limit=200)
        events: dict[str, int] = {}
        dispositions: dict[str, int] = {}
        for item in result.items:
            event = str(item.get("event") or "unknown")[:64]
            events[event] = events.get(event, 0) + 1
            disposition = str(
                item.get("request_disposition") or item.get("response_disposition") or "unknown"
            )[:32]
            dispositions[disposition] = dispositions.get(disposition, 0) + 1
        def _top(bucket: dict[str, int]) -> list[dict[str, object]]:
            ranked = sorted(bucket.items(), key=lambda pair: pair[1], reverse=True)[:20]
            return [{"key": key, "count": count} for key, count in ranked]
        return JSONResponse(
            content={
                "events": _top(events),
                "dispositions": _top(dispositions),
                "truncated": result.next_cursor is not None,
                "timezone": "UTC",
            }
        )

    @app.get("/__ui__/api/audit/timeline/{request_id}")
    async def local_ui_audit_timeline(request_id: str) -> JSONResponse:
        from aegisgate.core.audit_query import AuditFilter, query_log, resolve_audit_path

        path = resolve_audit_path()
        if path is None:
            return _audit_unavailable()
        rid = request_id.strip()[:128]
        result = await asyncio.to_thread(
            query_log,
            path,
            AuditFilter(request_id=rid, match_control_request_id=True),
            limit=100,
        )
        items = []
        for item in result.items:
            event = str(item.get("event") or "")
            items.append(
                {
                    "ts": item.get("ts"),
                    "event": event,
                    "kind": "control" if event.startswith("ui.") or event.startswith("ui_") else "business",
                    "route": item.get("route"),
                    "disposition": item.get("request_disposition") or item.get("response_disposition"),
                }
            )
        return JSONResponse(
            content={
                "request_id": rid,
                "items": items,
                "next_cursor": result.next_cursor,
                "budget_exhausted": result.budget_exhausted,
            }
        )

    # ------------------------------------------------------------------
    # Dangerous response samples
    # ------------------------------------------------------------------

    @app.get("/__ui__/api/dangerous_samples/dates")
    async def local_ui_dangerous_sample_dates() -> JSONResponse:
        from aegisgate.core.audit_query import list_dangerous_sample_dates

        return JSONResponse(content={
            "items": list_dangerous_sample_dates(),
            "enabled": bool(settings.enable_dangerous_response_log),
        })

    @app.get("/__ui__/api/dangerous_samples")
    async def local_ui_dangerous_samples(request: Request) -> JSONResponse:
        from aegisgate.core.audit_query import (
            DEFAULT_LIMIT,
            MAX_LIMIT,
            query_log,
            resolve_dangerous_sample_path,
        )

        date_str = request.query_params.get("date", "").strip()
        path = resolve_dangerous_sample_path(date_str)
        if path is None:
            return JSONResponse(
                status_code=404,
                content={"error": "sample_file_not_found", "detail": date_str},
            )
        cursor, limit = _audit_paging(request, DEFAULT_LIMIT, MAX_LIMIT)
        criteria = _audit_filter_from_query(request)
        result = await asyncio.to_thread(
            query_log, path, criteria, cursor=cursor, limit=limit
        )
        return JSONResponse(content={
            "date": date_str,
            "items": result.items,
            "next_cursor": result.next_cursor,
            "reached_start": result.reached_start,
            "budget_exhausted": result.budget_exhausted,
            "file_size": result.file_size,
        })

    # ------------------------------------------------------------------
    # Gateway forwarding (config/gw_forwards.json)
    # ------------------------------------------------------------------

    @app.get("/__ui__/api/forwards")
    async def local_ui_forwards_list() -> JSONResponse:
        return with_etag(JSONResponse(content=_forwards_payload()), _forwards_etag())

    @app.post("/__ui__/api/forwards")
    async def local_ui_forwards_create(request: Request) -> JSONResponse:
        from aegisgate.core import gw_forwards

        body = await _forward_request_body(request)
        if isinstance(body, JSONResponse):
            return body
        host = _string_field(body.get("host"))
        if not host:
            return JSONResponse(status_code=400, content={"error": "missing_host", "detail": "网关域名为必填"})
        rule, reason = _forward_rule_from_body(host, body)
        if rule is None:
            return _invalid_forward_response(reason)
        try:
            etag = gw_forwards.create(rule, if_match=if_match_header(request))
        except Exception as exc:
            response = _forward_write_error(exc)
            if response is None:
                raise
            return response
        from aegisgate.core.ui_control_audit import write_control_audit

        write_control_audit(
            request,
            event="ui.forward.create",
            resource="forward",
            operation="create",
            result="ok",
            legacy_event="ui_forward_create",
            new_etag=etag,
            extra={"forward_host": rule.host, **_forward_rule_audit(rule)},
        )
        return with_etag(
            JSONResponse(status_code=201, content={"ok": True, "host": rule.host}), etag
        )

    @app.patch("/__ui__/api/forwards/{host}")
    async def local_ui_forwards_update(host: str, request: Request) -> JSONResponse:
        from aegisgate.core import gw_forwards

        body = await _forward_request_body(request)
        if isinstance(body, JSONResponse):
            return body
        previous_host = gw_forwards.route_host(host)
        new_host = _string_field(body.get("host")) or previous_host
        rule, reason = _forward_rule_from_body(new_host, body)
        if rule is None:
            return _invalid_forward_response(reason)
        # Live table, not the file: a denied entry has no parsed rule to diff.
        previous = gw_forwards.get(previous_host)
        try:
            # One write: the old entry (and any raw key routing to it) goes and the
            # new one lands together, so a failed save cannot leave the host unset.
            etag = gw_forwards.replace(host, rule, if_match=if_match_header(request))
        except Exception as exc:
            response = _forward_write_error(exc)
            if response is None:
                raise
            return response
        from aegisgate.core.ui_control_audit import write_control_audit

        write_control_audit(
            request,
            event="ui.forward.update",
            resource="forward",
            operation="update",
            result="ok",
            legacy_event="ui_forward_update",
            new_etag=etag,
            extra={
                "forward_host": rule.host,
                "previous_host": previous_host,
                **_forward_rule_audit(rule),
                "previous": _forward_rule_audit(previous) if previous is not None else None,
            },
        )
        return with_etag(JSONResponse(content={"ok": True, "host": rule.host}), etag)

    @app.delete("/__ui__/api/forwards/{host}")
    async def local_ui_forwards_delete(host: str, request: Request) -> JSONResponse:
        from aegisgate.core import gw_forwards

        previous = gw_forwards.get(gw_forwards.route_host(host))
        try:
            removed = gw_forwards.delete(host, if_match=if_match_header(request))
        except Exception as exc:
            response = _forward_write_error(exc)
            if response is None:
                raise
            return response
        if not removed:
            return JSONResponse(status_code=404, content={"error": "forward_not_found"})
        from aegisgate.core.ui_control_audit import write_control_audit

        write_control_audit(
            request,
            event="ui.forward.delete",
            resource="forward",
            operation="delete",
            result="ok",
            legacy_event="ui_forward_delete",
            extra={
                "forward_host": gw_forwards.route_host(host),
                "previous": _forward_rule_audit(previous) if previous is not None else None,
            },
        )
        return with_etag(JSONResponse(content={"ok": True}), _forwards_etag())

    @app.post("/__ui__/api/forwards/probe")
    async def local_ui_forwards_probe(request: Request) -> JSONResponse:
        actor_ip = request.client.host if request.client else "unknown"
        if not _probe_limiter().is_allowed(actor_ip):
            return JSONResponse(
                status_code=429,
                content={"error": "probe_rate_limited", "detail": "连通性测试过于频繁，请稍后再试"},
            )
        body = await _forward_request_body(request)
        if isinstance(body, JSONResponse):
            return body
        upstream_base = _normalize_input_upstream_base(body.get("upstream_base"))
        probe_error = _probe_request_error(upstream_base)
        if probe_error is not None:
            return probe_error
        hostname = (urlparse(upstream_base).hostname or "").strip().lower().strip(".")
        from aegisgate.core.ui_control_audit import write_control_audit

        write_control_audit(
            request,
            event="ui.forward.probe",
            resource="forward",
            operation="probe",
            result="ok",
            legacy_event="ui_forward_probe",
            extra={"upstream_host": hostname},
        )
        return JSONResponse(content={"ok": True, **await _probe_upstream(upstream_base)})

    # ------------------------------------------------------------------
    # Gateway restart
    # ------------------------------------------------------------------

    @app.post("/__ui__/api/restart")
    async def local_ui_restart(request: Request) -> JSONResponse:
        from aegisgate.core.ui_control_audit import write_control_audit

        write_control_audit(
            request,
            event="ui.restart.request",
            resource="gateway",
            operation="restart",
            result="ok",
            legacy_event="ui_restart_requested",
        )
        async def _do_restart() -> None:
            await asyncio.sleep(1.5)
            os.kill(os.getpid(), signal.SIGTERM)
        asyncio.ensure_future(_do_restart())
        return JSONResponse(content={"ok": True, "message": "gateway will restart in ~1.5s"})


# ---------------------------------------------------------------------------
# Helpers used by register_ui_routes closures
# ---------------------------------------------------------------------------

def _get_boot_time() -> float:
    """Late import to avoid circular dependency with gateway.py."""
    from aegisgate.core.gateway import _BOOT_TIME
    return _BOOT_TIME


def _ui_bootstrap_payload(request: Request | None = None) -> dict[str, object]:
    session_token = _ui_session_token(request) if request is not None else ""
    return {
        "app_name": settings.app_name,
        "status": "running",
        "uptime_seconds": int(time.time() - _get_boot_time()),
        "server": {"host": settings.host, "port": settings.port},
        "upstream_base_url": safe_ui_url((settings.upstream_base_url or "").strip()),
        "security": {
            "level": settings.security_level,
            "strict_command_block": settings.strict_command_block_enabled,
        },
        "v2": {
            "enabled": settings.enable_v2_proxy,
            "request_redaction": settings.v2_enable_request_redaction,
            "response_filter": settings.v2_enable_response_command_filter,
        },
        "ui": {
            "session_ttl_seconds": settings.local_ui_session_ttl_seconds,
            "csrf_token": _ui_csrf_token(session_token) if session_token else "",
        },
        "docs": _docs_catalog(),
        "config_sections": [dict(section) for section in _UI_CONFIG_SECTIONS],
    }
