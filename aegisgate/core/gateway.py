"""FastAPI app entry — assembly module.

This file imports from sub-modules and wires the application together.
The actual logic lives in:
- gateway_keys.py     — key & proxy token management
- gateway_network.py  — trusted proxy, loopback, internal IP checks
- gateway_auth.py     — UI session, CSRF, admin auth, blocked response
- gateway_ui_config.py — config field data, docs catalog, env helpers
- gateway_ui_routes.py — UI / keys / rules / compose endpoints
"""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from collections import defaultdict
from contextlib import asynccontextmanager
from pathlib import Path
from threading import Lock
from urllib.parse import unquote

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles

from aegisgate.adapters.openai_compat.router import (
    _STREAM_WINDOW_MAX_CHARS,
    _resolve_holdback,
    close_runtime_dependencies,
    close_semantic_async_client,
    prune_expired_mappings,
    reload_runtime_dependencies,
    router as openai_router,
)
from aegisgate.adapters.openai_compat.offload import (
    shutdown_filter_pipeline_executor,
)
from aegisgate.adapters.openai_compat.upstream import close_upstream_async_client
from aegisgate.adapters.relay_compat.router import router as relay_router
from aegisgate.adapters.v2_proxy.router import (
    close_v2_async_client,
    router as v2_proxy_router,
)
from aegisgate.config.settings import settings
from aegisgate.core.audit import audit_sink_health, shutdown_audit_worker
from aegisgate.core.dangerous_response_log import shutdown_dangerous_response_log_worker
from aegisgate.core.hot_reload import HotReloader, build_watcher
from aegisgate.core.mapping_prune_task import MappingPruneTask
from aegisgate.core.process_identity import (
    log_process_identity,
    process_identity_payload,
)
from aegisgate.util.masking import mask_for_log
from aegisgate.util.safe_logging import safe_path_for_log, safe_url_for_log
from aegisgate.util.request_body import read_request_body_limited

# --- Re-exports from sub-modules (backward compatibility) ---
from aegisgate.core.gateway_keys import (  # noqa: F401
    _FORBIDDEN_UPSTREAM_BASE_EXAMPLES,
    _GATEWAY_KEY_FILE,
    _is_forbidden_upstream_base_example,
    _normalize_input_upstream_base,
    _PROXY_TOKEN_FILE,
    _PROXY_TOKEN_HEADER,
    _ensure_gateway_key,
    _ensure_proxy_token,
    _gateway_key_cached,
    _normalize_required_whitelist_list,
    get_proxy_token_value,
)
from aegisgate.core.gateway_network import (  # noqa: F401
    _LOOPBACK_HOSTS,
    _is_internal_ip,
    _is_loopback_ip,
    _is_trusted_proxy,
    _parse_trusted_proxy_ips,
    _real_client_ip,
)
import aegisgate.core.gateway_network as _gw_net  # noqa: F401 — used by tests
from aegisgate.core.gateway_auth import (  # noqa: F401
    _UI_SESSION_COOKIE,
    _apply_ui_security_headers,
    _blocked_response,
    _create_ui_session_token,
    _gateway_token_base_url,
    _is_passthrough_read_path,
    _is_public_ui_path,
    _path_has_dot_segment,
    _is_ui_authenticated,
    _is_valid_ui_session,
    _public_base_url,
    _sanitize_public_host,
    _string_field,
    _ui_client_fingerprint,
    _ui_csrf_token,
    _ui_session_signature,
    _verify_admin_gateway_key,
    _verify_ui_csrf,
)
from aegisgate.core.gateway_ui_config import (  # noqa: F401
    _coerce_config_value,
    _docs_catalog,
    _field_default,
    _parse_bool_value,
    _read_env_lines,
    _resolve_doc_path,
    _serialize_env_value,
    _ui_config_field_map,
    _ui_config_payload,
    _write_env_updates,
    _UI_CONFIG_FIELDS,
)
from aegisgate.core.gateway_ui_routes import (  # noqa: F401
    register_ui_routes,
    _ui_bootstrap_payload,
)
from aegisgate.providers.api import register_provider_routes

from aegisgate.providers.resolver import ProviderRouteError, get_provider_resolver
from aegisgate.core.gw_tokens import (
    find_token as gw_tokens_find_token,
    get as gw_tokens_get,
    inject_builtin_compat_tokens as gw_tokens_inject_builtin_compat,
    inject_docker_upstreams as gw_tokens_inject_docker_upstreams,
    load as gw_tokens_load,
    register as gw_tokens_register,
    unregister as gw_tokens_unregister,
    update as gw_tokens_update,
)
from aegisgate.config.feature_flags import recheck_disabled_filters
from aegisgate.core.gw_forwards import load as gw_forwards_load
from aegisgate.core.forward_middleware import HostForwardMiddleware
from aegisgate.core.forward_routes import (
    audit_boundary_rejection as audit_forward_boundary_rejection,
    register_forward_routes,
)
from aegisgate.init_config import assert_security_bootstrap_ready, ensure_config_dir
from aegisgate.observability.logging import configure_logging
from aegisgate.observability.metrics import inc_request, observe_request_duration
from aegisgate.observability.metrics import get_metrics_app
from aegisgate.observability.tracing import trace_span
from aegisgate.observability.tracing import init_tracing
from aegisgate.storage.crypto import ensure_key as _ensure_fernet_key
from aegisgate.core.security_boundary import (
    build_nonce_cache,
    build_signature_payload,
    now_ts,
    verify_hmac_signature,
)
from aegisgate.storage.offload import shutdown_store_io_executor
from aegisgate.util.logger import logger
from aegisgate.util.redaction_whitelist import normalize_whitelist_keys

# /v1/__gw__/t/{token}/chat/completions -> /v1/chat/completions
# /v1/__gw__/t/{token}__redact/chat/completions -> redact-only mode
# /v1/__gw__/t/{token}__passthrough/chat/completions -> passthrough mode
# /v2/__gw__/t/{token}/proxy -> /v2/proxy
_GW_TOKEN_PATH_RE = re.compile(r"^/(v1|v2)/__gw__/t/([^/]+?)(?:__([a-z]+))?(?:/(.*))?$")
_VALID_FILTER_MODES = frozenset({"redact", "passthrough"})
# Longer values are rejected before the nonce cache so a client cannot pin a huge key.
_MAX_HMAC_NONCE_CHARS = 128


def _token_rest_has_dot_segment(rest: str) -> bool:
    """True when the token-route suffix contains a '.' or '..' segment.

    ``scope["path"]`` is usually percent-decoded already, but a scope can still
    carry ``%2e`` / ``%2e%2e`` (or ``%2f`` hiding a slash). httpx normalizes
    either form, so the rewritten path would leave the upstream base.
    """
    decoded = unquote(rest)
    return any(segment in {".", ".."} for segment in decoded.split("/"))


_mapping_prune_task: MappingPruneTask | None = None
_hot_reloader: HotReloader | None = None


def _trusted_scope_id(kind: str, *parts: object) -> str:
    normalized_parts = [str(part).strip() for part in parts if str(part).strip()]
    if not normalized_parts:
        return str(kind).strip() or "trusted"
    digest = hashlib.sha256("|".join(normalized_parts).encode("utf-8")).hexdigest()[:12]
    prefix = str(kind).strip() or "trusted"
    return f"{prefix}:{digest}"


def _assign_boundary_tenant_scope(
    request: Request,
    boundary: dict[str, object],
    *,
    source: str,
) -> str:
    existing = str(request.scope.get("aegis_tenant_id") or "").strip()
    if existing:
        boundary["tenant_id"] = existing
        return existing

    client_ip = _real_client_ip(request)
    upstream_base = str(request.scope.get("aegis_upstream_base") or "").strip()
    tenant_id = _trusted_scope_id(source, client_ip, upstream_base)
    request.scope["aegis_tenant_id"] = tenant_id
    boundary["tenant_id"] = tenant_id
    return tenant_id


def _log_stream_scan_config() -> None:
    """Record the effective stream-scan cadence once per process start.

    Not /ready: that path is in _PASSTHROUGH_PATHS and the security boundary
    short-circuits GET/HEAD on it, so publishing the window, the interval and
    the holdback there would hand an unauthenticated caller exactly the three
    quantities this setting refuses to expose as knobs.

    A log line is also the better answer to the motivation.
    stream_scan_interval_chunks is pinned in _IMMUTABLE_FIELDS, so the startup
    value *is* the value for this process's life and one line is complete; and
    an incident review reads logs, which /ready cannot be asked about after the
    fact.
    """
    logger.info(
        "stream scan config: window_chars=%d interval_chunks=%d holdback_events=%d",
        _STREAM_WINDOW_MAX_CHARS,
        settings.stream_scan_interval_chunks,
        _resolve_holdback(settings.stream_scan_interval_chunks),
    )


def _initialize_observability() -> None:
    configure_logging(settings.log_level, json_format=settings.log_json)
    init_tracing(settings.app_name)


def _mount_metrics_endpoint(target_app: FastAPI) -> None:
    metrics_app = get_metrics_app()
    if metrics_app is not None:
        target_app.mount("/metrics", metrics_app)


def _observability_route_label(path: str) -> str:
    matched = _GW_TOKEN_PATH_RE.match(path)
    if matched:
        return f"token_{matched.group(1)}"
    if path.startswith("/__fwd__"):
        # Forwarded (non-LLM) traffic gets one label of its own instead of the
        # upstream path, which would explode label cardinality.
        return "forward"
    if path == "/":
        return "root"
    if path == "/health":
        return "health"
    if path == "/robots.txt":
        return "robots"
    if path == "/favicon.ico":
        return "favicon"
    if path == "/metrics":
        return "metrics"
    if path.startswith("/__ui__/assets"):
        return "ui_assets"
    if path == "/__ui__/login":
        return "ui_login_page"
    if path == "/__ui__/api/login":
        return "ui_login_api"
    if path.startswith("/__ui__/api/"):
        return "ui_api"
    if path.startswith("/__ui__"):
        return "ui_page"
    if path.startswith("/__gw__/"):
        action = path.rsplit("/", 1)[-1]
        if action in {"register", "lookup", "unregister", "add", "remove"}:
            return f"gw_{action}"
        return "gw_api"
    if path == "/v1/chat/completions":
        return "v1_chat_completions"
    if path == "/v1/responses":
        return "v1_responses"
    if path == "/v1/messages":
        return "v1_messages"
    if path.startswith("/v1/") or path == "/v1":
        return "v1_passthrough"
    if path == "/v2/proxy":
        return "v2_proxy"
    if path.startswith("/v2/") or path == "/v2":
        return "v2"
    if path == "/relay/generate":
        return "relay_generate"
    if path.startswith("/relay/") or path == "/relay":
        return "relay"
    return "other"


def _record_request_observability(
    *,
    method: str,
    route_label: str,
    started_at: float,
    status_code: int,
    reject_reason: str | None,
    span: object,
) -> None:
    setter = getattr(span, "set_attribute", None)
    if callable(setter):
        setter("http.method", method)
        setter("http.route", route_label)
        setter("http.status_code", status_code)
        if reject_reason:
            setter("aegis.rejected_reason", reject_reason)
    inc_request(route_label, status_code)
    observe_request_duration(route_label, max(time.perf_counter() - started_at, 0.0))


def _observe_response(
    response: Response,
    *,
    method: str,
    route_label: str,
    started_at: float,
    reject_reason: str | None,
    span: object,
) -> Response:
    _record_request_observability(
        method=method,
        route_label=route_label,
        started_at=started_at,
        status_code=response.status_code,
        reject_reason=reject_reason,
        span=span,
    )
    # BaseHTTPMiddleware returns at response.start. Streaming handlers write the
    # real disposition only when the body generator finishes, so closed stats
    # must wait until the body iterator is exhausted.
    return _defer_closed_stats(
        response,
        route_label=route_label,
        started_at=started_at,
        reject_reason=reject_reason,
    )


def _defer_closed_stats(
    response: Response,
    *,
    route_label: str,
    started_at: float,
    reject_reason: str | None,
) -> Response:
    iterator = getattr(response, "body_iterator", None)
    if iterator is None:
        _observe_closed_stats(
            route_label=route_label,
            started_at=started_at,
            status_code=response.status_code,
            reject_reason=reject_reason,
        )
        return response

    observed = False

    async def _complete_after_body():
        nonlocal observed
        try:
            async for chunk in iterator:
                yield chunk
        finally:
            if not observed:
                observed = True
                _observe_closed_stats(
                    route_label=route_label,
                    started_at=started_at,
                    status_code=response.status_code,
                    reject_reason=reject_reason,
                )

    response.body_iterator = _complete_after_body()
    return response


def _observe_closed_stats(
    *,
    route_label: str,
    started_at: float,
    status_code: int,
    reject_reason: str | None,
) -> None:
    try:
        from aegisgate.core.stats import observe_closed, route_group_for_label

        group = route_group_for_label(route_label)
        if group is None:
            return
        error_code = "none"
        if reject_reason in {
            "token_not_found",
            "invalid_filter_mode",
            "ui_auth_required",
            "ui_csrf_invalid",
            "request_too_large",
            "gateway_internal_error",
        }:
            error_code = (
                "internal_error"
                if reject_reason == "gateway_internal_error"
                else reject_reason
            )
        elif status_code >= 500:
            error_code = "upstream_error"
        elif status_code >= 400:
            error_code = "blocked"
        from aegisgate.core.stats import take_closed_disposition

        disposition = take_closed_disposition()
        if disposition not in {"allow", "sanitize", "block", "pass", "review"}:
            disposition = "block" if status_code >= 400 else "allow"
        observe_closed(
            route_group=group,
            status_code=status_code,
            latency_seconds=max(time.perf_counter() - started_at, 0.0),
            disposition=disposition,
            error_code=error_code,
        )
    except Exception:
        logger.debug("closed stats observe failed", exc_info=True)


# ---------------------------------------------------------------------------
# Simple in-memory rate limiter for admin endpoints
# ---------------------------------------------------------------------------
class _AdminRateLimiter:
    _EVICT_INTERVAL = 300.0  # evict expired buckets every 5 minutes
    _MAX_BUCKETS = 50_000  # keeps a flood of unique IPs from growing memory without bound

    def __init__(self, max_per_minute: int = 30) -> None:
        self._max = max(1, max_per_minute)
        self._buckets: dict[str, list[float]] = defaultdict(list)
        self._lock = Lock()
        self._last_evict: float = 0.0

    def is_allowed(self, client_ip: str) -> bool:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            # Periodically evict stale buckets to prevent unbounded memory growth
            if now - self._last_evict > self._EVICT_INTERVAL:
                self._buckets = defaultdict(
                    list,
                    {k: v for k, v in self._buckets.items() if v and v[-1] > cutoff},
                )
                self._last_evict = now
            # Hard cap: reject if too many distinct IPs tracked (DoS mitigation)
            if (
                client_ip not in self._buckets
                and len(self._buckets) >= self._MAX_BUCKETS
            ):
                return False
            bucket = self._buckets[client_ip]
            self._buckets[client_ip] = [t for t in bucket if t > cutoff]
            if len(self._buckets[client_ip]) >= self._max:
                return False
            self._buckets[client_ip].append(now)
            return True


# ---------------------------------------------------------------------------
# Lifespan
# ---------------------------------------------------------------------------
@asynccontextmanager
async def lifespan(app: FastAPI):  # noqa: ARG001
    # --- startup ---
    app.state.ready = False
    try:
        ensure_config_dir()
        assert_security_bootstrap_ready()
        logger.info("security policy bootstrap ready")
    except Exception as exc:  # pragma: no cover
        logger.error("init_config on startup failed: %s", exc)
        raise

    # The files exist; do they parse? Reported, not fatal — bypass traffic never
    # reads these rules, and /ready carries the answer either way.
    from aegisgate.config.security_rules import prime_security_rules_cache

    prime_security_rules_cache()

    _initialize_observability()
    _ensure_gateway_key()
    _ensure_proxy_token()
    _ensure_fernet_key()
    # Rebuild runtime dependencies at startup so test lifespans and hot-reload
    # shutdowns never reuse a store backend that has already been closed.
    reload_runtime_dependencies()

    # Before the config line: if this boot is one of several workers, everything
    # logged after it is per-worker and needs that context to read correctly.
    log_process_identity()

    upstream = (settings.upstream_base_url or "").strip()
    logger.info(
        "gateway config: upstream=%s security_level=%s enforce_loopback=%s v2_proxy=%s",
        safe_url_for_log(upstream) if upstream else "(none — token path required)",
        settings.security_level,
        settings.enforce_loopback_only,
        settings.enable_v2_proxy,
    )
    _log_stream_scan_config()

    # H-04: Warn loudly when HMAC auth is disabled in production.
    if not settings.enable_request_hmac_auth and settings.env.lower() in ("prod", "production"):
        logger.warning(
            "SECURITY WARNING: AEGIS_ENABLE_REQUEST_HMAC_AUTH=false in production env. "
            "Token authentication is the only access credential. "
            "Enable HMAC (AEGIS_ENABLE_REQUEST_HMAC_AUTH=true + AEGIS_REQUEST_HMAC_SECRET=<secret>) "
            "for an additional layer of request integrity protection."
        )
    elif settings.enable_request_hmac_auth and not (settings.request_hmac_secret or "").strip():
        logger.warning(
            "SECURITY WARNING: AEGIS_ENABLE_REQUEST_HMAC_AUTH=true but AEGIS_REQUEST_HMAC_SECRET is empty. "
            "Set a strong secret in config/.env or AEGIS_REQUEST_HMAC_SECRET env var."
        )

    whitelist = (settings.upstream_whitelist_url_list or "").strip()
    if whitelist:
        whitelist_count = sum(1 for entry in whitelist.split(",") if entry.strip())
        logger.warning(
            "SECURITY WARNING: AEGIS_UPSTREAM_WHITELIST_URL_LIST is set "
            "(entries=%d). Matching upstreams receive the unredacted original request body "
            "and skip both request and response filter pipelines, "
            "including PII redaction. Use only for fully trusted upstreams. "
            "Public clients are denied this bypass unless "
            "AEGIS_ALLOW_PUBLIC_UPSTREAM_WHITELIST=true.",
            whitelist_count,
        )

    if (settings.upstream_base_url or "").strip() and not (
        settings.trusted_proxy_ips or ""
    ).strip():
        logger.warning(
            "SECURITY WARNING: AEGIS_UPSTREAM_BASE_URL is set but "
            "AEGIS_TRUSTED_PROXY_IPS is empty. If clients reach the gateway "
            "through a reverse proxy, set AEGIS_TRUSTED_PROXY_IPS (e.g. 127.0.0.1); "
            "otherwise admin endpoints and the default upstream are treated as public."
        )

    try:
        gw_tokens_load()
    except Exception as exc:  # pragma: no cover
        logger.warning("gw_tokens load on startup failed: %s", exc)
    try:
        gw_forwards_load()
    except Exception as exc:  # pragma: no cover
        logger.warning("gw_forwards load on startup failed: %s", exc)
    if settings.enable_gateway_forward:
        # The import-time filter report could not count per-rule overrides yet.
        try:
            recheck_disabled_filters()
        except Exception as exc:  # pragma: no cover
            logger.warning("disabled-filter recheck after gw_forwards load failed: %s", exc)
    try:
        gw_tokens_inject_builtin_compat()
    except Exception as exc:  # pragma: no cover
        logger.warning("builtin compat tokens inject failed: %s", exc)
    try:
        gw_tokens_inject_docker_upstreams()
    except Exception as exc:  # pragma: no cover
        logger.warning("docker_upstreams inject failed: %s", exc)
    try:
        from aegisgate.adapters.openai_compat.mapper import load_global_model_map

        load_global_model_map()
    except Exception as exc:  # pragma: no cover
        logger.warning("global model_map load on startup failed: %s", exc)
    global _mapping_prune_task, _hot_reloader
    if settings.enable_mapping_prune_task and _mapping_prune_task is None:
        _mapping_prune_task = MappingPruneTask(
            mapping_prune_func=prune_expired_mappings,
        )
        await _mapping_prune_task.start()

    if _hot_reloader is None:
        _hot_reloader = build_watcher()
        await _hot_reloader.start()

    app.state.ready = True
    yield

    # --- shutdown ---
    app.state.ready = False
    if _hot_reloader is not None:
        await _hot_reloader.stop()
        _hot_reloader = None
    if _mapping_prune_task is not None:
        await _mapping_prune_task.stop()
        _mapping_prune_task = None
    close_runtime_dependencies()
    shutdown_store_io_executor()
    shutdown_filter_pipeline_executor()
    await close_upstream_async_client()
    await close_v2_async_client()
    await close_semantic_async_client()
    shutdown_audit_worker()
    shutdown_dangerous_response_log_worker()
    from aegisgate.core.stats import flush as flush_stats

    flush_stats()


app = FastAPI(title=settings.app_name, lifespan=lifespan)
app.state.ready = False
_mount_metrics_endpoint(app)
app.include_router(openai_router, prefix="/v1")
if settings.enable_v2_proxy:
    app.include_router(v2_proxy_router)
if settings.enable_relay_endpoint:
    app.include_router(relay_router, prefix="/relay")
# The passthrough face of host forwarding. Registered unconditionally so a
# request that never matches a rule gets the same 404 an unknown path gets today.
register_forward_routes(app)
_WWW_DIR = (Path(__file__).resolve().parents[2] / "www").resolve()
_UI_ASSETS_DIR = (_WWW_DIR / "assets").resolve()
_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_UI_LOGIN_RATE_LIMITER = _AdminRateLimiter(
    max_per_minute=settings.local_ui_login_rate_limit_per_minute
)
if _UI_ASSETS_DIR.is_dir():
    app.mount(
        "/__ui__/assets", StaticFiles(directory=str(_UI_ASSETS_DIR)), name="ui-assets"
    )
_nonce_cache = build_nonce_cache()
_admin_rate_limiter = _AdminRateLimiter(
    max_per_minute=settings.admin_rate_limit_per_minute
)
_ADMIN_ENDPOINTS = frozenset(
    {
        "/__gw__/register",
        "/__gw__/lookup",
        "/__gw__/unregister",
        "/__gw__/add",
        "/__gw__/remove",
    }
)
_PASSTHROUGH_PATHS = frozenset(
    {"/", "/health", "/ready", "/robots.txt", "/favicon.ico"}
)


# ---------------------------------------------------------------------------
# GWTokenRewriteMiddleware
# ---------------------------------------------------------------------------
class GWTokenRewriteMiddleware:
    """Rewrite the token path before route matching."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path") or "/")
        matched = _GW_TOKEN_PATH_RE.match(path)
        if not matched:
            await self.app(scope, receive, send)
            return

        route_label = _observability_route_label(path)
        started_at = time.perf_counter()
        method = str(scope.get("method") or "GET").upper()

        version, token, filter_mode, rest = (
            matched.group(1),
            matched.group(2),
            matched.group(3),
            matched.group(4),
        )
        # validate filter_mode
        if filter_mode and filter_mode not in _VALID_FILTER_MODES:
            with trace_span(
                "gateway.request",
                http_method=method,
                http_route=route_label,
            ) as span:
                response = JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_filter_mode",
                        "detail": f"unknown mode '{filter_mode}', valid: {sorted(_VALID_FILTER_MODES)}",
                    },
                )
                _record_request_observability(
                    method=method,
                    route_label=route_label,
                    started_at=started_at,
                    status_code=response.status_code,
                    reject_reason="invalid_filter_mode",
                    span=span,
                )
                _observe_closed_stats(
                    route_label=route_label,
                    started_at=started_at,
                    status_code=response.status_code,
                    reject_reason="invalid_filter_mode",
                )
                await response(scope, receive, send)
                return

        provider_route = None
        provider_reject: ProviderRouteError | None = None
        if settings.enable_provider_registry:
            try:
                provider_route = get_provider_resolver().resolve_token(token)
            except ProviderRouteError as exc:
                provider_reject = exc

        mapping = gw_tokens_get(token)
        if provider_reject is not None:
            disabled = provider_reject.code in {"provider_disabled", "route_disabled"}
            if disabled and mapping:
                logger.warning(
                    "provider route disabled; falling back to legacy token=%s reason=%s",
                    mask_for_log(token),
                    provider_reject.code,
                )
                provider_route = None
            else:
                logger.warning(
                    "provider route rejected token=%s reason=%s",
                    mask_for_log(token),
                    provider_reject.code,
                )
                status_code = 503 if disabled else 403
                with trace_span(
                    "gateway.request",
                    http_method=method,
                    http_route=route_label,
                ) as span:
                    response = JSONResponse(
                        status_code=status_code,
                        content={
                            "error": "provider_route_unavailable",
                            "code": provider_reject.code,
                        },
                    )
                    _record_request_observability(
                        method=method,
                        route_label=route_label,
                        started_at=started_at,
                        status_code=response.status_code,
                        reject_reason="provider_route_unavailable",
                        span=span,
                    )
                    _observe_closed_stats(
                        route_label=route_label,
                        started_at=started_at,
                        status_code=response.status_code,
                        reject_reason="provider_route_unavailable",
                    )
                    await response(scope, receive, send)
                    return
        if provider_route is not None:
            mapping = {
                "upstream_base": provider_route.upstream_base,
                "whitelist_key": [],
                "provider_route_id": provider_route.route.id,
                "model_map": provider_route.model_map,
            }
        if not mapping:
            logger.warning(
                "gw_token not found token=%s path=%s", mask_for_log(token), safe_path_for_log(path)
            )
            with trace_span(
                "gateway.request",
                http_method=method,
                http_route=route_label,
            ) as span:
                response = JSONResponse(
                    status_code=404,
                    content={
                        "error": "token_not_found",
                        "detail": "token invalid or expired",
                    },
                )
                _record_request_observability(
                    method=method,
                    route_label=route_label,
                    started_at=started_at,
                    status_code=response.status_code,
                    reject_reason="token_not_found",
                    span=span,
                )
                _observe_closed_stats(
                    route_label=route_label,
                    started_at=started_at,
                    status_code=response.status_code,
                    reject_reason="token_not_found",
                )
                await response(scope, receive, send)
                return

        # --- compat + local port: /v1/__gw__/t/claude-to-gpt/8317__redact/messages
        # When the token carries a compat config and the first segment of rest is {port} or
        # {port}__{mode}, the port overrides upstream_base and the mode overrides filter_mode.
        _COMPAT_PORT_RE = re.compile(r"^(\d+)(?:__([a-z]+))?(?:/(.*))?$")
        if mapping.get("compat") and rest:
            port_match = _COMPAT_PORT_RE.match(rest)
            if port_match:
                port_str, port_mode, port_rest = (
                    port_match.group(1),
                    port_match.group(2),
                    port_match.group(3),
                )
                port = int(port_str)
                if 1024 <= port <= 65535:
                    # H-08: Compat port routing is fail-closed: require an explicit allowlist.
                    _allowed_ports_raw = (settings.compat_allowed_ports or "").strip()
                    _allowed_ports = {
                        int(p.strip())
                        for p in _allowed_ports_raw.split(",")
                        if p.strip().isdigit()
                    }
                    if not _allowed_ports:
                        with trace_span(
                            "gateway.request",
                            http_method=method,
                            http_route=route_label,
                        ) as span:
                            response = JSONResponse(
                                status_code=403,
                                content={
                                    "error": "port_not_allowed",
                                    "detail": "compat port routing disabled; set AEGIS_COMPAT_ALLOWED_PORTS to an explicit allowlist",
                                },
                            )
                            _record_request_observability(
                                method=method,
                                route_label=route_label,
                                started_at=started_at,
                                status_code=response.status_code,
                                reject_reason="port_not_allowed",
                                span=span,
                            )
                            _observe_closed_stats(
                                route_label=route_label,
                                started_at=started_at,
                                status_code=response.status_code,
                                reject_reason="port_not_allowed",
                            )
                            await response(scope, receive, send)
                            return
                    if port not in _allowed_ports:
                        with trace_span(
                            "gateway.request",
                            http_method=method,
                            http_route=route_label,
                        ) as span:
                            response = JSONResponse(
                                status_code=403,
                                content={
                                    "error": "port_not_allowed",
                                    "detail": f"port {port} is not in compat_allowed_ports",
                                },
                            )
                            _record_request_observability(
                                method=method,
                                route_label=route_label,
                                started_at=started_at,
                                status_code=response.status_code,
                                reject_reason="port_not_allowed",
                                span=span,
                            )
                            _observe_closed_stats(
                                route_label=route_label,
                                started_at=started_at,
                                status_code=response.status_code,
                                reject_reason="port_not_allowed",
                            )
                            await response(scope, receive, send)
                            return
                    # Prefer an already registered port token (e.g. injected by docker_upstreams),
                    # otherwise build one from local_port_routing_host
                    port_mapping = gw_tokens_get(port_str)
                    if port_mapping and port_mapping.get("upstream_base"):
                        resolved_ub = port_mapping["upstream_base"]
                    else:
                        host = (
                            settings.local_port_routing_host or "host.docker.internal"
                        ).strip()
                        resolved_ub = f"http://{host}:{port}/v1"
                    mapping = dict(mapping)
                    mapping["upstream_base"] = resolved_ub
                    # a port-level filter_mode overrides the token-level one
                    if port_mode:
                        if port_mode not in _VALID_FILTER_MODES:
                            with trace_span(
                                "gateway.request",
                                http_method=method,
                                http_route=route_label,
                            ) as span:
                                response = JSONResponse(
                                    status_code=400,
                                    content={
                                        "error": "invalid_filter_mode",
                                        "detail": f"unknown mode '{port_mode}', valid: {sorted(_VALID_FILTER_MODES)}",
                                    },
                                )
                                _record_request_observability(
                                    method=method,
                                    route_label=route_label,
                                    started_at=started_at,
                                    status_code=response.status_code,
                                    reject_reason="invalid_filter_mode",
                                    span=span,
                                )
                                _observe_closed_stats(
                                    route_label=route_label,
                                    started_at=started_at,
                                    status_code=response.status_code,
                                    reject_reason="invalid_filter_mode",
                                )
                                await response(scope, receive, send)
                                return
                        filter_mode = port_mode
                    rest = port_rest  # remaining path, e.g. "messages"
                    logger.debug(
                        "compat_port_rewrite token=%s… port=%d mode=%s rest=%s",
                        token[:6],
                        port,
                        filter_mode or "default",
                        rest,
                    )

        if provider_route is not None and filter_mode == "passthrough":
            # Provider routes never inherit the legacy filter bypass. A
            # SecurityProfile may tighten the baseline but cannot disable it.
            filter_mode = "redact"

        # Reject before concatenation. A rest of ``..`` or ``%2e%2e`` rewrites
        # to a path httpx then normalizes out of the upstream base.
        if rest and _token_rest_has_dot_segment(rest):
            logger.warning(
                "gw_token rejected dot segment token=%s… rest=%s",
                token[:6],
                rest,
            )
            with trace_span(
                "gateway.request",
                http_method=method,
                http_route=route_label,
            ) as span:
                response = JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_path",
                        "detail": "path segments '.' and '..' are not allowed",
                    },
                )
                _record_request_observability(
                    method=method,
                    route_label=route_label,
                    started_at=started_at,
                    status_code=response.status_code,
                    reject_reason="invalid_path",
                    span=span,
                )
                _observe_closed_stats(
                    route_label=route_label,
                    started_at=started_at,
                    status_code=response.status_code,
                    reject_reason="invalid_path",
                )
                await response(scope, receive, send)
                return

        # When rest carries its own version prefix, use it and drop the gateway version
        # e.g. /v1/__gw__/t/tok/v2/messages -> /v2/messages (not /v1/v2/messages)
        _API_VERSIONS = ("v1", "v2")
        if rest:
            head = rest.split("/", 1)[0]
            if head in _API_VERSIONS:
                new_path = f"/{rest}"
            else:
                new_path = f"/{version}/{rest}"
        else:
            new_path = f"/{version}"
        logger.debug(
            "gw_token_rewrite path=%s -> %s token=%s… mode=%s",
            safe_path_for_log(path),
            new_path,
            token[:6],
            filter_mode or "default",
        )

        ub = mapping.get("upstream_base") or ""
        # Reject the request when a compat token omits upstream_base and no port path was used
        if not ub and mapping.get("compat"):
            with trace_span(
                "gateway.request", http_method=method, http_route=route_label
            ) as span:
                response = JSONResponse(
                    status_code=400,
                    content={
                        "error": "missing_upstream",
                        "detail": "compat token requires a port path (e.g. /claude-to-gpt/8317/messages) or upstream_base config",
                    },
                )
                _record_request_observability(
                    method=method,
                    route_label=route_label,
                    started_at=started_at,
                    status_code=response.status_code,
                    reject_reason="missing_upstream",
                    span=span,
                )
                _observe_closed_stats(
                    route_label=route_label,
                    started_at=started_at,
                    status_code=response.status_code,
                    reject_reason="missing_upstream",
                )
                await response(scope, receive, send)
                return
        wk = normalize_whitelist_keys(mapping.get("whitelist_key"))
        new_scope = dict(scope)
        new_scope["path"] = new_path
        new_scope["root_path"] = ""
        new_scope["raw_path"] = new_path.encode("utf-8")
        new_scope["aegis_token_authenticated"] = True
        new_scope["aegis_gateway_token"] = token
        new_scope["aegis_tenant_id"] = _trusted_scope_id("token", token)
        new_scope["aegis_upstream_base"] = ub
        new_scope["aegis_redaction_whitelist_keys"] = wk
        new_scope["aegis_filter_mode"] = filter_mode  # None | "redact" | "passthrough"
        if provider_route is not None:
            new_scope["aegis_provider_route_id"] = provider_route.route.id
            new_scope["aegis_provider_route"] = provider_route
            new_scope["aegis_provider_model_map"] = provider_route.model_map
            new_scope["aegis_provider_security_profile"] = provider_route.security_profile
        # Protocol compatibility layer
        compat = mapping.get("compat")
        if compat:
            new_scope["aegis_compat"] = str(compat)
        default_model = mapping.get("default_model")
        if default_model:
            new_scope["aegis_default_model"] = str(default_model)
        model_map = mapping.get("model_map")
        if isinstance(model_map, dict):
            new_scope["aegis_model_map"] = dict(model_map)

        headers = list(new_scope.get("headers") or [])
        ub_name = settings.upstream_base_header.encode("latin-1")
        gk_name = settings.gateway_key_header.encode("latin-1")
        rk_name = b"x-aegis-redaction-whitelist"
        ub_alt = settings.upstream_base_header.replace("-", "_").encode("latin-1")
        gk_alt = settings.gateway_key_header.replace("-", "_").encode("latin-1")
        skip = (
            ub_name.lower(),
            gk_name.lower(),
            rk_name.lower(),
            ub_alt.lower(),
            gk_alt.lower(),
        )
        headers = [(k, v) for k, v in headers if k.lower() not in skip]
        new_scope["headers"] = headers

        await self.app(new_scope, receive, send)


# ---------------------------------------------------------------------------
# Security boundary middleware
# ---------------------------------------------------------------------------


async def _drain_and_reject(
    request: Request,
    boundary: dict[str, object],
    reason: str,
    status_code: int,
    detail: str | None = None,
) -> JSONResponse:
    """Drain request stream and return a blocked response."""
    try:
        async for _ in request.stream():
            pass
    except RuntimeError:
        # Stream may have already been consumed by earlier boundary checks.
        pass
    except Exception:
        logger.debug("failed to drain request stream before reject", exc_info=True)
    boundary["rejected_reason"] = reason
    return _blocked_response(status_code=status_code, reason=reason, detail=detail)


def _raw_header_values(request: Request, header_name: str) -> list[str]:
    target = header_name.lower().encode("latin-1")
    values: list[str] = []
    for raw_name, raw_value in request.scope.get("headers", []):
        if raw_name.lower() != target:
            continue
        values.append(raw_value.decode("latin-1", errors="ignore").strip())
    return values


def _header_smuggling_conflict(request: Request) -> tuple[str | None, str | None]:
    content_length_values = [
        value for value in _raw_header_values(request, "content-length") if value
    ]
    transfer_encoding_values = [
        value for value in _raw_header_values(request, "transfer-encoding") if value
    ]

    if len(content_length_values) > 1:
        if len(set(content_length_values)) > 1:
            return (
                "conflicting_content_length",
                "conflicting content-length headers are not allowed",
            )
        return (
            "duplicate_content_length",
            "multiple content-length headers are not allowed",
        )

    if content_length_values and transfer_encoding_values:
        return (
            "content_length_transfer_encoding_conflict",
            "content-length with transfer-encoding is not allowed",
        )

    normalized_transfer_encodings = [
        item.strip().lower()
        for value in transfer_encoding_values
        for item in value.split(",")
        if item.strip()
    ]
    if len(transfer_encoding_values) > 1 or len(normalized_transfer_encodings) > 1:
        return (
            "duplicate_transfer_encoding",
            "multiple transfer-encoding values are not allowed",
        )

    return None, None


async def _read_request_body_limited(
    request: Request,
    *,
    max_bytes: int,
) -> tuple[bytes, int, bool]:
    """Backward-compatible wrapper around the shared bounded body reader."""
    return await read_request_body_limited(request, max_bytes=max_bytes)


def _xff_from_untrusted_direct_peer(request: Request) -> bool:
    forwarded_for = (request.headers.get("x-forwarded-for") or "").strip()
    direct_ip = (request.client.host if request.client else "").strip()
    return bool(forwarded_for) and not _is_trusted_proxy(direct_ip)


def _internal_after_xff_downgrade(request: Request) -> tuple[str, bool]:
    """Return (client_ip, is_internal) with reverse-proxy misconfig downgrade.

    ``_real_client_ip`` already ignores XFF from untrusted peers. This helper
    answers a different question: *carrying* XFF from an untrusted direct peer
    is itself a signal that the reverse proxy is not in
    ``AEGIS_TRUSTED_PROXY_IPS``, so treat the client as public.
    """
    client_ip = _real_client_ip(request)
    if not settings.xff_strict_internal:
        return client_ip, _is_internal_ip(client_ip)
    if not _is_internal_ip(client_ip):
        return client_ip, False
    if _xff_from_untrusted_direct_peer(request):
        return client_ip, False
    return client_ip, True


def _ui_network_allowed_after_xff_downgrade(request: Request) -> tuple[str, bool]:
    """UI gate keeps loopback-vs-internal, then layers the XFF downgrade."""
    client_ip = _real_client_ip(request)
    if settings.xff_strict_internal and _xff_from_untrusted_direct_peer(request):
        return client_ip, False
    allowed = (
        _is_internal_ip(client_ip)
        if settings.local_ui_allow_internal_network
        else _is_loopback_ip(client_ip)
    )
    return client_ip, allowed


def _apply_provider_response_limit(
    response: Response,
    *,
    provider_security_profile: object | None,
    boundary: dict[str, object],
) -> Response:
    """Apply a Provider response cap without changing legacy routes."""
    max_bytes = int(getattr(provider_security_profile, "max_response_bytes", 0) or 0)
    if max_bytes <= 0:
        return response

    body = getattr(response, "body", None)
    if isinstance(body, (bytes, bytearray, memoryview)) and len(body) > max_bytes:
        boundary["rejected_reason"] = "provider_response_too_large"
        return _blocked_response(
            status_code=502,
            reason="provider_response_too_large",
            detail="Provider response exceeded the configured size limit",
        )

    declared_length = str(response.headers.get("content-length") or "").strip()
    if declared_length:
        try:
            if int(declared_length) > max_bytes:
                boundary["rejected_reason"] = "provider_response_too_large"
                return _blocked_response(
                    status_code=502,
                    reason="provider_response_too_large",
                    detail="Provider response exceeded the configured size limit",
                )
        except ValueError:
            pass

    iterator = getattr(response, "body_iterator", None)
    if iterator is None:
        return response

    async def _limited_body():
        total = 0
        async for chunk in iterator:
            if isinstance(chunk, memoryview):
                chunk_size = len(chunk)
            elif isinstance(chunk, (bytes, bytearray)):
                chunk_size = len(chunk)
            else:
                chunk_size = len(str(chunk).encode("utf-8"))
            if total + chunk_size > max_bytes:
                boundary["rejected_reason"] = "provider_response_too_large"
                # Abort the stream instead of ending a 200 response early.
                raise RuntimeError("provider_response_too_large")
            total += chunk_size
            yield chunk

    if "content-length" in response.headers:
        del response.headers["content-length"]
    response.body_iterator = _limited_body()
    return response


@app.middleware("http")
async def security_boundary_middleware(request: Request, call_next):
    provider_security_profile = request.scope.get("aegis_provider_security_profile")
    boundary: dict[str, object] = {
        "loopback_only": settings.enforce_loopback_only,
        "auth_required": settings.enable_request_hmac_auth,
        "auth_verified": False,
        "replay_checked": False,
        "max_request_body_bytes": settings.max_request_body_bytes,
        # Gates the upstream-whitelist bypass (every filter, PII redaction included),
        # so it takes the same XFF downgrade as the admin / default-/v1 / UI gates:
        # XFF from a peer outside AEGIS_TRUSTED_PROXY_IPS means a proxy is relaying
        # someone else, and that peer's own address says nothing about them.
        "client_is_internal": _internal_after_xff_downgrade(request)[1],
    }
    injected_tenant_id = str(request.scope.get("aegis_tenant_id") or "").strip()
    if injected_tenant_id:
        boundary["tenant_id"] = injected_tenant_id
    request.state.security_boundary = boundary
    from aegisgate.core.stats import bind_closed_disposition_scope

    bind_closed_disposition_scope(request.scope)
    route_label = _observability_route_label(request.url.path)
    started_at = time.perf_counter()
    method = request.method.upper()

    with trace_span(
        "gateway.request",
        http_method=method,
        http_route=route_label,
    ) as span:
        effective_max_body_bytes = int(settings.max_request_body_bytes)
        multipart_max = int(settings.max_multipart_body_bytes)
        normalized_path = (request.url.path or "/").rstrip("/") or "/"
        if (
            multipart_max > 0
            and normalized_path
            in {
                "/v1/files",
                "/v1/images/edits",
                "/v1/images/variations",
            }
        ):
            content_type = request.headers.get("content-type", "").strip().lower()
            if content_type.startswith("multipart/form-data"):
                effective_max_body_bytes = max(effective_max_body_bytes, multipart_max)
        # Token-routed generic-proxy traffic (CLIProxyAPI etc.) may carry large
        # multimodal payloads; raise the limit for it without loosening direct
        # openai-compatible JSON routes. aegis_gateway_token is set only by the
        # gw-token rewrite; /v2 is the direct generic-proxy path.
        v2_max_body_bytes = int(settings.v2_max_request_body_bytes)
        forward_rule = request.scope.get("aegis_forward_rule")
        is_forward_request = forward_rule is not None
        if is_forward_request:
            # Rides into the audit record (security_boundary) so a forwarded
            # request says which rule and filter mode it went through.
            boundary["forward_host"] = str(getattr(forward_rule, "host", "") or "")
            boundary["forward_mode"] = str(getattr(forward_rule, "filters_mode", "") or "")
            boundary["forward_branch"] = (
                "passthrough"
                if request.scope.get("aegis_forward_path") is not None
                else "llm"
            )
        is_generic_proxy = (
            bool(request.scope.get("aegis_gateway_token"))
            or normalized_path.startswith("/v2")
            or is_forward_request
        )
        if v2_max_body_bytes > 0 and is_generic_proxy:
            effective_max_body_bytes = max(effective_max_body_bytes, v2_max_body_bytes)
        if is_forward_request:
            forward_max_body_bytes = int(settings.forward_max_request_body_bytes)
            if forward_max_body_bytes > 0:
                effective_max_body_bytes = max(
                    effective_max_body_bytes, forward_max_body_bytes
                )
        provider_max_body_bytes = int(
            getattr(provider_security_profile, "max_request_bytes", 0) or 0
        )
        if provider_max_body_bytes > 0:
            effective_max_body_bytes = min(
                effective_max_body_bytes, provider_max_body_bytes
            )
        boundary["max_request_body_bytes"] = effective_max_body_bytes

        def finish(response: Response) -> Response:
            if provider_security_profile is not None:
                response = _apply_provider_response_limit(
                    response,
                    provider_security_profile=provider_security_profile,
                    boundary=boundary,
                )
            reject_reason = boundary.get("rejected_reason")
            if isinstance(reject_reason, str) and is_forward_request:
                # A passthrough request refused here never reaches the route that
                # writes its audit record; no-op for the LLM branch (V1 audits it).
                audit_forward_boundary_rejection(request, response.status_code)
            return _observe_response(
                response,
                method=method,
                route_label=route_label,
                started_at=started_at,
                reject_reason=reject_reason if isinstance(reject_reason, str) else None,
                span=span,
            )

        async def finish_drain(
            reason: str,
            status_code: int,
            detail: str | None = None,
        ) -> Response:
            response = await _drain_and_reject(
                request,
                boundary,
                reason,
                status_code,
                detail,
            )
            return finish(response)

        # Boundary decisions use the path string the router matches. Dot
        # segments are rejected first so collapsing them cannot select a
        # different route from the one auth just allowed.
        request_path = str(request.scope.get("path") or "/")
        if _path_has_dot_segment(request_path):
            boundary["rejected_reason"] = "invalid_path"
            blocked = _blocked_response(
                status_code=400,
                reason="invalid_path",
                detail="path segments '.' and '..' are not allowed",
            )
            if request_path.startswith("/__ui__"):
                return finish(_apply_ui_security_headers(blocked))
            return finish(blocked)

        if request_path.startswith("/__ui__"):
            client_ip, ui_allowed = _ui_network_allowed_after_xff_downgrade(request)
            if not ui_allowed:
                boundary["rejected_reason"] = "local_ui_network_restricted"
                logger.warning(
                    "boundary reject local ui host=%s path=%s",
                    client_ip,
                    safe_path_for_log(request_path),
                )
                detail = (
                    "local ui only allowed from internal network"
                    if settings.local_ui_allow_internal_network
                    else "local ui only allowed from loopback"
                )
                return finish(
                    _apply_ui_security_headers(
                        _blocked_response(
                            status_code=403,
                            reason="local_ui_network_restricted",
                            detail=detail,
                        )
                    )
                )
            if request_path == "/__ui__/api/login" and method == "POST":
                if not _UI_LOGIN_RATE_LIMITER.is_allowed(client_ip):
                    boundary["rejected_reason"] = "ui_login_rate_limited"
                    return finish(
                        _apply_ui_security_headers(
                            JSONResponse(
                                status_code=429,
                                content={
                                    "error": "ui_login_rate_limited",
                                    "detail": "too many login attempts",
                                },
                            )
                        )
                    )
            if _is_public_ui_path(request_path):
                response = await call_next(request)
                return finish(_apply_ui_security_headers(response))
            if not _is_ui_authenticated(request):
                boundary["rejected_reason"] = "ui_auth_required"
                if request_path.startswith("/__ui__/api/"):
                    return finish(
                        _apply_ui_security_headers(
                            JSONResponse(
                                status_code=401,
                                content={"error": "ui_auth_required"},
                            )
                        )
                    )
                from fastapi.responses import RedirectResponse

                return finish(
                    _apply_ui_security_headers(
                        RedirectResponse(url="/__ui__/login", status_code=303)
                    )
                )
            if method not in {"GET", "HEAD", "OPTIONS"} and request_path.startswith(
                "/__ui__/api/"
            ):
                if request_path != "/__ui__/api/login" and not _verify_ui_csrf(
                    request
                ):
                    boundary["rejected_reason"] = "ui_csrf_invalid"
                    return finish(
                        _apply_ui_security_headers(
                            JSONResponse(
                                status_code=403,
                                content={
                                    "error": "ui_csrf_invalid",
                                    "detail": "missing or invalid csrf token",
                                },
                            )
                        )
                    )
            response = await call_next(request)
            return finish(_apply_ui_security_headers(response))

        if request_path in _PASSTHROUGH_PATHS and method in {"GET", "HEAD"}:
            return finish(await call_next(request))

        logger.debug(
            "boundary enter method=%s path=%s", request.method, safe_path_for_log(request.url.path)
        )

        if settings.enforce_loopback_only:
            client_host = request.client.host if request.client else ""
            if client_host not in _LOOPBACK_HOSTS:
                logger.warning(
                    "boundary reject non-loopback host=%s path=%s",
                    client_host,
                    safe_path_for_log(request.url.path),
                )
                return await finish_drain("loopback_only_reject", 403)

        if request_path in _ADMIN_ENDPOINTS and method == "POST":
            client_ip, admin_internal = _internal_after_xff_downgrade(request)
            if not _admin_rate_limiter.is_allowed(client_ip):
                logger.warning(
                    "boundary reject admin rate limit host=%s path=%s",
                    client_ip,
                    safe_path_for_log(request.url.path),
                )
                return await finish_drain(
                    "admin_rate_limited",
                    429,
                    "too many requests",
                )
            if not admin_internal:
                logger.warning(
                    "boundary reject admin endpoint from non-internal host=%s path=%s",
                    client_ip,
                    safe_path_for_log(request.url.path),
                )
                return await finish_drain(
                    "admin_endpoint_network_restricted",
                    403,
                    "admin endpoint only allowed from internal network",
                )

        protected_v1 = request_path == "/v1" or request_path.startswith("/v1/")
        protected_v2 = request_path == "/v2" or request_path.startswith("/v2/")

        if not bool(request.scope.get("aegis_token_authenticated")) and (
            protected_v1 or protected_v2
        ):
            proxy_token = (request.headers.get(_PROXY_TOKEN_HEADER) or "").strip()
            proxy_token_value = get_proxy_token_value()
            if (
                proxy_token
                and proxy_token_value
                and hmac.compare_digest(proxy_token, proxy_token_value)
            ):
                default_base = (settings.upstream_base_url or "").strip()
                if default_base:
                    request.scope["aegis_upstream_base"] = default_base
                    request.scope["aegis_token_authenticated"] = True
                    boundary["auth_verified"] = True
                    _assign_boundary_tenant_scope(
                        request,
                        boundary,
                        source="proxy",
                    )

        if protected_v1 and not bool(request.scope.get("aegis_token_authenticated")):
            default_base = (settings.upstream_base_url or "").strip()
            if default_base:
                client_ip, default_internal = _internal_after_xff_downgrade(request)
                if default_internal:
                    request.scope["aegis_upstream_base"] = default_base
                    request.scope["aegis_token_authenticated"] = True
                    _assign_boundary_tenant_scope(
                        request,
                        boundary,
                        source="internal",
                    )
                    logger.debug(
                        "using default upstream for internal v1 path=%s client=%s",
                        safe_path_for_log(request.url.path),
                        client_ip,
                    )
                else:
                    logger.warning(
                        "boundary reject non-internal default-upstream request path=%s client=%s",
                        safe_path_for_log(request.url.path),
                        client_ip,
                    )
                    return await finish_drain(
                        "token_route_required",
                        403,
                        "default upstream direct mode is internal-only; use /v1/__gw__/t/<token>/... routes",
                    )
            else:
                client_ip = _real_client_ip(request)
                logger.warning(
                    "boundary reject non-token request path=%s client=%s hint=set AEGIS_UPSTREAM_BASE_URL or use token path",
                    safe_path_for_log(request.url.path),
                    client_ip,
                )
                return await finish_drain(
                    "token_route_required",
                    403,
                    "no default upstream configured; use /v1/__gw__/t/<token>/... or set AEGIS_UPSTREAM_BASE_URL",
                )

        if protected_v2 and not bool(request.scope.get("aegis_token_authenticated")):
            logger.warning(
                "boundary reject non-token v2 request path=%s", safe_path_for_log(request.url.path)
            )
            return await finish_drain(
                "token_route_required",
                403,
                "use /v2/__gw__/t/<token>/... routes for v2 proxy access",
                )

        if bool(request.scope.get("aegis_token_authenticated")) and not boundary.get(
            "tenant_id"
        ):
            token = str(request.scope.get("aegis_gateway_token") or "").strip()
            if token:
                request.scope["aegis_tenant_id"] = _trusted_scope_id("token", token)
                boundary["tenant_id"] = str(request.scope["aegis_tenant_id"])
            elif protected_v1 or protected_v2:
                _assign_boundary_tenant_scope(
                    request,
                    boundary,
                    source="authenticated",
                )

        header_conflict_reason, header_conflict_detail = _header_smuggling_conflict(
            request
        )
        if header_conflict_reason is not None:
            logger.warning(
                "boundary reject raw header conflict path=%s reason=%s",
                safe_path_for_log(request.url.path),
                header_conflict_reason,
            )
            return await finish_drain(
                header_conflict_reason,
                400,
                header_conflict_detail,
            )

        cached_body: bytes | None = None
        content_length_header = request.headers.get("content-length", "").strip()
        if effective_max_body_bytes <= 0:
            # A configured non-positive limit must never turn into an unbounded
            # read. Settings validation rejects this in normal startup; this
            # guard protects tests and hot-reload callers that mutate settings.
            effective_max_body_bytes = 1
            boundary["max_request_body_bytes"] = effective_max_body_bytes
        if content_length_header:
            try:
                content_length = int(content_length_header)
            except ValueError:
                logger.warning(
                    "boundary reject invalid content-length path=%s",
                    safe_path_for_log(request.url.path),
                )
                return await finish_drain("invalid_content_length", 400)
            if content_length < 0:
                logger.warning(
                    "boundary reject negative content-length path=%s",
                    safe_path_for_log(request.url.path),
                )
                return await finish_drain("invalid_content_length", 400)
            if content_length > effective_max_body_bytes:
                logger.warning(
                    "boundary reject oversize request content_length=%s max=%s path=%s",
                    content_length,
                    effective_max_body_bytes,
                    safe_path_for_log(request.url.path),
                )
                boundary["rejected_reason"] = "request_body_too_large"
                return finish(
                    _blocked_response(status_code=413, reason="request_body_too_large")
                )

        # A host-forward passthrough with a valid Content-Length and HMAC
        # disabled can remain a true streaming upload. Reading it here would
        # cache large multipart/download bodies in Starlette before
        # forward_routes can relay them. forward_routes wraps the untouched
        # request stream in the same byte cap and records the actual size.
        stream_forward_body = (
            is_forward_request
            and request.scope.get("aegis_forward_path") is not None
            and not settings.enable_request_hmac_auth
            and bool(content_length_header)
        )
        if stream_forward_body:
            boundary["request_body_size"] = int(content_length_header)
        else:
            # Read every other method through the same bounded path. GET/DELETE
            # and even HEAD/OPTIONS may legally carry a body; leaving them to
            # request.body() would reintroduce an unbounded v2 path.
            cached_body, request_size, exceeded = await _read_request_body_limited(
                request,
                max_bytes=effective_max_body_bytes,
            )
            declared_size = 0
            if content_length_header:
                # The header was parsed and validated above. Retain it for the
                # boundary record when a synthetic/empty ASGI stream supplies no
                # chunks; actual enforcement still comes from the bounded
                # reader.
                declared_size = int(content_length_header)
            boundary["request_body_size"] = max(request_size, declared_size)
            if exceeded:
                boundary["rejected_reason"] = "request_body_too_large"
                logger.warning(
                    "boundary reject oversize request actual_size=%s max=%s method=%s path=%s",
                    request_size,
                    effective_max_body_bytes,
                    method,
                    safe_path_for_log(request.url.path),
                )
                return finish(
                    _blocked_response(status_code=413, reason="request_body_too_large")
                )

        if settings.enable_request_hmac_auth:
            secret = settings.request_hmac_secret
            if not secret or not secret.strip():
                logger.error("request hmac auth enabled but secret is empty")
                boundary["rejected_reason"] = "hmac_misconfigured"
                return finish(
                    _blocked_response(status_code=500, reason="hmac_misconfigured")
                )

            signature = request.headers.get(settings.request_signature_header)
            timestamp = request.headers.get(settings.request_timestamp_header)
            nonce = request.headers.get(settings.request_nonce_header)
            if not signature or not timestamp or not nonce:
                boundary["rejected_reason"] = "hmac_header_missing"
                return finish(
                    _blocked_response(status_code=401, reason="hmac_header_missing")
                )

            try:
                ts_int = int(timestamp)
            except ValueError:
                boundary["rejected_reason"] = "hmac_timestamp_invalid"
                return finish(
                    _blocked_response(status_code=401, reason="hmac_timestamp_invalid")
                )

            current_ts = now_ts()
            if abs(current_ts - ts_int) > settings.request_replay_window_seconds:
                boundary["rejected_reason"] = "hmac_timestamp_out_of_window"
                return finish(
                    _blocked_response(
                        status_code=401,
                        reason="hmac_timestamp_out_of_window",
                    )
                )

            if len(nonce) > _MAX_HMAC_NONCE_CHARS:
                boundary["rejected_reason"] = "hmac_nonce_too_long"
                logger.warning(
                    "boundary reject overlong nonce length=%s max=%s path=%s",
                    len(nonce),
                    _MAX_HMAC_NONCE_CHARS,
                    safe_path_for_log(request.url.path),
                )
                return finish(
                    _blocked_response(status_code=400, reason="hmac_nonce_too_long")
                )

            body = cached_body if cached_body is not None else b""
            boundary["request_body_size"] = len(body)
            payload = build_signature_payload(
                timestamp=timestamp,
                nonce=nonce,
                body=body,
                method=method,
                path=request.url.path,
                query=request.url.query,
                content_type=request.headers.get("content-type", ""),
            )
            if not verify_hmac_signature(
                secret=secret,
                payload=payload,
                presented=signature,
            ):
                boundary["rejected_reason"] = "hmac_signature_invalid"
                return finish(
                    _blocked_response(status_code=401, reason="hmac_signature_invalid")
                )

            # Only a verified signature may occupy a nonce. Recording earlier let an
            # unsigned request reserve a victim's nonce or flush the replay cache.
            replayed = _nonce_cache.check_and_store(
                nonce=nonce,
                now_ts=current_ts,
                window_seconds=settings.request_replay_window_seconds,
            )
            boundary["replay_checked"] = True
            if replayed:
                boundary["rejected_reason"] = "replay_nonce_detected"
                return finish(
                    _blocked_response(status_code=409, reason="replay_nonce_detected")
                )

            boundary["auth_verified"] = True
            if not boundary.get("tenant_id"):
                _assign_boundary_tenant_scope(
                    request,
                    boundary,
                    source="hmac",
                )
            logger.info("boundary hmac verified path=%s", safe_path_for_log(request.url.path))

        # ------------------------------------------------------------------
        # Public-surface restrictions for predictable routing tokens and
        # explicitly requested filter bypass paths.
        #
        # - Numeric tokens (e.g. /v1/__gw__/t/8317/...) are predictable and are
        #   treated as internal-only by default.
        # - `token__passthrough` disables all security filters and is internal-only
        #   by default.
        #
        # For both cases, treat "forwarded headers present but direct peer is not
        # a trusted proxy" as public to avoid proxy misconfiguration making public
        # traffic appear internal.
        # ------------------------------------------------------------------
        token = str(request.scope.get("aegis_gateway_token") or "").strip()
        filter_mode = str(request.scope.get("aegis_filter_mode") or "").strip().lower()
        forwarded_for = (request.headers.get("x-forwarded-for") or "").strip()
        direct_ip = (request.client.host if request.client else "").strip()
        if token or filter_mode == "passthrough":
            is_port_token = False
            if token.isdigit():
                try:
                    port = int(token)
                except ValueError:
                    port = 0
                is_port_token = 1024 <= port <= 65535

            if is_port_token or filter_mode == "passthrough":
                client_ip, is_internal = _internal_after_xff_downgrade(request)
                # Numeric/passthrough already applied this downgrade before A3.
                # Keep it even when xff_strict_internal=false so the transition
                # switch cannot weaken that path.
                if forwarded_for and not _is_trusted_proxy(direct_ip):
                    is_internal = False
                is_public = not is_internal

                if (
                    is_port_token
                    and is_public
                    and not bool(boundary.get("auth_verified"))
                    and not settings.allow_public_numeric_tokens
                ):
                    logger.warning(
                        "boundary reject public numeric token token=%s client=%s path=%s forwarded=%s",
                        token,
                        client_ip,
                        safe_path_for_log(request.url.path),
                        bool(forwarded_for),
                    )
                    return await finish_drain(
                        "numeric_token_public_restricted",
                        403,
                        "numeric token routes are internal-only; register a random token or enable HMAC",
                    )

                if (
                    protected_v1
                    and filter_mode == "passthrough"
                    and is_public
                    and not settings.allow_public_passthrough_mode
                ):
                    logger.warning(
                        "boundary reject public passthrough mode token=%s client=%s path=%s forwarded=%s",
                        token[:6] if token else "-",
                        client_ip,
                        safe_path_for_log(request.url.path),
                        bool(forwarded_for),
                    )
                    return await finish_drain(
                        "passthrough_mode_public_restricted",
                        403,
                        "passthrough mode is internal-only; remove __passthrough from the token path",
                    )

        try:
            response = await call_next(request)
        except Exception:  # pragma: no cover - fail-safe
            logger.exception("gateway unhandled exception path=%s", safe_path_for_log(request.url.path))
            boundary["rejected_reason"] = "gateway_internal_error"
            return finish(
                _blocked_response(
                    status_code=500,
                    reason="gateway_internal_error",
                    detail="an internal error occurred",
                )
            )
        if boundary.get("auth_verified"):
            response.headers["x-aegis-auth-verified"] = "true"
        logger.debug(
            "boundary pass method=%s path=%s auth_verified=%s",
            request.method,
            safe_path_for_log(request.url.path),
            bool(boundary.get("auth_verified")),
        )
        return finish(response)


# ---------------------------------------------------------------------------
# Admin API endpoints (register / add / remove / lookup / unregister)
# ---------------------------------------------------------------------------


@app.post("/__gw__/register")
async def gw_register(request: Request) -> JSONResponse:
    """One-shot registration: returns a short token and baseUrl, writing the mapping to config/gw_tokens.json."""
    try:
        body = await request.json()
    except (ValueError, TypeError):
        return JSONResponse(status_code=400, content={"error": "invalid_json"})
    upstream_base = _normalize_input_upstream_base(body.get("upstream_base"))
    gateway_key = _string_field(body.get("gateway_key"))
    whitelist_present = "whitelist_key" in body
    requested_whitelist = (
        normalize_whitelist_keys(body.get("whitelist_key"))
        if whitelist_present
        else None
    )
    if not upstream_base or not gateway_key:
        return JSONResponse(
            status_code=400,
            content={
                "error": "missing_params",
                "detail": "upstream_base and gateway_key required",
            },
        )
    if not _verify_admin_gateway_key(body):
        logger.warning("register rejected: gateway_key mismatch")
        return JSONResponse(
            status_code=403,
            content={
                "error": "gateway_key_invalid",
                "detail": "gateway_key does not match the configured key",
            },
        )
    if _is_forbidden_upstream_base_example(upstream_base):
        return JSONResponse(
            status_code=400,
            content={
                "error": "example_upstream_forbidden",
                "detail": "upstream_base 不能使用文档中的示例地址，请替换为你的真实上游地址后再注册。",
            },
        )
    try:
        if whitelist_present:
            token, already_registered = gw_tokens_register(
                upstream_base, whitelist_key=requested_whitelist
            )
        else:
            token, already_registered = gw_tokens_register(upstream_base)
    except OSError as exc:
        logger.warning("gw token register persistence failed error_type=%s", type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={
                "error": "token_persistence_failed",
                "detail": "could not persist gateway token mapping",
            },
        )
    stored = gw_tokens_get(token) or {}
    effective_whitelist = (
        normalize_whitelist_keys(stored.get("whitelist_key"))
        if stored
        else (requested_whitelist or [])
    )
    base_url = _gateway_token_base_url(request, token)
    if already_registered:
        return JSONResponse(
            content={
                "already_registered": True,
                "detail": "该 upstream_base + gateway_key 已注册过，返回已有 token。",
                "token": token,
                "baseUrl": base_url,
                "whitelist_key": effective_whitelist,
            }
        )
    return JSONResponse(
        content={
            "token": token,
            "baseUrl": base_url,
            "whitelist_key": effective_whitelist,
        }
    )


@app.post("/__gw__/add")
async def gw_add(request: Request) -> JSONResponse:
    """Append whitelist_key entries to a token; optionally replace its upstream_base."""
    try:
        body = await request.json()
    except (ValueError, TypeError):
        return JSONResponse(status_code=400, content={"error": "invalid_json"})
    token = _string_field(body.get("token"))
    gateway_key = _string_field(body.get("gateway_key"))
    whitelist_add = _normalize_required_whitelist_list(body.get("whitelist_key"))
    if not token or not gateway_key or whitelist_add is None or not whitelist_add:
        return JSONResponse(
            status_code=400,
            content={
                "error": "missing_params",
                "detail": "token, gateway_key and whitelist_key(list) required",
            },
        )
    if not _verify_admin_gateway_key(body):
        return JSONResponse(
            status_code=403,
            content={
                "error": "gateway_key_invalid",
                "detail": "gateway_key does not match",
            },
        )
    upstream_base_input = _normalize_input_upstream_base(body.get("upstream_base"))
    mapping = gw_tokens_get(token)
    if not mapping:
        return JSONResponse(status_code=404, content={"error": "token_not_found"})
    current_upstream_base = _normalize_input_upstream_base(mapping.get("upstream_base"))
    next_upstream_base = current_upstream_base
    if upstream_base_input:
        if _is_forbidden_upstream_base_example(upstream_base_input):
            return JSONResponse(
                status_code=400,
                content={
                    "error": "example_upstream_forbidden",
                    "detail": "upstream_base 不能使用文档中的示例地址，请替换为你的真实上游地址后再更新。",
                },
            )
        existing = gw_tokens_find_token(upstream_base_input)
        if existing is not None and existing != token:
            return JSONResponse(
                status_code=409,
                content={
                    "error": "upstream_pair_conflict",
                    "detail": "target upstream_base already bound",
                },
            )
        next_upstream_base = upstream_base_input
    current = normalize_whitelist_keys(mapping.get("whitelist_key"))
    current_set = set(current)
    added = [k for k in whitelist_add if k not in current_set]
    next_whitelist = current + added
    try:
        updated = gw_tokens_update(
            token, upstream_base=next_upstream_base, whitelist_key=next_whitelist
        )
    except OSError as exc:
        logger.warning("gw token update persistence failed token=%s error_type=%s", mask_for_log(token), type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={"error": "token_persistence_failed"},
        )
    if not updated:
        return JSONResponse(status_code=404, content={"error": "token_not_found"})
    latest = (gw_tokens_get(token) or {}).get("whitelist_key", current)
    base_url = _gateway_token_base_url(request, token)
    return JSONResponse(
        content={
            "token": token,
            "upstream_base": next_upstream_base,
            "baseUrl": base_url,
            "whitelist_key": normalize_whitelist_keys(latest),
            "added": added,
        }
    )


@app.post("/__gw__/remove")
async def gw_remove(request: Request) -> JSONResponse:
    """Remove whitelist_key entries from a token only."""
    try:
        body = await request.json()
    except (ValueError, TypeError):
        return JSONResponse(status_code=400, content={"error": "invalid_json"})
    token = _string_field(body.get("token"))
    gateway_key = _string_field(body.get("gateway_key"))
    whitelist_remove = _normalize_required_whitelist_list(body.get("whitelist_key"))
    if not token or not gateway_key or whitelist_remove is None or not whitelist_remove:
        return JSONResponse(
            status_code=400,
            content={
                "error": "missing_params",
                "detail": "token, gateway_key and whitelist_key(list) required",
            },
        )
    if not _verify_admin_gateway_key(body):
        return JSONResponse(
            status_code=403,
            content={
                "error": "gateway_key_invalid",
                "detail": "gateway_key does not match",
            },
        )
    mapping = gw_tokens_get(token)
    if not mapping:
        return JSONResponse(status_code=404, content={"error": "token_not_found"})
    upstream_base = _normalize_input_upstream_base(mapping.get("upstream_base"))
    current = normalize_whitelist_keys(mapping.get("whitelist_key"))
    remove_set = set(whitelist_remove)
    removed = [k for k in current if k in remove_set]
    next_whitelist = [k for k in current if k not in remove_set]
    try:
        updated = gw_tokens_update(
            token, upstream_base=upstream_base, whitelist_key=next_whitelist
        )
    except OSError as exc:
        logger.warning("gw token remove persistence failed token=%s error_type=%s", mask_for_log(token), type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={"error": "token_persistence_failed"},
        )
    if not updated:
        return JSONResponse(status_code=404, content={"error": "token_not_found"})
    latest = (gw_tokens_get(token) or {}).get("whitelist_key", current)
    base_url = _gateway_token_base_url(request, token)
    return JSONResponse(
        content={
            "token": token,
            "baseUrl": base_url,
            "whitelist_key": normalize_whitelist_keys(latest),
            "removed": removed,
        }
    )


@app.post("/__gw__/lookup")
async def gw_lookup(request: Request) -> JSONResponse:
    """Look up the registered token for an upstream_base."""
    try:
        body = await request.json()
    except (ValueError, TypeError):
        return JSONResponse(status_code=400, content={"error": "invalid_json"})
    upstream_base = _normalize_input_upstream_base(body.get("upstream_base"))
    gateway_key = _string_field(body.get("gateway_key"))
    if not upstream_base or not gateway_key:
        return JSONResponse(
            status_code=400,
            content={
                "error": "missing_params",
                "detail": "upstream_base and gateway_key required",
            },
        )
    if not _verify_admin_gateway_key(body):
        return JSONResponse(
            status_code=403,
            content={
                "error": "gateway_key_invalid",
                "detail": "gateway_key does not match",
            },
        )
    if _is_forbidden_upstream_base_example(upstream_base):
        return JSONResponse(
            status_code=400,
            content={
                "error": "example_upstream_forbidden",
                "detail": "upstream_base 不能使用文档中的示例地址。",
            },
        )
    token = gw_tokens_find_token(upstream_base)
    if token is None:
        return JSONResponse(
            status_code=404,
            content={
                "error": "not_found",
                "detail": "该 upstream_base 未注册，请先调用 /__gw__/register 注册。",
            },
        )
    base_url = _gateway_token_base_url(request, token)
    mapping = gw_tokens_get(token) or {}
    whitelist_key = normalize_whitelist_keys(mapping.get("whitelist_key"))
    return JSONResponse(
        content={"token": token, "baseUrl": base_url, "whitelist_key": whitelist_key}
    )


@app.post("/__gw__/unregister")
async def gw_unregister(request: Request) -> JSONResponse:
    """Delete a token mapping."""
    try:
        body = await request.json()
    except (ValueError, TypeError):
        return JSONResponse(status_code=400, content={"error": "invalid_json"})
    token = _string_field(body.get("token"))
    gateway_key = _string_field(body.get("gateway_key"))
    if not token or not gateway_key:
        return JSONResponse(
            status_code=400,
            content={
                "error": "missing_params",
                "detail": "token and gateway_key required",
            },
        )
    if not _verify_admin_gateway_key(body):
        return JSONResponse(
            status_code=403,
            content={
                "error": "gateway_key_invalid",
                "detail": "gateway_key does not match",
            },
        )
    mapping = gw_tokens_get(token)
    if not mapping:
        return JSONResponse(status_code=404, content={"error": "token_not_found"})
    try:
        removed = gw_tokens_unregister(token)
    except OSError as exc:
        logger.warning("gw token unregister persistence failed token=%s error_type=%s", mask_for_log(token), type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={"error": "token_persistence_failed"},
        )
    if removed:
        return JSONResponse(content={"ok": True, "message": "token removed"})
    return JSONResponse(status_code=404, content={"error": "token_not_found"})


# ---------------------------------------------------------------------------
# Register UI routes
# ---------------------------------------------------------------------------
register_ui_routes(app)
if settings.enable_provider_registry:
    register_provider_routes(app)


# Backward-compat aliases for functions that tests call directly.
def local_ui_bootstrap(request: Request) -> dict[str, object]:
    return _ui_bootstrap_payload(request)


def local_ui_index() -> Response:
    index_path = (_WWW_DIR / "index.html").resolve()
    if not index_path.is_file():
        return PlainTextResponse("local ui assets not found", status_code=404)
    from fastapi.responses import FileResponse

    return FileResponse(index_path, media_type="text/html; charset=utf-8")


# ---------------------------------------------------------------------------
# Info / health / liveness endpoints
# ---------------------------------------------------------------------------
_BOOT_TIME = time.time()


@app.get("/health")
@app.head("/health")
def health() -> dict:
    """Liveness probe — lightweight, no logging.

    Carries the process identity so two replicas behind one address are
    distinguishable: the per-process singletons this gateway relies on only hold
    when there is exactly one of them (see ``process_identity``).
    """
    return {"status": "ok", **process_identity_payload()}


@app.get("/ready")
@app.head("/ready")
def ready() -> JSONResponse:
    from aegisgate.core.runtime_status import collect_readiness_snapshot

    snapshot = collect_readiness_snapshot(
        ready=bool(getattr(app.state, "ready", False)),
        hot_reloader=_hot_reloader,
    )
    body = {
        key: value
        for key, value in snapshot.items()
        if key not in {"http_status", "snapshot_id"}
    }
    return JSONResponse(status_code=int(snapshot["http_status"]), content=body)


@app.api_route("/", methods=["GET", "HEAD"])
def gateway_root(request: Request) -> dict:
    """Gateway info — used by Caddy / ALB health checks and humans."""
    from aegisgate import __version__

    routes_summary = ["/v1/*"]
    if settings.enable_v2_proxy:
        routes_summary.append("/v2/*")
    if settings.enable_relay_endpoint:
        routes_summary.append("/relay/*")
    return {
        "name": settings.app_name,
        "version": __version__,
        "status": "ok",
        "uptime_seconds": int(time.time() - _BOOT_TIME),
        "routes": routes_summary,
    }


@app.get("/robots.txt")
def robots_txt() -> PlainTextResponse:
    """Block crawlers — this is an API gateway, not a website."""
    return PlainTextResponse("User-agent: *\nDisallow: /\n", media_type="text/plain")


@app.get("/favicon.ico")
def favicon() -> Response:
    return Response(status_code=204)


# Host forwarding runs inside the token rewrite (the token path is the more
# specific routing key) and outside the security boundary, so every forwarded
# request still passes the boundary checks.
app.add_middleware(HostForwardMiddleware)
# Token rewriting must run first: an ASGI middleware rewrites scope.path before route matching.
app.add_middleware(GWTokenRewriteMiddleware)
