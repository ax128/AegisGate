"""One readiness snapshot shared by ``/ready`` and the console overview."""

from __future__ import annotations

import threading
import time
from typing import Any

from aegisgate.config.settings import settings
from aegisgate.core.audit import audit_sink_health
from aegisgate.core.process_identity import process_identity_payload

_CONFIG_GENERATION = 0
_CONFIG_GENERATION_LOCK = threading.Lock()
_LAST_CONFIG_RESULT: dict[str, Any] = {
    "status": "unknown",
    "transaction_id": None,
    "commit_state": "none",
}
_MAX_ALERTS = 8


def bump_config_generation(result: dict[str, Any] | None = None) -> int:
    global _CONFIG_GENERATION
    with _CONFIG_GENERATION_LOCK:
        _CONFIG_GENERATION += 1
        if result:
            _LAST_CONFIG_RESULT.update(
                {
                    "status": result.get("status", "unknown"),
                    "transaction_id": result.get("transaction_id"),
                    "commit_state": result.get("commit_state", "none"),
                }
            )
        return _CONFIG_GENERATION


def config_generation() -> int:
    with _CONFIG_GENERATION_LOCK:
        return _CONFIG_GENERATION


def last_config_result() -> dict[str, Any]:
    with _CONFIG_GENERATION_LOCK:
        return dict(_LAST_CONFIG_RESULT)


def _safe_check(value: str) -> str:
    if value in {"ok", "disabled", "unknown", "not_initialized", "degraded", "starting"}:
        return value
    if value.startswith("error:"):
        return "error"
    if value.startswith("stale:"):
        return "stale"
    if value.startswith("unreachable:"):
        return "unreachable"
    return "unknown"


def collect_readiness_snapshot(*, ready: bool, hot_reloader: object | None) -> dict[str, Any]:
    """Collect the probe body once so ``/ready`` and overview cannot drift."""
    identity = process_identity_payload()
    if not ready:
        return {
            "snapshot_id": f"ready-{time.time_ns()}",
            "http_status": 503,
            "status": "starting",
            **identity,
        }

    checks: dict[str, str] = {}
    try:
        from aegisgate.adapters.openai_compat.pipeline_runtime import store as runtime_store

        if runtime_store is not None:
            runtime_store.get_mapping("__readiness_probe__", "__readiness_probe__")
            checks["storage"] = "ok"
        else:
            checks["storage"] = "not_initialized"
    except Exception as exc:
        checks["storage"] = f"error: {type(exc).__name__}"

    try:
        if hot_reloader is not None:
            checks["hot_reload"] = (
                "degraded" if getattr(hot_reloader, "_degraded", False) else "ok"
            )
        else:
            checks["hot_reload"] = "disabled"
    except Exception:
        checks["hot_reload"] = "unknown"

    try:
        from aegisgate.config.security_rules import security_rules_load_error

        reason = security_rules_load_error()
        checks["security_rules"] = "ok" if reason is None else f"stale: {reason}"
    except Exception:
        checks["security_rules"] = "unknown"

    audit_health = audit_sink_health()
    checks["audit"] = str(audit_health.get("status", "unknown"))

    if settings.enable_provider_registry:
        try:
            from aegisgate.providers.resolver import get_provider_resolver

            control_health = get_provider_resolver().control_store.health()
            checks["provider_control_store"] = "ok" if control_health.get("ok") else "degraded"
        except Exception:
            checks["provider_control_store"] = "degraded"

    try:
        from aegisgate.adapters.openai_compat.router import policy_engine
        from aegisgate.config.security_level import score_block_unreachable_reason

        gate_reason = score_block_unreachable_reason(
            policy_engine.declared_risk_threshold(settings.default_policy)
        )
        checks["risk_gate"] = "ok" if gate_reason is None else f"unreachable: {gate_reason}"
    except Exception:
        checks["risk_gate"] = "unknown"

    non_gating = {"security_rules", "risk_gate"}
    if (settings.audit_failure_action or "best_effort").strip().lower() != "block":
        non_gating.add("audit")
    all_ok = all(
        value in ("ok", "disabled")
        for name, value in checks.items()
        if name not in non_gating
    )
    degraded = [name for name, value in checks.items() if value not in ("ok", "disabled")]
    return {
        "snapshot_id": f"ready-{time.time_ns()}",
        "http_status": 200 if all_ok else 503,
        "status": "ready" if all_ok else "degraded",
        "checks": checks,
        "degraded_checks": degraded,
        "audit": audit_health,
        **identity,
    }


def overview_from_snapshot(snapshot: dict[str, Any]) -> dict[str, Any]:
    from aegisgate.core.hot_reload import get_pipeline_generation
    from aegisgate.core.stats import snapshot as stats_snapshot

    safe_checks = {
        name: _safe_check(str(value)) for name, value in (snapshot.get("checks") or {}).items()
    }
    alerts: list[dict[str, str]] = []
    for name in snapshot.get("degraded_checks") or []:
        alerts.append({"severity": "warning", "code": f"{name}_degraded"})
        if len(alerts) >= _MAX_ALERTS:
            break
    last = last_config_result()
    pending_count = 0
    try:
        from aegisgate.core.gateway_ui_config import _ui_config_payload

        pending_count = sum(
            1
            for item in _ui_config_payload().get("items", [])
            if isinstance(item, dict) and item.get("pending_value") is not None
        )
    except Exception:
        pending_count = 0

    traffic = stats_snapshot()
    totals = traffic.get("totals") if isinstance(traffic, dict) else {}
    return {
        "health": {
            "version": snapshot.get("version"),
            "commit": snapshot.get("commit"),
            "pid": snapshot.get("pid"),
            "instance": snapshot.get("instance"),
            "deployment_mode": snapshot.get("deployment_mode"),
        },
        "readiness": {
            "status": snapshot.get("status"),
            "checks": safe_checks,
            "degraded_checks": list(snapshot.get("degraded_checks") or []),
            "audit": {
                "status": (snapshot.get("audit") or {}).get("status", "unknown")
                if isinstance(snapshot.get("audit"), dict)
                else "unknown"
            },
            "snapshot_id": snapshot.get("snapshot_id"),
        },
        "effective_security": {
            "level": settings.security_level,
            "risk_score_threshold": settings.risk_score_threshold,
            "enable_redaction": settings.enable_redaction,
            "enable_injection_detector": settings.enable_injection_detector,
            "allow_public_passthrough_mode": settings.allow_public_passthrough_mode,
        },
        "config_state": {
            "generation": config_generation(),
            "pending": pending_count,
            "last_apply": last,
        },
        "rule_state": {
            "generation": get_pipeline_generation(),
            "load": safe_checks.get("security_rules", "unknown"),
        },
        "traffic_snapshot": {
            "requests": int((totals or {}).get("requests", 0)),
            "blocked": int((totals or {}).get("blocked", 0)),
            "redactions": int((totals or {}).get("redactions", 0)),
        },
        "alerts": alerts[:_MAX_ALERTS],
        "snapshot_id": snapshot.get("snapshot_id"),
    }
