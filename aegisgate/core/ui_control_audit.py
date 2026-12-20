"""Versioned control-plane audit records for the WebUI."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Any

from fastapi import Request

from aegisgate.core.audit import write_audit
from aegisgate.core.gateway_auth import _ui_session_token
from aegisgate.core.gateway_keys import _ensure_gateway_key
from aegisgate.util.masking import mask_for_log
from aegisgate.util.safe_logging import safe_path_for_log

EVENT_SCHEMA_VERSION = 1

LEGACY_EVENT_MAP = {
    "config_updated": "ui.config.update",
    "ui_key_read": "ui.key.read",
    "ui_key_rotated": "ui.key.rotate",
    "ui_forward_create": "ui.forward.create",
    "ui_forward_update": "ui.forward.update",
    "ui_forward_delete": "ui.forward.delete",
    "ui_forward_probe": "ui.forward.probe",
    "ui_upstream_probe": "ui.upstream.probe",
    "ui_restart_requested": "ui.restart.request",
    "ui_rule_added": "ui.rule.update",
    "ui_rule_updated": "ui.rule.update",
    "ui_rule_deleted": "ui.rule.update",
    "ui_action_map_updated": "ui.rule.update",
}


def session_fingerprint(request: Request | None) -> str:
    if request is None:
        return ""
    token = _ui_session_token(request) or ""
    if not token:
        return ""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]


def token_fingerprint(token: str) -> str:
    secret = _ensure_gateway_key().encode("utf-8")
    return hmac.new(secret, token.encode("utf-8"), hashlib.sha256).hexdigest()[:16]


def write_control_audit(
    request: Request | None,
    *,
    event: str,
    resource: str,
    operation: str,
    result: str,
    legacy_event: str | None = None,
    old_etag: str | None = None,
    new_etag: str | None = None,
    extra: dict[str, Any] | None = None,
) -> None:
    payload: dict[str, Any] = {
        "event": event,
        "event_schema_version": EVENT_SCHEMA_VERSION,
        "control_request_id": f"ui-ctrl-{secrets.token_hex(8)}",
        "session_fingerprint": session_fingerprint(request),
        "actor_ip": request.client.host if request is not None and request.client else "unknown",
        "resource": resource,
        "operation": operation,
        "result": result,
        "old_etag": old_etag,
        "new_etag": new_etag,
        "route": safe_path_for_log(request.url.path) if request is not None else "",
    }
    if legacy_event:
        payload["legacy_event"] = legacy_event
    if extra:
        payload.update(extra)
    write_audit(payload)


def token_audit_extra(token: str) -> dict[str, str]:
    return {
        "token_fingerprint": token_fingerprint(token),
        "token_masked": mask_for_log(token),
    }
