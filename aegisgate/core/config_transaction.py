"""Exclusive, reversible writes to the runtime env file.

Validate never writes. Apply checks If-Match, builds the candidate, and
replaces the file under one lock. A failed reload restores the original bytes
and permissions; if that restore cannot be proved, the transaction is
``degraded`` rather than a successful-looking rejection.
"""

from __future__ import annotations

import os
import secrets
import stat
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from aegisgate.core.ui_etag import (
    etag_for_bytes,
    etag_for_file,
    if_match_is_specific,
    if_match_is_stale,
)
from aegisgate.util.logger import logger

_CONFIG_LOCK = threading.RLock()
_BACKUP_SUFFIX = ".txn-backup"
_LOCK_SUFFIX = ".txn-lock"


@dataclass
class ConfigTransactionResult:
    http_status: int
    ok: bool
    status: str
    commit_state: str
    transaction_id: str
    updated: dict[str, object] = field(default_factory=dict)
    effective: dict[str, object] = field(default_factory=dict)
    pending: dict[str, object] = field(default_factory=dict)
    blocked_by_environment: dict[str, object] = field(default_factory=dict)
    validation_errors: list[dict[str, str]] = field(default_factory=list)
    restart_required: list[str] = field(default_factory=list)
    component_results: dict[str, str] = field(default_factory=dict)
    old_etag: str = ""
    new_etag: str = ""
    error: str | None = None
    detail: str | None = None
    config: dict[str, object] | None = None

    def payload(self) -> dict[str, object]:
        body: dict[str, object] = {
            "ok": self.ok,
            "transaction_id": self.transaction_id,
            "status": self.status,
            "commit_state": self.commit_state,
            "updated": self.updated,
            "effective": self.effective,
            "pending": self.pending,
            "blocked_by_environment": self.blocked_by_environment,
            "validation_errors": self.validation_errors,
            "restart_required": self.restart_required,
            "component_results": self.component_results,
            "old_etag": self.old_etag,
            "new_etag": self.new_etag,
        }
        if self.error:
            body["error"] = self.error
        if self.detail:
            body["detail"] = self.detail
        if self.config is not None:
            body["config"] = self.config
        return body


def _new_transaction_id() -> str:
    return f"ui-config-{secrets.token_hex(8)}"


def _safe_field_value(field_name: str, value: object, field_map: dict[str, dict[str, object]]) -> object:
    from aegisgate.core.ui_safe_values import safe_config_display

    meta = field_map.get(field_name) or {}
    return safe_config_display(
        field_name, value, sensitive=bool(meta.get("sensitive"))
    )


def _coerce_patch(
    raw_values: dict[str, object],
) -> tuple[dict[str, str], dict[str, object], list[dict[str, str]], str | None]:
    from aegisgate.core.gateway_ui_config import (
        InvalidBooleanError,
        _coerce_config_value,
        _serialize_env_value,
        _ui_config_field_map,
    )

    field_map = _ui_config_field_map()
    env_updates: dict[str, str] = {}
    updated_fields: dict[str, object] = {}
    errors: list[dict[str, str]] = []
    error_code: str | None = None
    for field_name, raw_value in raw_values.items():
        meta = field_map.get(str(field_name))
        if meta is None:
            errors.append({"field": str(field_name), "error": "invalid_field"})
            error_code = error_code or "invalid_field"
            continue
        from aegisgate.config.settings import settings
        from aegisgate.core.ui_safe_values import URL_FIELDS, safe_ui_url

        if isinstance(raw_value, dict) and raw_value.get("clear") is True:
            if str(field_name) not in URL_FIELDS and not meta.get("sensitive"):
                errors.append({"field": str(field_name), "error": "invalid_field_value"})
                error_code = error_code or "invalid_field_value"
                continue
            env_updates[str(meta["env"])] = ""
            updated_fields[str(field_name)] = ""
            continue
        if meta.get("sensitive") and not str(raw_value or "").strip():
            continue
        if str(field_name) in URL_FIELDS:
            current = getattr(settings, str(field_name), "")
            submitted = str(raw_value or "")
            if not submitted.strip() or submitted == safe_ui_url(current):
                # Empty or masked display values are not writable; treat as keep.
                continue
        try:
            coerced = _coerce_config_value(meta, raw_value)
        except InvalidBooleanError:
            errors.append({"field": str(field_name), "error": "invalid_boolean"})
            error_code = "invalid_boolean"
            continue
        except ValueError:
            errors.append(
                {
                    "field": str(field_name),
                    "error": "invalid_field_value",
                    "detail": f"invalid value for {field_name}",
                }
            )
            error_code = error_code or "invalid_field_value"
            continue
        env_updates[str(meta["env"])] = _serialize_env_value(str(meta["type"]), coerced)
        updated_fields[str(field_name)] = coerced
    return env_updates, updated_fields, errors, error_code


def _validate_candidate(updated_fields: dict[str, object]) -> list[dict[str, str]]:
    from aegisgate.config.settings import Settings, settings

    merged = {
        field_name: getattr(settings, field_name) for field_name in Settings.model_fields
    }
    merged.update(updated_fields)
    try:
        Settings.model_validate(merged)
    except Exception as exc:
        return [{"field": "*", "error": "invalid_candidate", "detail": type(exc).__name__}]
    return []


def _source_conflicts(updated_fields: dict[str, object]) -> dict[str, object]:
    from aegisgate.config.source import blocked_by_environment

    blocked: dict[str, object] = {}
    for field_name in updated_fields:
        if blocked_by_environment(field_name):
            blocked[field_name] = True
    return blocked


def _snapshot_file(path: Path) -> tuple[bytes | None, int]:
    if not path.exists():
        return None, 0o600
    data = path.read_bytes()
    mode = path.stat().st_mode & 0o777
    return data, mode


def _write_backup(path: Path, original: bytes | None, mode: int) -> Path | None:
    if original is None:
        return None
    backup = path.with_name(path.name + _BACKUP_SUFFIX)
    backup.write_bytes(original)
    os.chmod(backup, mode if mode else 0o600)
    return backup


def _restore_file(path: Path, original: bytes | None, mode: int) -> bool:
    try:
        if original is None:
            if path.exists():
                path.unlink()
            return True
        tmp = path.with_name(path.name + ".txn-restore")
        tmp.write_bytes(original)
        os.chmod(tmp, mode if mode else 0o600)
        tmp.replace(path)
        restored = path.read_bytes() == original
        restored_mode = (path.stat().st_mode & 0o777) == (mode if mode else 0o600)
        return restored and restored_mode
    except OSError:
        logger.exception("config transaction restore failed path=%s", path)
        return False


@contextmanager
def _env_file_lock(path: Path) -> Iterator[None]:
    """Serialize config writes across threads and processes."""
    lock_path = path.with_name(path.name + _LOCK_SUFFIX)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = lock_path.open("a+")
    try:
        try:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        except ImportError:
            pass
        yield
    finally:
        try:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        except (ImportError, OSError):
            pass
        handle.close()


def _cleanup_sidecars(path: Path) -> None:
    for suffix in (_BACKUP_SUFFIX, ".txn-restore"):
        sidecar = path.with_name(path.name + suffix)
        try:
            sidecar.unlink(missing_ok=True)
        except OSError:
            logger.warning("config sidecar cleanup failed path=%s", sidecar)


def _reload_outcome(result: object) -> tuple[bool, dict[str, str], str | None, bool]:
    """Return ok, components, error, restore_complete.

    A missing structured result is a failed reload, not a silent success.
    """
    if result is None:
        return False, {}, "reload_settings returned no result", False
    ok = bool(getattr(result, "ok", result))
    components = dict(getattr(result, "component_results", {}) or {})
    error = getattr(result, "error", None)
    restore_complete = True
    if isinstance(error, str) and error.startswith("restore_incomplete:"):
        restore_complete = False
    if any(str(value) == "restore_failed" for value in components.values()):
        restore_complete = False
    return ok, components, str(error) if error else None, restore_complete


def _effective_pending(
    updated_fields: dict[str, object],
    field_map: dict[str, dict[str, object]],
) -> tuple[dict[str, object], dict[str, object], list[str]]:
    from aegisgate.config.settings import settings
    from aegisgate.core.gateway_ui_config import _restart_required_fields

    restart_fields = _restart_required_fields()
    restart_required = sorted(name for name in updated_fields if name in restart_fields)
    effective: dict[str, object] = {}
    pending: dict[str, object] = {}
    for name, value in updated_fields.items():
        safe = _safe_field_value(name, value, field_map)
        if name in restart_fields:
            pending[name] = safe
            effective[name] = _safe_field_value(
                name, getattr(settings, name, None), field_map
            )
        else:
            effective[name] = safe
    return effective, pending, restart_required


def run_config_transaction(
    raw_values: object,
    *,
    apply: bool,
    if_match: str | None,
    require_if_match: bool,
) -> ConfigTransactionResult:
    from aegisgate.core.gateway_ui_config import (
        _ui_config_field_map,
        _ui_config_payload,
        _write_env_updates,
        current_env_path,
    )

    transaction_id = _new_transaction_id()
    if not isinstance(raw_values, dict):
        return ConfigTransactionResult(
            http_status=400,
            ok=False,
            status="rejected",
            commit_state="none",
            transaction_id=transaction_id,
            error="invalid_values",
            validation_errors=[{"field": "values", "error": "invalid_values"}],
        )

    with _CONFIG_LOCK:
        path = current_env_path()
        with _env_file_lock(path):
            return _run_locked_transaction(
                raw_values,
                apply=apply,
                if_match=if_match,
                require_if_match=require_if_match,
                transaction_id=transaction_id,
                path=path,
            )


def _run_locked_transaction(
    raw_values: dict[str, object],
    *,
    apply: bool,
    if_match: str | None,
    require_if_match: bool,
    transaction_id: str,
    path: Path,
) -> ConfigTransactionResult:
    from aegisgate.core.gateway_ui_config import (
        _ui_config_field_map,
        _ui_config_payload,
        _write_env_updates,
    )

    old_etag = etag_for_file(path)
    if require_if_match and not if_match_is_specific(if_match):
        return ConfigTransactionResult(
            http_status=409,
            ok=False,
            status="rejected",
            commit_state="none",
            transaction_id=transaction_id,
            old_etag=old_etag,
            new_etag=old_etag,
            error="if_match_required",
            detail="apply/validate requires a concrete If-Match value",
        )
    if if_match_is_stale(if_match, old_etag):
        return ConfigTransactionResult(
            http_status=409,
            ok=False,
            status="rejected",
            commit_state="none",
            transaction_id=transaction_id,
            old_etag=old_etag,
            new_etag=old_etag,
            error="etag_mismatch",
            detail="该配置已被其他会话修改，请刷新后重新提交，避免覆盖对方的改动",
        )

    env_updates, updated_fields, errors, error_code = _coerce_patch(raw_values)
    if errors:
        return ConfigTransactionResult(
            http_status=400,
            ok=False,
            status="rejected",
            commit_state="none",
            transaction_id=transaction_id,
            old_etag=old_etag,
            new_etag=old_etag,
            error=error_code or "invalid_field_value",
            detail=errors[0].get("detail") or errors[0].get("error"),
            validation_errors=errors,
        )

    blocked = _source_conflicts(updated_fields)
    if blocked:
        return ConfigTransactionResult(
            http_status=409,
            ok=False,
            status="source_conflict",
            commit_state="none",
            transaction_id=transaction_id,
            blocked_by_environment=blocked,
            old_etag=old_etag,
            new_etag=old_etag,
            error="source_conflict",
            detail="请求包含被进程环境覆盖的字段，未写入配置文件",
        )

    candidate_errors = _validate_candidate(updated_fields)
    if candidate_errors:
        return ConfigTransactionResult(
            http_status=400,
            ok=False,
            status="rejected",
            commit_state="none",
            transaction_id=transaction_id,
            old_etag=old_etag,
            new_etag=old_etag,
            error="invalid_field_value",
            validation_errors=candidate_errors,
        )

    field_map = _ui_config_field_map()
    safe_updated = {
        name: _safe_field_value(name, value, field_map)
        for name, value in updated_fields.items()
    }
    effective, pending, restart_required = _effective_pending(
        updated_fields, field_map
    )

    if not apply:
        return ConfigTransactionResult(
            http_status=200,
            ok=True,
            status="applied" if not restart_required else "pending_restart",
            commit_state="none",
            transaction_id=transaction_id,
            updated=safe_updated,
            effective=effective,
            pending=pending,
            restart_required=restart_required,
            old_etag=old_etag,
            new_etag=old_etag,
            config=_ui_config_payload(),
        )

    if not env_updates:
        return ConfigTransactionResult(
            http_status=200,
            ok=True,
            status="applied",
            commit_state="none",
            transaction_id=transaction_id,
            old_etag=old_etag,
            new_etag=old_etag,
            config=_ui_config_payload(),
        )

    _cleanup_sidecars(path)
    original, mode = _snapshot_file(path)
    backup = None
    previous_bytes = original
    try:
        backup = _write_backup(path, original, mode)
        _write_env_updates(env_updates)
    except Exception as exc:
        _restore_file(path, original, mode)
        _cleanup_sidecars(path)
        logger.exception("config env write failed")
        return ConfigTransactionResult(
            http_status=500,
            ok=False,
            status="rejected",
            commit_state="none",
            transaction_id=transaction_id,
            old_etag=old_etag,
            new_etag=etag_for_file(path),
            error="env_write_failed",
            detail="无法写入配置",
            component_results={"write": type(exc).__name__},
        )

    from aegisgate.core.hot_reload import reload_settings

    reload_result = reload_settings()
    reload_ok, components, reload_error, restore_complete = _reload_outcome(
        reload_result
    )
    new_etag = etag_for_file(path)
    if reload_ok:
        _cleanup_sidecars(path)
        status = "pending_restart" if restart_required else "applied"
        commit_state = (
            "disk_committed" if restart_required else "disk_and_runtime_committed"
        )
        effective, pending, restart_required = _effective_pending(
            updated_fields, field_map
        )
        from aegisgate.core.runtime_status import bump_config_generation

        bump_config_generation(
            {
                "status": status,
                "transaction_id": transaction_id,
                "commit_state": commit_state,
            }
        )
        try:
            from aegisgate.core.config_history import record_history

            record_history(
                transaction_id=transaction_id,
                etag=new_etag,
                previous_bytes=previous_bytes,
                updated=safe_updated,
                status=status,
            )
        except Exception:
            logger.warning("config history record failed", exc_info=True)
        return ConfigTransactionResult(
            http_status=200,
            ok=True,
            status=status,
            commit_state=commit_state,
            transaction_id=transaction_id,
            updated=safe_updated,
            effective=effective,
            pending=pending,
            restart_required=restart_required,
            component_results=components,
            old_etag=old_etag,
            new_etag=new_etag,
            config=_ui_config_payload(),
        )

    file_restored = _restore_file(path, original, mode)
    runtime_restore = reload_settings()
    runtime_ok, restore_components, _, runtime_restore_complete = _reload_outcome(
        runtime_restore
    )
    components.update({f"rollback_{k}": v for k, v in restore_components.items()})
    _cleanup_sidecars(path)
    proved = file_restored and runtime_ok and restore_complete and runtime_restore_complete
    if backup is not None and not file_restored:
        proved = False
    if proved:
        return ConfigTransactionResult(
            http_status=500,
            ok=False,
            status="rejected",
            commit_state="none",
            transaction_id=transaction_id,
            component_results=components,
            old_etag=old_etag,
            new_etag=etag_for_file(path),
            error="reload_failed",
            detail=reload_error or "热更新失败，已恢复提交前配置",
        )
    return ConfigTransactionResult(
        http_status=503,
        ok=False,
        status="degraded",
        commit_state="unknown",
        transaction_id=transaction_id,
        component_results=components,
        old_etag=old_etag,
        new_etag=etag_for_file(path),
        error="reload_degraded",
        detail=reload_error or "热更新失败，且无法证明已完整恢复",
    )
