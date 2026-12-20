"""Safe config history and rollback snapshots.

History records store field names, types, sources, and a random version.
They never store raw secrets or ordinary hashes of sensitive values. The
encrypted rollback snapshot and its Fernet key live outside the audit
directory; the HMAC/Fernet key is also kept out of the history directory.
"""

from __future__ import annotations

import json
import os
import secrets
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from aegisgate.config.paths import config_dir
from aegisgate.util.logger import logger

_LOCK = threading.RLock()
_MAX_RECORDS = 50
_RETENTION = timedelta(days=30)
_HISTORY_NAME = "ui_config_history.jsonl"
_SNAPSHOT_DIR_NAME = "ui_config_snapshots"


def _history_root() -> Path:
    from aegisgate.core.gateway_ui_config import current_env_path

    return current_env_path().parent


def _history_path() -> Path:
    return _history_root() / _HISTORY_NAME


def _snapshot_dir() -> Path:
    return _history_root() / _SNAPSHOT_DIR_NAME


def _key_dir() -> Path:
    # Persist on the config volume, but not beside history or audit files.
    return _history_root() / ".ui_keys"


def _key_path() -> Path:
    return _key_dir() / "config_history.key"


def _legacy_key_path() -> Path:
    return (Path.cwd() / ".cache" / "aegisgate" / "config_history.key").resolve()


def _load_or_create_key() -> bytes:
    path = _key_path()
    if path.is_file():
        return path.read_bytes().strip()
    legacy = _legacy_key_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    if legacy.is_file():
        key = legacy.read_bytes().strip()
        path.write_bytes(key)
        os.chmod(path, 0o600)
        return key
    key = Fernet.generate_key()
    path.write_bytes(key)
    os.chmod(path, 0o600)
    return key


def _fernet() -> Fernet:
    return Fernet(_load_or_create_key())


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        logger.warning("config history directory chmod failed path=%s", path.parent)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.chmod(tmp, 0o600)
    tmp.replace(path)
    os.chmod(path, 0o600)


def _safe_fields(updated: dict[str, object], field_map: dict[str, dict[str, object]]) -> list[dict[str, Any]]:
    from aegisgate.config.source import field_source

    items: list[dict[str, Any]] = []
    for name in sorted(updated):
        meta = field_map.get(name) or {}
        items.append(
            {
                "field": name,
                "type": meta.get("type"),
                "source": field_source(name),
                "sensitive": bool(meta.get("sensitive")),
                "configured": True,
            }
        )
    return items


def record_history(
    *,
    transaction_id: str,
    etag: str,
    previous_bytes: bytes | None,
    updated: dict[str, object],
    status: str,
) -> str:
    from aegisgate.core.gateway_ui_config import _ui_config_field_map

    version = secrets.token_hex(8)
    snapshot_name = f"{version}.bin"
    if previous_bytes is not None:
        token = _fernet().encrypt(previous_bytes)
        _write_private(_snapshot_dir() / snapshot_name, token)
    record = {
        "version": version,
        "transaction_id": transaction_id,
        "ts": datetime.now(timezone.utc).isoformat(),
        "etag": etag,
        "status": status,
        "fields": _safe_fields(updated, _ui_config_field_map()),
        "snapshot": snapshot_name if previous_bytes is not None else None,
    }
    with _LOCK:
        path = _history_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        os.chmod(path, 0o600)
        _prune_locked()
    return version


def _read_records() -> list[dict[str, Any]]:
    path = _history_path()
    if not path.is_file():
        return []
    records: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict) and item.get("version"):
            records.append(item)
    return records


def _prune_locked() -> None:
    cutoff = datetime.now(timezone.utc) - _RETENTION
    kept: list[dict[str, Any]] = []
    for item in _read_records():
        raw_ts = str(item.get("ts") or "")
        try:
            ts = datetime.fromisoformat(raw_ts)
        except ValueError:
            ts = datetime.now(timezone.utc)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        if ts >= cutoff:
            kept.append(item)
    kept = kept[-_MAX_RECORDS:]
    live = {str(item.get("snapshot")) for item in kept if item.get("snapshot")}
    path = _history_path()
    payload = "".join(json.dumps(item, ensure_ascii=False) + "\n" for item in kept)
    _write_private(path, payload.encode("utf-8"))
    snap_dir = _snapshot_dir()
    if snap_dir.is_dir():
        for child in snap_dir.iterdir():
            if child.name not in live:
                try:
                    child.unlink()
                except OSError:
                    logger.warning("config history snapshot prune failed name=%s", child.name)


def list_history() -> list[dict[str, Any]]:
    with _LOCK:
        records = _read_records()[-_MAX_RECORDS:]
    public = []
    for item in reversed(records):
        public.append(
            {
                "version": item.get("version"),
                "transaction_id": item.get("transaction_id"),
                "ts": item.get("ts"),
                "etag": item.get("etag"),
                "status": item.get("status"),
                "fields": item.get("fields") or [],
            }
        )
    return public


def rollback_to_version(
    version: str,
    *,
    if_match: str | None,
) -> dict[str, Any]:
    """Restore a previous env snapshot through the same lock/ETag/reload rules."""
    from aegisgate.config.source import blocked_by_environment, parse_env_file
    from aegisgate.core.config_transaction import (
        _CONFIG_LOCK,
        _env_file_lock,
        _reload_outcome,
        _restore_file,
        _snapshot_file,
    )
    from aegisgate.core.gateway_ui_config import _ui_config_field_map, current_env_path
    from aegisgate.core.hot_reload import reload_settings
    from aegisgate.core.ui_etag import etag_for_file, if_match_is_specific, if_match_is_stale

    transaction_id = f"ui-rollback-{version}"
    snapshot = load_snapshot(version)
    if snapshot is None:
        return {
            "ok": False,
            "status": "rejected",
            "commit_state": "none",
            "error": "history_not_found",
            "transaction_id": transaction_id,
            "http_status": 404,
        }

    field_map = _ui_config_field_map()
    env_to_field = {str(meta["env"]): name for name, meta in field_map.items()}

    with _CONFIG_LOCK:
        path = current_env_path()
        with _env_file_lock(path):
            current_etag = etag_for_file(path)
            if not if_match_is_specific(if_match) or if_match_is_stale(if_match, current_etag):
                return {
                    "ok": False,
                    "status": "rejected",
                    "commit_state": "none",
                    "error": "etag_mismatch" if if_match else "if_match_required",
                    "transaction_id": transaction_id,
                    "http_status": 409,
                    "old_etag": current_etag,
                }
            target_values = parse_env_file_bytes(snapshot)
            current_values = parse_env_file(path)
            changed_fields = []
            for env_name, field_name in env_to_field.items():
                if target_values.get(env_name) != current_values.get(env_name):
                    changed_fields.append(field_name)
            blocked = {name: True for name in changed_fields if blocked_by_environment(name)}
            if blocked:
                return {
                    "ok": False,
                    "status": "source_conflict",
                    "commit_state": "none",
                    "error": "source_conflict",
                    "blocked_by_environment": blocked,
                    "transaction_id": transaction_id,
                    "http_status": 409,
                }
            candidate_error = _validate_snapshot(target_values, field_map)
            if candidate_error:
                return {
                    "ok": False,
                    "status": "rejected",
                    "commit_state": "none",
                    "error": "invalid_field_value",
                    "detail": candidate_error,
                    "transaction_id": transaction_id,
                    "http_status": 400,
                }
            original, mode = _snapshot_file(path)
            try:
                _write_private(path, snapshot)
                os.chmod(path, mode if mode else 0o600)
            except OSError:
                _restore_file(path, original, mode)
                return {
                    "ok": False,
                    "status": "rejected",
                    "commit_state": "none",
                    "error": "env_write_failed",
                    "transaction_id": transaction_id,
                    "http_status": 500,
                }
            reload_ok, components, error, restore_complete = _reload_outcome(reload_settings())
            if reload_ok:
                from aegisgate.core.gateway_ui_config import _restart_required_fields
                from aegisgate.core.runtime_status import bump_config_generation

                restart_required = sorted(
                    name for name in changed_fields if name in _restart_required_fields()
                )
                status = "pending_restart" if restart_required else "applied"
                commit_state = (
                    "disk_committed" if restart_required else "disk_and_runtime_committed"
                )
                new_etag = etag_for_file(path)
                bump_config_generation(
                    {
                        "status": status,
                        "transaction_id": transaction_id,
                        "commit_state": commit_state,
                    }
                )
                try:
                    record_history(
                        transaction_id=transaction_id,
                        etag=new_etag,
                        previous_bytes=original,
                        updated={name: True for name in changed_fields},
                        status=status,
                    )
                except Exception:
                    logger.warning("config rollback history record failed", exc_info=True)
                return {
                    "ok": True,
                    "status": status,
                    "commit_state": commit_state,
                    "http_status": 200,
                    "version": version,
                    "transaction_id": transaction_id,
                    "changed_fields": changed_fields,
                    "restart_required": restart_required,
                    "component_results": components,
                    "new_etag": new_etag,
                }
            restored = _restore_file(path, original, mode)
            runtime_ok, _, _, runtime_complete = _reload_outcome(reload_settings())
            if restored and runtime_ok and restore_complete and runtime_complete:
                return {
                    "ok": False,
                    "status": "rejected",
                    "commit_state": "none",
                    "error": "reload_failed",
                    "detail": error,
                    "transaction_id": transaction_id,
                    "http_status": 500,
                }
            return {
                "ok": False,
                "status": "degraded",
                "commit_state": "unknown",
                "error": "reload_degraded",
                "detail": error,
                "transaction_id": transaction_id,
                "http_status": 503,
            }


def _validate_snapshot(
    target_values: dict[str, str],
    field_map: dict[str, dict[str, object]],
) -> str | None:
    from aegisgate.config.settings import Settings, settings
    from aegisgate.core.gateway_ui_config import _coerce_config_value

    merged = {
        field_name: getattr(settings, field_name) for field_name in Settings.model_fields
    }
    for env_name, field_name in (
        (str(meta["env"]), name) for name, meta in field_map.items()
    ):
        if env_name not in target_values:
            continue
        try:
            merged[field_name] = _coerce_config_value(field_map[field_name], target_values[env_name])
        except ValueError:
            return f"invalid value for {field_name}"
    try:
        Settings.model_validate(merged)
    except Exception as exc:
        return type(exc).__name__
    return None


def parse_env_file_bytes(payload: bytes) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in payload.decode("utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = raw_line.partition("=")
        values[key.strip()] = value.strip()
    return values


def load_snapshot(version: str) -> bytes | None:
    with _LOCK:
        for item in _read_records():
            if item.get("version") == version and item.get("snapshot"):
                path = _snapshot_dir() / str(item["snapshot"])
                if not path.is_file():
                    return None
                try:
                    return _fernet().decrypt(path.read_bytes())
                except (InvalidToken, OSError):
                    return None
    return None
