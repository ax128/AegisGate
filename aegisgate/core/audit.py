"""Audit record handling."""

from __future__ import annotations

import atexit
import json
import os
import queue
import re
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from aegisgate.core.background_worker import ensure_worker_thread, run_queue_worker, shutdown_queue_worker
from aegisgate.config.settings import settings
from aegisgate.util.logger import logger
from aegisgate.util.secure_file import open_append_0600


_AUDIT_QUEUE: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=10000)
_AUDIT_WORKER: threading.Thread | None = None
_AUDIT_LOCK = threading.Lock()
_AUDIT_ATEXIT_REGISTERED = False
_AUDIT_STATE_LOCK = threading.Lock()
_AUDIT_FILE_LOCK = threading.Lock()
_AUDIT_FAILURE_COUNT = 0
_AUDIT_QUEUE_FULL_COUNT = 0
_AUDIT_DROPPED_COUNT = 0
_AUDIT_LAST_ERROR = ""
_AUDIT_LAST_ERROR_AT = ""
_AUDIT_LAST_SUCCESS_AT = ""
_AUDIT_DATE_RE = re.compile(r"-(\d{4}-\d{2}-\d{2})(?:-\d+)?$")


def _audit_base_path() -> Path | None:
    path_str = (settings.audit_log_path or "").strip()
    return Path(path_str) if path_str else None


def _record_audit_failure(exc: BaseException) -> None:
    global _AUDIT_FAILURE_COUNT, _AUDIT_LAST_ERROR, _AUDIT_LAST_ERROR_AT
    with _AUDIT_STATE_LOCK:
        _AUDIT_FAILURE_COUNT += 1
        _AUDIT_LAST_ERROR = type(exc).__name__
        _AUDIT_LAST_ERROR_AT = datetime.now(tz=timezone.utc).isoformat()


def _record_audit_success() -> None:
    global _AUDIT_LAST_SUCCESS_AT
    with _AUDIT_STATE_LOCK:
        _AUDIT_LAST_SUCCESS_AT = datetime.now(tz=timezone.utc).isoformat()


def _rotated_audit_path(base: Path, day: str) -> Path:
    stem = base.name[: -len(base.suffix)] if base.suffix else base.name
    suffix = base.suffix
    for index in range(1, 10000):
        candidate = base.with_name(f"{stem}-{day}-{index}{suffix}")
        if not candidate.exists():
            return candidate
    return base.with_name(f"{stem}-{day}-{datetime.now(tz=timezone.utc).timestamp()}{suffix}")


def _prune_rotated_audit_files(base: Path) -> None:
    retention_days = max(1, int(settings.audit_log_retention_days))
    cutoff = datetime.now(tz=timezone.utc).date() - timedelta(days=retention_days - 1)
    stem = base.name[: -len(base.suffix)] if base.suffix else base.name
    try:
        entries = list(base.parent.iterdir())
    except OSError:
        return
    for entry in entries:
        if not entry.is_file() or not entry.name.startswith(f"{stem}-"):
            continue
        match = _AUDIT_DATE_RE.search(entry.stem)
        if not match:
            continue
        try:
            entry_date = datetime.strptime(match.group(1), "%Y-%m-%d").date()
        except ValueError:
            continue
        if entry_date >= cutoff:
            continue
        try:
            entry.unlink()
        except OSError as exc:
            logger.warning("audit log prune failed path=%s error_type=%s", entry, type(exc).__name__)


def _effective_audit_max_bytes() -> int:
    configured = [int(settings.audit_log_max_bytes), int(settings.audit_max_bytes)]
    positive = [value for value in configured if value > 0]
    return min(positive) if positive else 0


def _rotate_audit_file_by_size(path: Path, incoming_bytes: int) -> None:
    max_bytes = _effective_audit_max_bytes()
    backup_count = max(0, int(settings.audit_backup_count))
    if max_bytes <= 0 or backup_count <= 0 or not path.exists():
        return
    try:
        if path.stat().st_size + max(0, incoming_bytes) <= max_bytes:
            return
    except OSError:
        return

    for index in range(backup_count, 0, -1):
        source = path.with_name(f"{path.name}.{index}")
        target = path.with_name(f"{path.name}.{index + 1}")
        if index == backup_count:
            try:
                source.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                logger.warning("audit rotation could not remove backup=%s", source)
                continue
        elif source.exists():
            try:
                os.replace(source, target)
                os.chmod(target, 0o600)
            except OSError:
                logger.warning("audit rotation could not move backup=%s", source)
    rotated = path.with_name(f"{path.name}.1")
    os.replace(path, rotated)
    try:
        os.chmod(rotated, 0o600)
    except OSError:
        pass


def _rotate_audit_file_if_needed(path: Path, *, incoming_bytes: int = 0) -> None:
    try:
        stat = path.stat()
    except FileNotFoundError:
        return
    current_day = datetime.now(tz=timezone.utc).strftime("%Y-%m-%d")
    file_day = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d")
    max_bytes = _effective_audit_max_bytes()
    would_exceed = max_bytes > 0 and stat.st_size + max(0, incoming_bytes) > max_bytes
    if not would_exceed and file_day == current_day:
        return
    path.replace(_rotated_audit_path(path, file_day))


def _append_payload(payload: dict[str, Any]) -> None:
    path = _audit_base_path()
    if path is None:
        return
    serialized = json.dumps(payload, ensure_ascii=False) + "\n"
    incoming_bytes = len(serialized.encode("utf-8"))
    try:
        with _AUDIT_FILE_LOCK:
            _rotate_audit_file_by_size(path, incoming_bytes)
            _rotate_audit_file_if_needed(path, incoming_bytes=incoming_bytes)
            with open_append_0600(path) as handle:
                handle.write(serialized)
            _prune_rotated_audit_files(path)
        _record_audit_success()
    except Exception as exc:
        _record_audit_failure(exc)
        logger.warning("audit worker write failed error_type=%s", type(exc).__name__)


def audit_sink_health() -> dict[str, object]:
    """Return observable audit sink state without making readiness fail closed."""
    path = _audit_base_path()
    with _AUDIT_STATE_LOCK:
        failures = _AUDIT_FAILURE_COUNT
        queue_full = _AUDIT_QUEUE_FULL_COUNT
        last_error = _AUDIT_LAST_ERROR
        last_error_at = _AUDIT_LAST_ERROR_AT
        last_success_at = _AUDIT_LAST_SUCCESS_AT
    if path is None:
        status = "disabled"
    elif failures and (not last_success_at or last_error_at > last_success_at):
        status = "degraded"
    else:
        status = "ok"
    return {
        "status": status,
        "path_configured": path is not None,
        "failure_count": failures,
        "queue_full_count": queue_full,
        "last_error": last_error,
        "last_error_at": last_error_at,
        "last_success_at": last_success_at,
        "dropped_count": _AUDIT_DROPPED_COUNT,
    }


def audit_sink_status() -> dict[str, object]:
    """Return the compact audit status contract used by readiness and metrics."""
    health = audit_sink_health()
    return {
        "status": health["status"],
        "failures": health["failure_count"],
        "queue_full": health["queue_full_count"],
        "dropped": health.get("dropped_count", 0),
        "last_error": health["last_error"] or None,
        "last_success_at": health["last_success_at"] or None,
    }


def _on_worker_error(exc: Exception) -> None:
    _record_audit_failure(exc)
    logger.warning("audit worker write failed error_type=%s", type(exc).__name__)


def _worker_loop() -> None:
    run_queue_worker(
        _AUDIT_QUEUE,
        _append_payload,
        on_error=_on_worker_error,
    )


def _register_shutdown_handler() -> None:
    global _AUDIT_ATEXIT_REGISTERED
    if _AUDIT_ATEXIT_REGISTERED:
        return
    atexit.register(shutdown_audit_worker)
    _AUDIT_ATEXIT_REGISTERED = True


def _get_audit_worker() -> threading.Thread | None:
    return _AUDIT_WORKER


def _set_audit_worker(worker: threading.Thread) -> None:
    global _AUDIT_WORKER
    _AUDIT_WORKER = worker


def _ensure_worker() -> None:
    _register_shutdown_handler()
    ensure_worker_thread(
        _get_audit_worker,
        _set_audit_worker,
        lock=_AUDIT_LOCK,
        build_thread=lambda: threading.Thread(
            target=_worker_loop,
            name="aegisgate-audit-writer",
            daemon=False,
        ),
    )


def write_audit(event: dict[str, Any]) -> None:
    payload = {
        "ts": datetime.now(tz=timezone.utc).isoformat(),
        **event,
    }
    _ensure_worker()
    try:
        _AUDIT_QUEUE.put_nowait(payload)
    except queue.Full:  # pragma: no cover - overload safeguard
        global _AUDIT_QUEUE_FULL_COUNT, _AUDIT_DROPPED_COUNT
        with _AUDIT_STATE_LOCK:
            _AUDIT_QUEUE_FULL_COUNT += 1
        before = audit_sink_health()["failure_count"]
        _append_payload(payload)
        after = audit_sink_health()["failure_count"]
        if after != before:
            with _AUDIT_STATE_LOCK:
                _AUDIT_DROPPED_COUNT += 1
        logger.warning("audit queue full, fallback to sync write request_id=%s", event.get("request_id", "unknown"))
    logger.info("audit event queued: request_id=%s", event.get("request_id", "unknown"))


def shutdown_audit_worker(timeout_seconds: float = 1.0) -> None:
    global _AUDIT_WORKER
    _AUDIT_WORKER = shutdown_queue_worker(
        _AUDIT_WORKER,
        work_queue=_AUDIT_QUEUE,
        timeout_seconds=timeout_seconds,
        on_queue_full=lambda: logger.warning("audit shutdown: queue full, sentinel could not be sent"),
        on_timeout=lambda timeout: logger.warning("audit worker did not stop within %.2fs", timeout),
    )
