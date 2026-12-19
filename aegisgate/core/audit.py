"""Audit record handling."""

from __future__ import annotations

import atexit
import json
import os
import queue
import threading
from datetime import datetime, timezone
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
_AUDIT_SINK_LOCK = threading.RLock()
_AUDIT_FAILURE_COUNT = 0
_AUDIT_QUEUE_FULL_COUNT = 0
_AUDIT_DROPPED_COUNT = 0
_AUDIT_LAST_ERROR = ""
_AUDIT_LAST_SUCCESS_AT = ""


def _record_audit_failure(exc: BaseException) -> None:
    global _AUDIT_FAILURE_COUNT, _AUDIT_LAST_ERROR
    with _AUDIT_SINK_LOCK:
        _AUDIT_FAILURE_COUNT += 1
        _AUDIT_LAST_ERROR = type(exc).__name__


def _rotate_if_needed(path: Path, incoming_bytes: int) -> None:
    max_bytes = int(settings.audit_max_bytes)
    backup_count = int(settings.audit_backup_count)
    if max_bytes <= 0 or backup_count <= 0 or not path.exists():
        return
    try:
        if path.stat().st_size + incoming_bytes <= max_bytes:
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
            os.replace(source, target)
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
    rotated = path.with_name(f"{path.name}.1")
    os.replace(path, rotated)
    try:
        os.chmod(rotated, 0o600)
    except OSError:
        pass


def _append_payload(payload: dict[str, Any]) -> None:
    global _AUDIT_FAILURE_COUNT, _AUDIT_LAST_ERROR, _AUDIT_LAST_SUCCESS_AT
    path_str = (settings.audit_log_path or "").strip()
    if not path_str:
        return
    path = Path(path_str)
    line = json.dumps(payload, ensure_ascii=False) + "\n"
    try:
        with _AUDIT_SINK_LOCK:
            _rotate_if_needed(path, len(line.encode("utf-8")))
            with open_append_0600(path) as handle:
                handle.write(line)
            _AUDIT_FAILURE_COUNT = 0
            _AUDIT_LAST_ERROR = ""
            _AUDIT_LAST_SUCCESS_AT = datetime.now(tz=timezone.utc).isoformat()
    except OSError as exc:
        _record_audit_failure(exc)
        logger.warning("audit worker write failed: %s", type(exc).__name__)


def audit_sink_status() -> dict[str, object]:
    path_str = (settings.audit_log_path or "").strip()
    if not path_str:
        return {"status": "disabled", "failures": 0, "queue_full": 0, "dropped": 0}
    with _AUDIT_SINK_LOCK:
        status = "degraded" if _AUDIT_FAILURE_COUNT else "ok"
        return {
            "status": status,
            "failures": _AUDIT_FAILURE_COUNT,
            "queue_full": _AUDIT_QUEUE_FULL_COUNT,
            "dropped": _AUDIT_DROPPED_COUNT,
            "last_error": _AUDIT_LAST_ERROR or None,
            "last_success_at": _AUDIT_LAST_SUCCESS_AT or None,
        }


def _worker_loop() -> None:
    run_queue_worker(
        _AUDIT_QUEUE,
        _append_payload,
        on_error=lambda exc: logger.warning("audit worker write failed: %s", exc),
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
        with _AUDIT_SINK_LOCK:
            _AUDIT_QUEUE_FULL_COUNT += 1
        before = audit_sink_status()["failures"]
        _append_payload(payload)
        after = audit_sink_status()["failures"]
        if after != before:
            with _AUDIT_SINK_LOCK:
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
