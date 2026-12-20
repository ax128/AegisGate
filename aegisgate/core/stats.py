"""
Request statistics collector: thread-safe in-memory counters, bucketed by hour, retained 7 days.
Data is persisted to config/stats.json and restored automatically after a restart.
"""

from __future__ import annotations

import atexit
import contextvars
import json
import queue
import tempfile
import threading
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

from aegisgate.core.background_worker import (
    ensure_worker_thread,
    run_queue_worker,
    shutdown_queue_worker,
)
from aegisgate.core.context import RequestContext
from aegisgate.util.logger import logger

_RETENTION_HOURS = 168  # 7 days
_PERSIST_INTERVAL = 30  # flush to disk every 30 records
_STATS_FILE = (Path.cwd() / "config" / "stats.json").resolve()
_STATS_FALLBACK = (Path.cwd() / ".cache" / "aegisgate" / "stats.json").resolve()

_EMPTY_BUCKET = {"requests": 0, "redactions": 0, "dangerous_replaced": 0, "blocked": 0, "passthrough": 0}
_STATS_SCHEMA_VERSION = 2
_MAX_DIMENSION_KEYS = 16
ROUTE_GROUPS = frozenset(
    {"v1_chat", "v1_responses", "v1_messages", "v1_generic", "v2", "forward", "admin"}
)
STATUS_CLASSES = frozenset({"2xx", "3xx", "4xx", "5xx", "none"})
DISPOSITIONS = frozenset({"allow", "sanitize", "block", "pass", "review"})
ERROR_CODES = frozenset(
    {
        "none",
        "token_not_found",
        "invalid_filter_mode",
        "ui_auth_required",
        "ui_csrf_invalid",
        "upstream_error",
        "request_too_large",
        "internal_error",
        "blocked",
    }
)
LATENCY_BUCKETS_MS = (50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000)
WINDOWS = {"15m": 0.25, "1h": 1, "24h": 24, "7d": 168}
_REDACTION_FILTERS = frozenset({"redaction", "exact_value_redaction"})
_DANGER_FILTERS = frozenset({
    "anomaly_detector", "injection_detector", "privilege_guard",
    "tool_call_guard", "rag_poison_guard", "untrusted_content_guard",
    "output_sanitizer", "post_restore_guard",
})


def _hour_key(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H")


def _date_key(hour_key: str) -> str:
    return hour_key[:10]


def _resolve_stats_path() -> Path:
    """Return a writable persistence path, preferring config/stats.json and falling back when it is not writable."""
    for idx, candidate in enumerate((_STATS_FILE, _STATS_FALLBACK)):
        try:
            candidate.parent.mkdir(parents=True, exist_ok=True)
            # probe writability
            test_path = candidate.parent / ".stats_write_test"
            test_path.write_text("ok", encoding="utf-8")
            test_path.unlink(missing_ok=True)
            if idx > 0:
                logger.warning(
                    "stats path not writable, switched to fallback configured=%s fallback=%s",
                    _STATS_FILE, candidate,
                )
            return candidate
        except OSError:
            continue
    return _STATS_FILE  # return the default; writes will fail silently


class StatsCollector:
    """Thread-safe request statistics collector with persistence."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._totals = dict(_EMPTY_BUCKET)
        self._hourly: dict[str, dict[str, int]] = defaultdict(lambda: dict(_EMPTY_BUCKET))
        self._closed = self._empty_closed()
        self._closed_hourly: dict[str, dict[str, Any]] = {}
        self._since: str = datetime.now(timezone.utc).isoformat()
        self._record_count = 0
        self._persist_path = _resolve_stats_path()
        self._persist_queue: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=8)
        self._persist_worker: threading.Thread | None = None
        self._persist_worker_lock = threading.Lock()
        self._persist_atexit_registered = False
        self._load()

    def _load(self) -> None:
        """Load persisted data from disk at startup."""
        for candidate in (self._persist_path, _STATS_FILE, _STATS_FALLBACK):
            if not candidate.is_file():
                continue
            try:
                raw = json.loads(candidate.read_text(encoding="utf-8"))
                if not isinstance(raw, dict):
                    continue
                # restore totals
                saved_totals = raw.get("totals")
                if isinstance(saved_totals, dict):
                    for key in _EMPTY_BUCKET:
                        if key in saved_totals and isinstance(saved_totals[key], (int, float)):
                            self._totals[key] = int(saved_totals[key])
                # restore hourly
                saved_hourly = raw.get("hourly")
                if isinstance(saved_hourly, dict):
                    for hour_key, bucket in saved_hourly.items():
                        if not isinstance(bucket, dict):
                            continue
                        restored: dict[str, int] = dict(_EMPTY_BUCKET)
                        for field in _EMPTY_BUCKET:
                            if field in bucket and isinstance(bucket[field], (int, float)):
                                restored[field] = int(bucket[field])
                        self._hourly[str(hour_key)] = restored
                # restore since
                saved_since = raw.get("since")
                if isinstance(saved_since, str) and saved_since:
                    self._since = saved_since
                saved_closed = raw.get("closed")
                if isinstance(saved_closed, dict):
                    self._restore_closed(saved_closed)
                saved_closed_hourly = raw.get("closed_hourly")
                if isinstance(saved_closed_hourly, dict):
                    for hour_key, bucket in saved_closed_hourly.items():
                        if isinstance(bucket, dict):
                            self._closed_hourly[str(hour_key)] = self._restore_closed_bucket(bucket)
                if not self._closed_hourly and int(self._closed.get("requests") or 0):
                    self._closed_hourly[_hour_key(datetime.now(timezone.utc))] = self._copy_closed(
                        self._closed
                    )
                self._prune()
                logger.info("stats loaded from %s totals.requests=%d", candidate, self._totals.get("requests", 0))
                return
            except (json.JSONDecodeError, OSError, ValueError) as exc:
                logger.warning("stats load failed path=%s error=%s", candidate, exc)
                continue
        logger.info("stats no persisted data found, starting fresh")

    def _ensure_persist_runtime(self) -> None:
        if not hasattr(self, "_persist_queue"):
            self._persist_queue = queue.Queue(maxsize=8)
        if not hasattr(self, "_persist_worker"):
            self._persist_worker = None
        if not hasattr(self, "_persist_worker_lock"):
            self._persist_worker_lock = threading.Lock()
        if not hasattr(self, "_persist_atexit_registered"):
            self._persist_atexit_registered = False

    def _empty_closed(self) -> dict[str, Any]:
        return {
            "requests": 0,
            "route_group": {},
            "status_class": {},
            "disposition": {},
            "error_code": {},
            "latency_buckets": {str(bound): 0 for bound in LATENCY_BUCKETS_MS} | {"inf": 0},
        }

    def _serialize_state_unlocked(self) -> dict[str, Any]:
        return {
            "schema_version": _STATS_SCHEMA_VERSION,
            "since": self._since,
            "totals": dict(self._totals),
            "hourly": {k: dict(v) for k, v in self._hourly.items()},
            "closed": self._copy_closed(self._closed),
            "closed_hourly": {
                hour: self._copy_closed(bucket) for hour, bucket in self._closed_hourly.items()
            },
        }

    def _save_payload(self, data: dict[str, Any]) -> None:
        """Write the current data to disk (atomic write)."""
        path = self._persist_path
        tmp_path: Path | None = None
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", delete=False, dir=str(path.parent), suffix=".tmp"
            ) as tmp:
                json.dump(data, tmp, ensure_ascii=False)
                tmp_path = Path(tmp.name)
            tmp_path.replace(path)
        except OSError as exc:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            logger.warning("stats persist failed path=%s error=%s", path, exc)

    def _stats_worker_loop(self) -> None:
        run_queue_worker(
            self._persist_queue,
            self._save_payload,
            on_error=lambda exc: logger.warning("stats persist failed path=%s error=%s", self._persist_path, exc),
        )

    def _register_shutdown_handler(self) -> None:
        self._ensure_persist_runtime()
        if self._persist_atexit_registered:
            return
        atexit.register(self.shutdown_worker)
        self._persist_atexit_registered = True

    def _ensure_worker(self) -> None:
        self._ensure_persist_runtime()
        self._register_shutdown_handler()
        ensure_worker_thread(
            lambda: self._persist_worker,
            lambda worker: setattr(self, "_persist_worker", worker),
            lock=self._persist_worker_lock,
            build_thread=lambda: threading.Thread(
                target=self._stats_worker_loop,
                name="aegisgate-stats-writer",
                daemon=False,
            ),
        )

    def _persist_async(self, data: dict[str, Any]) -> None:
        self._ensure_worker()
        try:
            self._persist_queue.put_nowait(data)
            return
        except queue.Full:
            pass
        # Queue is full — discard the oldest pending snapshot so we can enqueue
        # the latest one. The discarded item has already been counted as
        # unfinished (put_nowait increments the join counter) but the worker
        # will never see it, so we must task_done() here to keep flush()/join()
        # from hanging. The worker's finally: task_done() only covers items it
        # itself get()s, so the two calls do not overlap.
        try:
            self._persist_queue.get_nowait()
            self._persist_queue.task_done()
        except queue.Empty:
            pass
        try:
            self._persist_queue.put_nowait(data)
        except queue.Full:
            self._save_payload(data)

    def record(self, ctx: RequestContext) -> None:
        """Extract counters from a finished request context and accumulate them."""
        redactions = 0
        dangerous = 0
        for item in ctx.report_items:
            fname = item.get("filter", "")
            if fname in _REDACTION_FILTERS:
                redactions += item.get("replacements", 0)
            if fname in _DANGER_FILTERS and item.get("hit"):
                dangerous += 1

        action = _resolve_action(ctx)
        blocked = 1 if action == "block" else 0
        passthrough = 1 if "filter_mode:passthrough" in ctx.security_tags else 0

        hour = _hour_key(datetime.now(timezone.utc))
        persist_payload: dict[str, Any] | None = None

        with self._lock:
            self._totals["requests"] += 1
            self._totals["redactions"] += redactions
            self._totals["dangerous_replaced"] += dangerous
            self._totals["blocked"] += blocked
            self._totals["passthrough"] += passthrough

            bucket = self._hourly[hour]
            bucket["requests"] += 1
            bucket["redactions"] += redactions
            bucket["dangerous_replaced"] += dangerous
            bucket["blocked"] += blocked
            bucket["passthrough"] += passthrough

            self._prune()
            self._record_count += 1
            if self._record_count >= _PERSIST_INTERVAL:
                self._record_count = 0
                persist_payload = self._serialize_state_unlocked()

        if persist_payload is not None:
            self._persist_async(persist_payload)

    def snapshot(self) -> dict[str, Any]:
        """Return a snapshot of the current statistics."""
        with self._lock:
            totals = dict(self._totals)
            hourly_raw = {k: dict(v) for k, v in sorted(self._hourly.items())}

        # per hour
        hourly = [{"hour": k, **v} for k, v in hourly_raw.items()]

        # aggregated per day
        daily_agg: dict[str, dict[str, int]] = defaultdict(lambda: dict(_EMPTY_BUCKET))
        for k, v in hourly_raw.items():
            day = _date_key(k)
            for field in _EMPTY_BUCKET:
                daily_agg[day][field] += v[field]
        daily = [{"date": k, **v} for k, v in sorted(daily_agg.items())]

        with self._lock:
            closed = self._copy_closed(self._closed)
        return {
            "schema_version": _STATS_SCHEMA_VERSION,
            "since": self._since,
            "totals": totals,
            "hourly": hourly,
            "daily": daily,
            "closed": closed,
        }

    def clear(self) -> None:
        """Clear all statistics and delete the persistence files."""
        with self._lock:
            self._totals = dict(_EMPTY_BUCKET)
            self._hourly = defaultdict(lambda: dict(_EMPTY_BUCKET))
            self._closed = self._empty_closed()
            self._closed_hourly = {}
            self._since = datetime.now(timezone.utc).isoformat()
            self._record_count = 0
        # delete the persistence files
        for path in (self._persist_path, _STATS_FILE, _STATS_FALLBACK):
            try:
                if path.is_file():
                    path.unlink()
            except OSError:
                pass
        logger.info("stats cleared")

    def flush(self) -> None:
        """Force a flush to disk (used during graceful shutdown)."""
        self._ensure_persist_runtime()
        self._persist_queue.join()
        with self._lock:
            payload = self._serialize_state_unlocked()
        self._save_payload(payload)

    def shutdown_worker(self, timeout_seconds: float = 1.0) -> None:
        self._ensure_persist_runtime()
        self._persist_worker = shutdown_queue_worker(
            self._persist_worker,
            work_queue=self._persist_queue,
            timeout_seconds=timeout_seconds,
            on_queue_full=lambda: logger.warning("stats shutdown: queue full, sentinel could not be sent"),
            on_timeout=lambda timeout: logger.warning("stats worker did not stop within %.2fs", timeout),
        )

    def _prune(self) -> None:
        """Drop hourly buckets older than 7 days (must be called while holding the lock)."""
        cutoff = _hour_key(datetime.now(timezone.utc) - timedelta(hours=_RETENTION_HOURS))
        stale = [k for k in self._hourly if k < cutoff]
        for k in stale:
            del self._hourly[k]
        stale_closed = [k for k in self._closed_hourly if k < cutoff]
        for k in stale_closed:
            del self._closed_hourly[k]


    def _copy_closed(self, closed: dict[str, Any]) -> dict[str, Any]:
        return {
            "requests": int(closed.get("requests") or 0),
            "route_group": dict(closed.get("route_group") or {}),
            "status_class": dict(closed.get("status_class") or {}),
            "disposition": dict(closed.get("disposition") or {}),
            "error_code": dict(closed.get("error_code") or {}),
            "latency_buckets": dict(closed.get("latency_buckets") or {}),
        }

    def _restore_closed_bucket(self, saved: dict[str, Any]) -> dict[str, Any]:
        restored = self._empty_closed()
        if isinstance(saved.get("requests"), (int, float)):
            restored["requests"] = int(saved["requests"])
        for key, allowed in (
            ("route_group", ROUTE_GROUPS),
            ("status_class", STATUS_CLASSES),
            ("disposition", DISPOSITIONS),
            ("error_code", ERROR_CODES),
        ):
            bucket = saved.get(key)
            if not isinstance(bucket, dict):
                continue
            for name, value in bucket.items():
                if name in allowed and isinstance(value, (int, float)):
                    restored[key][str(name)] = int(value)
        latency = saved.get("latency_buckets")
        if isinstance(latency, dict):
            for name, value in latency.items():
                if name in restored["latency_buckets"] and isinstance(value, (int, float)):
                    restored["latency_buckets"][name] = int(value)
        return restored

    def _restore_closed(self, saved: dict[str, Any]) -> None:
        self._closed = self._restore_closed_bucket(saved)

    def _bump_closed_bucket(
        self, closed: dict[str, Any], dimension: str, key: str, allowed: frozenset[str]
    ) -> None:
        if key not in allowed:
            return
        bucket = closed[dimension]
        if key not in bucket and len(bucket) >= _MAX_DIMENSION_KEYS:
            return
        bucket[key] = int(bucket.get(key, 0)) + 1

    def _bump_closed(self, dimension: str, key: str, allowed: frozenset[str]) -> None:
        self._bump_closed_bucket(self._closed, dimension, key, allowed)

    def _window_closed_unlocked(self, window: str) -> dict[str, Any]:
        hours = WINDOWS[window]
        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
        cutoff_key = _hour_key(cutoff)
        aggregated = self._empty_closed()
        for hour_key, bucket in self._closed_hourly.items():
            if hour_key < cutoff_key:
                continue
            aggregated["requests"] += int(bucket.get("requests") or 0)
            for dimension in ("route_group", "status_class", "disposition", "error_code"):
                for name, value in (bucket.get(dimension) or {}).items():
                    aggregated[dimension][name] = int(aggregated[dimension].get(name, 0)) + int(value)
            for name, value in (bucket.get("latency_buckets") or {}).items():
                if name in aggregated["latency_buckets"]:
                    aggregated["latency_buckets"][name] = (
                        int(aggregated["latency_buckets"].get(name, 0)) + int(value)
                    )
        return aggregated

    def observe_closed(
        self,
        *,
        route_group: str,
        status_code: int,
        latency_seconds: float,
        disposition: str = "allow",
        error_code: str = "none",
    ) -> None:
        status_class = "none"
        if 200 <= status_code < 300:
            status_class = "2xx"
        elif 300 <= status_code < 400:
            status_class = "3xx"
        elif 400 <= status_code < 500:
            status_class = "4xx"
        elif status_code >= 500:
            status_class = "5xx"
        latency_ms = max(latency_seconds, 0.0) * 1000.0
        bucket_name = "inf"
        for bound in LATENCY_BUCKETS_MS:
            if latency_ms <= bound:
                bucket_name = str(bound)
                break
        persist_payload: dict[str, Any] | None = None
        hour = _hour_key(datetime.now(timezone.utc))
        with self._lock:
            hourly_closed = self._closed_hourly.setdefault(hour, self._empty_closed())
            for target in (self._closed, hourly_closed):
                target["requests"] += 1
                self._bump_closed_bucket(target, "route_group", route_group, ROUTE_GROUPS)
                self._bump_closed_bucket(target, "status_class", status_class, STATUS_CLASSES)
                self._bump_closed_bucket(target, "disposition", disposition, DISPOSITIONS)
                self._bump_closed_bucket(target, "error_code", error_code or "none", ERROR_CODES)
                target["latency_buckets"][bucket_name] = (
                    int(target["latency_buckets"].get(bucket_name, 0)) + 1
                )
            self._prune()
            self._record_count += 1
            if self._record_count >= _PERSIST_INTERVAL:
                self._record_count = 0
                persist_payload = self._serialize_state_unlocked()
        if persist_payload is not None:
            self._persist_async(persist_payload)

    def summary(self, window: str) -> dict[str, Any]:
        hours = WINDOWS.get(window)
        if hours is None:
            raise ValueError("invalid_window")
        snap = self.snapshot()
        with self._lock:
            closed = self._window_closed_unlocked(window)
        total = int(closed.get("requests") or 0)
        buckets = closed.get("latency_buckets") or {}
        seen = 0
        p95 = None
        threshold = max(int(total * 0.95), 1) if total else 0
        for name in [str(bound) for bound in LATENCY_BUCKETS_MS] + ["inf"]:
            seen += int(buckets.get(name, 0))
            if total and seen >= threshold:
                p95 = name
                break
        complete = window in {"1h", "24h", "7d"}
        return {
            "schema_version": _STATS_SCHEMA_VERSION,
            "window": window,
            "complete": complete,
            "completeness": "hourly_estimate" if window == "15m" else "window",
            "requests": total,
            "route_group": closed.get("route_group") or {},
            "status_class": closed.get("status_class") or {},
            "disposition": closed.get("disposition") or {},
            "error_code": closed.get("error_code") or {},
            "p95_latency_bucket_ms": p95,
            "p95_note": "bucket estimate",
            "legacy_totals": snap["totals"],
        }

    def series(self, window: str, bucket: str) -> dict[str, Any]:
        hours = WINDOWS.get(window)
        if hours is None:
            raise ValueError("invalid_window")
        if bucket not in {"1h", "1d"}:
            raise ValueError("invalid_bucket")
        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
        cutoff_key = _hour_key(cutoff)
        hourly_items: list[dict[str, Any]] = []
        with self._lock:
            for hour_key, closed in sorted(self._closed_hourly.items()):
                if hour_key < cutoff_key:
                    continue
                hourly_items.append(
                    {
                        "hour": hour_key,
                        "requests": int(closed.get("requests") or 0),
                        "route_group": dict(closed.get("route_group") or {}),
                        "status_class": dict(closed.get("status_class") or {}),
                        "disposition": dict(closed.get("disposition") or {}),
                        "error_code": dict(closed.get("error_code") or {}),
                    }
                )
        if bucket == "1h":
            items = hourly_items
        else:
            daily: dict[str, dict[str, Any]] = {}
            for row in hourly_items:
                day = str(row.get("hour") or "")[:10]
                bucket_row = daily.setdefault(
                    day,
                    {
                        "date": day,
                        "requests": 0,
                        "route_group": {},
                        "status_class": {},
                        "disposition": {},
                        "error_code": {},
                    },
                )
                bucket_row["requests"] += int(row.get("requests") or 0)
                for dimension in ("route_group", "status_class", "disposition", "error_code"):
                    for name, value in (row.get(dimension) or {}).items():
                        bucket_row[dimension][name] = int(
                            bucket_row[dimension].get(name, 0)
                        ) + int(value)
            items = [daily[key] for key in sorted(daily)]
        if len(items) > 168:
            items = items[-168:]
        return {
            "window": window,
            "bucket": bucket,
            "complete": window != "15m",
            "completeness": "hourly_estimate" if window == "15m" else "window",
            "items": items,
        }


_CLOSED_DISPOSITION: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "aegis_closed_disposition", default=None
)
_CLOSED_SCOPE: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "aegis_closed_scope", default=None
)
_CLOSED_DISPOSITION_STATE_KEY = "aegis_closed_disposition"


def _resolve_action(ctx: RequestContext) -> str:
    if ctx.request_disposition == "block" or ctx.response_disposition == "block":
        return "block"
    if ctx.request_disposition == "sanitize" or ctx.response_disposition == "sanitize":
        return "sanitize"
    if "filter_mode:passthrough" in ctx.security_tags:
        return "pass"
    if ctx.requires_human_review:
        return "review"
    return "allow"


def bind_closed_disposition_scope(scope: dict[str, Any]) -> None:
    """Share one ASGI scope so route tasks can publish disposition to middleware."""
    scope.setdefault("state", {})
    _CLOSED_SCOPE.set(scope)


def _closed_disposition_state() -> dict[str, Any] | None:
    scope = _CLOSED_SCOPE.get()
    if not isinstance(scope, dict):
        return None
    state = scope.setdefault("state", {})
    return state if isinstance(state, dict) else None


def remember_closed_disposition(ctx: RequestContext) -> None:
    remember_closed_disposition_value(_resolve_action(ctx))


def remember_closed_disposition_value(disposition: str) -> None:
    if disposition not in DISPOSITIONS:
        return
    state = _closed_disposition_state()
    if state is not None:
        state[_CLOSED_DISPOSITION_STATE_KEY] = disposition
    _CLOSED_DISPOSITION.set(disposition)


def take_closed_disposition() -> str | None:
    state = _closed_disposition_state()
    if state is not None and _CLOSED_DISPOSITION_STATE_KEY in state:
        value = state.pop(_CLOSED_DISPOSITION_STATE_KEY, None)
        _CLOSED_DISPOSITION.set(None)
        return value if isinstance(value, str) else None
    value = _CLOSED_DISPOSITION.get()
    _CLOSED_DISPOSITION.set(None)
    return value


# ── module-level singleton ──

_collector = StatsCollector()


def record(ctx: RequestContext) -> None:
    """Record the statistics for one request."""
    _collector.record(ctx)


def snapshot() -> dict[str, Any]:
    """Get a snapshot of the current statistics."""
    return _collector.snapshot()


def observe_closed(**kwargs: Any) -> None:
    _collector.observe_closed(**kwargs)


def summary(window: str) -> dict[str, Any]:
    return _collector.summary(window)


def series(window: str, bucket: str) -> dict[str, Any]:
    return _collector.series(window, bucket)


def route_group_for_label(route_label: str) -> str | None:
    if route_label == "v1_chat_completions":
        return "v1_chat"
    if route_label == "v1_responses":
        return "v1_responses"
    if route_label == "v1_messages":
        return "v1_messages"
    if route_label.startswith("v1") or route_label in {"token_v1", "relay", "relay_generate"}:
        return "v1_generic"
    if route_label.startswith("v2") or route_label in {"token_v2", "v2_proxy"}:
        return "v2"
    if route_label == "forward":
        return "forward"
    if route_label.startswith("ui_") or route_label.startswith("gw_"):
        return "admin"
    return None


def clear() -> None:
    """Clear all statistics and the persistence files."""
    _collector.clear()


def flush() -> None:
    """Force the statistics to be written to disk."""
    _collector.flush()


def shutdown_stats_worker(timeout_seconds: float = 1.0) -> None:
    """Stop the persist worker thread.

    The thread is non-daemon and its only other shutdown path is the atexit
    handler, which CPython runs *after* ``threading._shutdown`` has already
    joined non-daemon threads — so anything that starts the worker and then
    exits without calling this hangs forever. Callers that own the process
    lifecycle (app shutdown, test teardown) must call it explicitly.
    """
    _collector.shutdown_worker(timeout_seconds)
